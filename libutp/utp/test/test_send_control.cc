#define CATCH_CONFIG_MAIN

#include <catch2/catch.hpp>

extern "C" {
#include "congestion/congestion.h"
#include "context/send_control.h"
}

namespace {

utp_packet_out_t make_packet(uint64_t packet_number, uint64_t sent_time_us)
{
    utp_packet_out_t packet = {};

    packet.packet_number = packet_number;
    packet.sent_time_us  = sent_time_us;
    packet.data_size     = 100u;
    return packet;
}

struct CongestionTrace {
    uint64_t cwnd           = 0u;
    uint64_t sent_inflight  = 0u;
    uint64_t begin_inflight = 0u;
    uint32_t sent_calls     = 0u;
    uint32_t ack_calls      = 0u;
    uint32_t begin_calls    = 0u;
    uint32_t end_calls      = 0u;
    bool     ack_open       = false;
};

uint64_t trace_cwnd(void* state) { return static_cast<CongestionTrace*>(state)->cwnd; }

uint64_t trace_rate(void*, int32_t) { return 1000000u; }

void     trace_sent(void* state, utp_congestion_packet_info_t* packet, uint64_t inflight_bytes, int32_t)
{
    auto* trace = static_cast<CongestionTrace*>(state);

    REQUIRE(packet != nullptr);
    trace->sent_inflight = inflight_bytes;
    ++trace->sent_calls;
}

void trace_begin(void* state, uint64_t, uint64_t inflight_bytes)
{
    auto* trace = static_cast<CongestionTrace*>(state);

    trace->begin_inflight = inflight_bytes;
    trace->ack_open       = true;
    ++trace->begin_calls;
}

void trace_ack(void* state, utp_congestion_packet_info_t* packet, uint64_t, int32_t)
{
    auto* trace = static_cast<CongestionTrace*>(state);

    REQUIRE(packet != nullptr);
    REQUIRE(trace->ack_open);
    ++trace->ack_calls;
}

void trace_end(void* state, uint64_t)
{
    auto* trace = static_cast<CongestionTrace*>(state);

    REQUIRE(trace->ack_open);
    trace->ack_open = false;
    ++trace->end_calls;
}

const utp_congestion_ops_t kTraceCongestionOps = {
    nullptr, trace_cwnd, trace_rate, trace_begin, trace_sent, trace_ack,
    nullptr, nullptr,    trace_end,  nullptr,     nullptr,    nullptr,
};

}  // namespace

TEST_CASE("send control applies congestion admission and transaction callbacks", "[send_control][congestion]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packet     = make_packet(1u, 100u);
    CongestionTrace               trace      = {};
    utp_congestion_t              congestion = {&trace, &kTraceCongestionOps};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{1u, 1u}};
    const utp_ack_info_t          ack      = {1u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    trace.cwnd = 100u;
    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    utp_send_control_set_congestion(&control, &congestion);
    REQUIRE(utp_send_control_can_schedule_packet(&control, 100u));
    REQUIRE(utp_send_control_can_transmit_packet(&control, 100u));

    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(trace.sent_calls == 1u);
    REQUIRE(trace.sent_inflight == 0u);
    REQUIRE_FALSE(utp_send_control_can_transmit_packet(&control, 1u));

    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(trace.begin_calls == 1u);
    REQUIRE(trace.begin_inflight == 100u);
    REQUIRE(trace.ack_calls == 1u);
    REQUIRE(trace.end_calls == 1u);
    REQUIRE_FALSE(trace.ack_open);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control grows historical attempt indexes for repeated retransmissions", "[send_control][ack]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 100u);

    packet.frame_types = UINT32_C(0x01);
    REQUIRE(utp_send_control_init(&control, 1u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t packet_number = 1u; packet_number <= 20u; ++packet_number) {
        packet.packet_number = packet_number;
        packet.sent_time_us  = packet_number * 100u;
        REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_send_control_on_retransmission_timeout(&control) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_send_control_next_lost(&control) == &packet);
    }
    REQUIRE(packet.attempt_count == 20u);
    REQUIRE(control.attempt_capacity >= 20u);

    utp_send_control_forget_packet_attempts(&control, &packet);
    REQUIRE(packet.attempt_count == 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control supports an unbounded queue policy with fixed attempt batches", "[send_control][pool]")
{
    utp_send_control_t control = {};

    REQUIRE(utp_send_control_init(&control, SIZE_MAX, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.ledger.packet_limit == SIZE_MAX);
    REQUIRE(control.scheduled_packet_limit == SIZE_MAX);
    REQUIRE(control.attempt_block_size == 32u);
    REQUIRE(control.attempt_capacity == 32u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control records sent packets and applies an ACK", "[send_control]")
{
    utp_send_control_t            control = {};
    utp_packet_out_t              first   = make_packet(1u, 100u);
    utp_packet_out_t              second  = make_packet(2u, 200u);
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{2u, 2u}};
    const utp_ack_info_t          ack      = {2u, 50u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 4u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &first) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &second) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(first.attempt_count == 1u);
    REQUIRE(utp_send_control_largest_sent(&control) == 2u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 2u);

    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(result.ledger.acknowledged_packet_count == 1u);
    REQUIRE(result.ledger.largest_acknowledged_packet_number == 2u);
    REQUIRE(result.rtt_sample_valid);
    REQUIRE(result.rtt_sample_us == 750u);
    REQUIRE(TAILQ_FIRST(&acknowledged) == &second);
    REQUIRE(utp_send_control_largest_acked(&control) == 2u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 1u);
    REQUIRE(utp_send_control_srtt(&control) == 750u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("non-tracked packets still advance sent packet history", "[send_control][ack]")
{
    utp_send_control_t            control = {};
    utp_packet_out_t              packet  = make_packet(1u, 100u);
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{1u, 1u}};
    const utp_ack_info_t          ack      = {1u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    packet.local_flags = UTP_POL_NO_TRACK_ON_SEND;
    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_largest_sent(&control) == 1u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);
    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(result.ledger.acknowledged_packet_count == 0u);
    REQUIRE(utp_send_control_largest_acked(&control) == 1u);
    REQUIRE(TAILQ_EMPTY(&acknowledged));

    utp_send_control_cleanup(&control);
}

TEST_CASE("handshake retirement removes an Initial already queued for retransmission", "[send_control][handshake]")
{
    utp_send_control_t          control = {};
    utp_packet_out_t            initial = make_packet(1u, 100u);
    struct utp_packet_out_tailq retired;

    initial.frame_types = UINT32_C(0x01);
    initial.po_flags    = UTP_PO_HELLO;
    TAILQ_INIT(&retired);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &initial) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_retransmission_timeout(&control) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 1u);

    REQUIRE(utp_send_control_retire_handshake_packets(&control, 200u, &retired) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 0u);
    REQUIRE(TAILQ_FIRST(&retired) == &initial);
    TAILQ_REMOVE(&retired, &initial, po_next);

    utp_send_control_cleanup(&control);
}

TEST_CASE("handshake retirement clears flight bytes without reporting an ACK", "[send_control][handshake][congestion]")
{
    utp_send_control_t          control    = {};
    utp_packet_out_t            initial    = make_packet(1u, 100u);
    CongestionTrace             trace      = {};
    utp_congestion_t            congestion = {&trace, &kTraceCongestionOps};
    struct utp_packet_out_tailq retired;

    initial.frame_types = UINT32_C(0x01);
    initial.po_flags    = UTP_PO_HELLO;
    trace.cwnd          = 1000u;
    TAILQ_INIT(&retired);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    utp_send_control_set_congestion(&control, &congestion);
    REQUIRE(utp_send_control_on_packet_sent(&control, &initial) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 1u);

    REQUIRE(utp_send_control_retire_handshake_packets(&control, 200u, &retired) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);
    REQUIRE(trace.begin_calls == 0u);
    REQUIRE(trace.ack_calls == 0u);
    REQUIRE(trace.end_calls == 0u);
    REQUIRE(TAILQ_FIRST(&retired) == &initial);
    TAILQ_REMOVE(&retired, &initial, po_next);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control adopts a pending connection next packet number", "[send_control][packet_number]")
{
    utp_send_control_t            control = {};
    uint64_t                      packet_number;
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{1u, 2u}};
    const utp_ack_info_t          ack      = {2u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_adopt_next_packet_number(&control, 3u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_largest_sent(&control) == 2u);
    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_allocate_packet_number(&control, &packet_number) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(packet_number == 3u);
    REQUIRE(utp_send_control_adopt_next_packet_number(&control, 3u) == UTP_INTERNAL_ERROR_INVALID_ARGUMENT);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control adopts an unused pending packet number without sent history", "[send_control][packet_number]")
{
    utp_send_control_t control = {};

    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_adopt_next_packet_number(&control, 1u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_largest_sent(&control) == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control rejects an invalid ACK without changing pending packets", "[send_control]")
{
    utp_send_control_t            control = {};
    utp_packet_out_t              packet  = make_packet(1u, 100u);
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{2u, 2u}};
    const utp_ack_info_t          ack      = {2u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_PROTOCOL);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 1u);
    REQUIRE(utp_send_control_largest_acked(&control) == 0u);
    REQUIRE(TAILQ_EMPTY(&acknowledged));

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control rejects a sent packet without a timestamp", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 0u);

    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_INVALID_ARGUMENT);
    REQUIRE(utp_send_control_largest_sent(&control) == 0u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control schedules packets in FIFO order without ACK tracking", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   first   = make_packet(1u, 100u);
    utp_packet_out_t   second  = make_packet(2u, 200u);

    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_schedule_packet(&control, &first, true) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_schedule_packet(&control, &second, false) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_scheduled_packet_count(&control) == 2u);
    REQUIRE(utp_send_control_scheduled_bytes(&control) == 200u);
    REQUIRE((first.po_flags & UTP_PO_SCHED) != 0u);
    REQUIRE((first.local_flags & UTP_POL_TRACK_ON_SEND) != 0u);

    REQUIRE(utp_send_control_next_scheduled(&control) == &first);
    REQUIRE((first.po_flags & UTP_PO_SCHED) == 0u);
    REQUIRE(utp_send_control_scheduled_packet_count(&control) == 1u);
    REQUIRE(utp_send_control_next_scheduled(&control) == &second);
    REQUIRE(utp_send_control_next_scheduled(&control) == nullptr);
    REQUIRE(utp_send_control_scheduled_bytes(&control) == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control does not mutate a packet when its scheduling queue is full", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   first   = make_packet(1u, 100u);
    utp_packet_out_t   second  = make_packet(2u, 200u);

    REQUIRE(utp_send_control_init(&control, 1u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_schedule_packet(&control, &first, false) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_schedule_packet(&control, &second, true) == UTP_INTERNAL_ERROR_LIMIT);
    REQUIRE((second.po_flags & UTP_PO_SCHED) == 0u);
    REQUIRE((second.local_flags & UTP_POL_TRACK_ON_SEND) == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control rejects a packet that is still owned by a send queue", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 100u);

    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_schedule_packet(&control, &packet, true) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_STATE);
    REQUIRE(utp_send_control_scheduled_packet_count(&control) == 1u);
    REQUIRE((packet.po_flags & UTP_PO_SCHED) != 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control does not track a sent packet without TRACK_ON_SEND", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 100u);

    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_schedule_packet(&control, &packet, false) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_next_scheduled(&control) == &packet);
    packet.sent_time_us = 50u;
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);
    REQUIRE(packet.attempt_count == 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control moves FACK-lost retransmittable packets to the loss queue", "[send_control]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[5] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{5u, 5u}};
    const utp_ack_info_t          ack      = {5u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 5u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 1u);
    REQUIRE(utp_send_control_next_lost(&control) == &packets[0]);
    REQUIRE((packets[0].po_flags & (UTP_PO_LOSS_RECORDED | UTP_PO_RESET_PACKNO)) ==
            (UTP_PO_LOSS_RECORDED | UTP_PO_RESET_PACKNO));
    REQUIRE((packets[0].po_flags & UTP_PO_LOST) == 0u);
    packets[0].packet_number = 6u;
    packets[0].sent_time_us  = 2000u;
    REQUIRE(utp_send_control_on_packet_sent(&control, &packets[0]) == UTP_INTERNAL_ERROR_OK);
    REQUIRE((packets[0].po_flags & (UTP_PO_LOSS_RECORDED | UTP_PO_RESET_PACKNO)) == 0u);
    REQUIRE((packets[0].local_flags & UTP_POL_FACKED) == 0u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 4u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control applies the FACK threshold only after three higher packet numbers", "[send_control][loss]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[5] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               first_ranges[]  = {{4u, 4u}};
    utp_ack_range_t               second_ranges[] = {{5u, 5u}};
    const utp_ack_info_t          first_ack       = {4u, 0u, first_ranges, 1u, 1u};
    const utp_ack_info_t          second_ack      = {5u, 0u, second_ranges, 1u, 1u};
    utp_send_control_ack_result_t result          = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.packet_reordering_threshold == 3u);
    for (uint64_t number = 1u; number <= 5u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &first_ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 0u);
    REQUIRE((packets[0].po_flags & UTP_PO_LOSS_RECORDED) == 0u);  // packet gap: 3

    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &second_ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 1u);
    REQUIRE(utp_send_control_next_lost(&control) == &packets[0]);  // packet gap: 4
    REQUIRE((packets[1].po_flags & UTP_PO_LOSS_RECORDED) == 0u);   // packet gap: 3
    REQUIRE((packets[2].po_flags & UTP_PO_LOSS_RECORDED) == 0u);   // packet gap: 2

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control requires a greater acknowledged packet number before declaring loss", "[send_control][loss]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 100u);

    packet.frame_types = UINT32_C(0x01);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    control.largest_acked_packet_number = 1u;
    control.largest_acked_sent_time_us  = UINT64_C(10000);
    control.rtt_stats.scaled_srtt        = UINT64_C(100) << 3u;
    control.rtt_stats.latest             = 200u;

    REQUIRE(utp_send_control_detect_losses_at(&control, UINT64_C(10000)) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 0u);
    REQUIRE((packet.po_flags & UTP_PO_LOSS_RECORDED) == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control uses a conservative RACK loss delay", "[send_control][loss]")
{
    struct TimeLossCase {
        uint64_t srtt_us;
        uint64_t latest_rtt_us;
        uint64_t clock_granularity_us;
        uint64_t elapsed_us;
        bool     lost;
    };
    const TimeLossCase cases[] = {
        {100u, 200u, 1u, 225u, false},  // ceil(9 / 8 * max(100, 200))
        {100u, 200u, 1u, 226u, true},
        {200u, 100u, 1u, 225u, false},  // smoothed RTT exceeds latest RTT
        {200u, 100u, 1u, 226u, true},
        {100u, 100u, 300u, 300u, false},
        {100u, 100u, 300u, 301u, true},
        {0u, 0u, 1u, 1000u, false},
    };

    for (const TimeLossCase& test_case : cases) {
        utp_send_control_t control = {};
        utp_packet_out_t   packet  = make_packet(1u, 1000u);

        packet.frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
        control.largest_acked_packet_number = 2u;
        control.largest_acked_sent_time_us  = packet.sent_time_us + test_case.elapsed_us;
        control.rtt_stats.scaled_srtt        = test_case.srtt_us << 3u;
        control.rtt_stats.latest             = test_case.latest_rtt_us;
        control.pacer.clock_granularity_us   = (uint32_t)test_case.clock_granularity_us;

        REQUIRE(utp_send_control_detect_losses_at(&control, control.largest_acked_sent_time_us) ==
                UTP_INTERNAL_ERROR_OK);
        REQUIRE((utp_send_control_lost_packet_count(&control) != 0u) == test_case.lost);
        utp_send_control_cleanup(&control);
    }
}

TEST_CASE("send control time threshold detects loss despite a high packet threshold", "[send_control][loss]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 1000u);

    packet.frame_types = UINT32_C(0x01);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    control.packet_reordering_threshold = 64u;
    control.largest_acked_packet_number = 2u;
    control.largest_acked_sent_time_us  = 2126u;
    control.rtt_stats.scaled_srtt       = UINT64_C(1000) << 3u;
    control.pacer.clock_granularity_us  = 1u;

    REQUIRE(utp_send_control_detect_losses_at(&control, 3000u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_next_lost(&control) == &packet);
    REQUIRE(packet.loss_reasons == UTP_PACKET_LOSS_REASON_TIME_THRESHOLD);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control accepts a delayed ACK while a retransmission is rescheduled", "[send_control][ack]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[5] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               loss_ranges[]    = {{5u, 5u}};
    const utp_ack_info_t          loss_ack         = {5u, 0u, loss_ranges, 1u, 1u};
    utp_ack_range_t               delayed_ranges[] = {{1u, 1u}};
    const utp_ack_info_t          delayed_ack      = {1u, 0u, delayed_ranges, 1u, 1u};
    utp_send_control_ack_result_t result           = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 5u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_next_lost(&control) == &packets[0]);
    REQUIRE((packets[0].po_flags & UTP_PO_RESET_PACKNO) != 0u);
    REQUIRE(utp_send_control_reschedule_packet(&control, &packets[0]) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_scheduled_packet_count(&control) == 1u);

    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &delayed_ack, 1100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_scheduled_packet_count(&control) == 0u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 3u);
    REQUIRE(TAILQ_FIRST(&acknowledged) == &packets[0]);
    REQUIRE(packets[0].attempt_count == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control records a FACK loss later acknowledged by its original packet number",
          "[send_control][observation]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[5] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               loss_ranges[]    = {{5u, 5u}};
    utp_ack_range_t               delayed_ranges[] = {{1u, 1u}};
    const utp_ack_info_t          loss_ack         = {5u, 0u, loss_ranges, 1u, 1u};
    const utp_ack_info_t          delayed_ack      = {1u, 0u, delayed_ranges, 1u, 1u};
    utp_send_control_ack_result_t result           = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 5u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.packet_threshold_loss_packets == 1u);
    REQUIRE(control.observation.time_threshold_loss_packets == 0u);
    REQUIRE(control.observation.combined_threshold_loss_packets == 0u);
    REQUIRE(packets[0].loss_original_packet_number == 1u);
    REQUIRE(packets[0].loss_largest_acked_packet_number == 5u);
    REQUIRE(utp_send_control_next_lost(&control) == &packets[0]);
    packets[0].packet_number = 6u;
    packets[0].sent_time_us  = 1050u;
    REQUIRE(utp_send_control_on_packet_sent(&control, &packets[0]) == UTP_INTERNAL_ERROR_OK);
    control.largest_acked_packet_number = 6u;

    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &delayed_ack, 1100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.spurious_packet_threshold_loss_packets == 1u);
    REQUIRE(control.observation.spurious_time_threshold_loss_packets == 0u);
    REQUIRE(control.observation.spurious_combined_threshold_loss_packets == 0u);
    REQUIRE(control.observation.reorder_depth_max == 4u);
    REQUIRE(control.packet_reordering_threshold == 4u);
    REQUIRE(control.observation.late_ack_delay_max_us == 100u);
    REQUIRE(utp_send_control_reorder_depth_percentile(&control, 500u) == 4u);
    REQUIRE(utp_send_control_reorder_depth_percentile(&control, 950u) == 4u);
    REQUIRE(utp_send_control_late_ack_delay_percentile(&control, 500u) == 64u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 3u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control records a time-threshold loss later acknowledged by its original packet number",
          "[send_control][observation]")
{
    utp_send_control_t            control = {};
    utp_packet_out_t              first   = make_packet(1u, 100u);
    utp_packet_out_t              second  = make_packet(2u, 2000u);
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               loss_ranges[]    = {{2u, 2u}};
    utp_ack_range_t               delayed_ranges[] = {{1u, 1u}};
    const utp_ack_info_t          loss_ack         = {2u, 0u, loss_ranges, 1u, 1u};
    const utp_ack_info_t          delayed_ack      = {1u, 0u, delayed_ranges, 1u, 1u};
    utp_send_control_ack_result_t result           = {};

    first.frame_types  = UINT32_C(0x01);
    second.frame_types = UINT32_C(0x01);
    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 4u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &first) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &second) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 3000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.packet_threshold_loss_packets == 0u);
    REQUIRE(control.observation.time_threshold_loss_packets == 1u);
    REQUIRE(control.observation.combined_threshold_loss_packets == 0u);
    REQUIRE(first.loss_original_packet_number == 1u);
    REQUIRE(first.loss_largest_acked_packet_number == 2u);
    REQUIRE(utp_send_control_next_lost(&control) == &first);
    first.packet_number = 3u;
    first.sent_time_us  = 3050u;
    REQUIRE(utp_send_control_on_packet_sent(&control, &first) == UTP_INTERNAL_ERROR_OK);

    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &delayed_ack, 3100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.spurious_packet_threshold_loss_packets == 0u);
    REQUIRE(control.observation.spurious_time_threshold_loss_packets == 1u);
    REQUIRE(control.observation.spurious_combined_threshold_loss_packets == 0u);
    REQUIRE(control.observation.reorder_depth_max == 1u);
    REQUIRE(control.packet_reordering_threshold == 3u);
    REQUIRE(control.time_reordering_steps == 1u);
    REQUIRE(control.observation.late_ack_delay_max_us == 100u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control increases time tolerance once per loss ACK watermark", "[send_control][loss]")
{
    utp_send_control_t control = {};
    utp_packet_out_t packets[] = {make_packet(1u, 100u), make_packet(2u, 200u), make_packet(3u, 2000u)};
    struct utp_packet_out_tailq acknowledged;
    utp_ack_range_t loss_ranges[] = {{3u, 3u}};
    utp_ack_range_t delayed_ranges[] = {{1u, 2u}};
    const utp_ack_info_t loss_ack = {3u, 0u, loss_ranges, 1u, 1u};
    const utp_ack_info_t delayed_ack = {2u, 0u, delayed_ranges, 1u, 1u};
    utp_send_control_ack_result_t result = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 4u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (auto& packet : packets) {
        packet.frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 3000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.time_threshold_loss_packets == 2u);
    control.recovery_rounds_without_spurious = 31u;
    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &delayed_ack, 3100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.spurious_time_threshold_loss_packets == 2u);
    REQUIRE(control.time_reordering_steps == 1u);
    REQUIRE(control.recovery_rounds_without_spurious == 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control does not learn reordering from an acknowledged retransmission", "[send_control][loss]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[5] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               loss_ranges[]  = {{5u, 5u}};
    utp_ack_range_t               retry_ranges[] = {{6u, 6u}};
    const utp_ack_info_t          loss_ack       = {5u, 0u, loss_ranges, 1u, 1u};
    const utp_ack_info_t          retry_ack      = {6u, 0u, retry_ranges, 1u, 1u};
    utp_send_control_ack_result_t result          = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 5u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_next_lost(&control) == &packets[0]);
    packets[0].packet_number = 6u;
    packets[0].sent_time_us  = 1050u;
    REQUIRE(utp_send_control_on_packet_sent(&control, &packets[0]) == UTP_INTERNAL_ERROR_OK);

    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &retry_ack, 1100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.packet_reordering_threshold == 3u);
    REQUIRE(control.observation.spurious_packet_threshold_loss_packets == 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control records a combined threshold loss later acknowledged by its original packet number",
          "[send_control][observation]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[5] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               loss_ranges[]    = {{5u, 5u}};
    utp_ack_range_t               delayed_ranges[] = {{1u, 1u}};
    const utp_ack_info_t          loss_ack         = {5u, 0u, loss_ranges, 1u, 1u};
    const utp_ack_info_t          delayed_ack      = {1u, 0u, delayed_ranges, 1u, 1u};
    const uint64_t                sent_times[]     = {100u, 2100u, 2200u, 2300u, 3000u};
    utp_send_control_ack_result_t result           = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 5u; ++number) {
        packets[number - 1u]             = make_packet(number, sent_times[number - 1u]);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 4000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.packet_threshold_loss_packets == 0u);
    REQUIRE(control.observation.time_threshold_loss_packets == 0u);
    REQUIRE(control.observation.combined_threshold_loss_packets == 1u);
    REQUIRE(packets[0].loss_original_packet_number == 1u);
    REQUIRE(packets[0].loss_largest_acked_packet_number == 5u);
    REQUIRE(utp_send_control_next_lost(&control) == &packets[0]);
    packets[0].packet_number = 6u;
    packets[0].sent_time_us  = 4050u;
    REQUIRE(utp_send_control_on_packet_sent(&control, &packets[0]) == UTP_INTERNAL_ERROR_OK);

    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &delayed_ack, 4100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.spurious_packet_threshold_loss_packets == 0u);
    REQUIRE(control.observation.spurious_time_threshold_loss_packets == 0u);
    REQUIRE(control.observation.spurious_combined_threshold_loss_packets == 1u);
    REQUIRE(control.observation.reorder_depth_max == 4u);
    REQUIRE(control.packet_reordering_threshold == 4u);
    REQUIRE(control.observation.late_ack_delay_max_us == 100u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 3u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control caps adaptive reordering and keeps it connection local", "[send_control][loss]")
{
    utp_send_control_t            control     = {};
    utp_send_control_t            other       = {};
    utp_packet_out_t              packets[70] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               loss_ranges[]    = {{70u, 70u}};
    utp_ack_range_t               delayed_ranges[] = {{1u, 1u}};
    const utp_ack_info_t          loss_ack         = {70u, 0u, loss_ranges, 1u, 1u};
    const utp_ack_info_t          delayed_ack      = {1u, 0u, delayed_ranges, 1u, 1u};
    utp_send_control_ack_result_t result           = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 80u, UINT32_C(0x01), 80u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_init(&other, 2u, UINT32_C(0x01), 2u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 70u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &loss_ack, 10000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.packet_reordering_threshold == 3u);
    TAILQ_INIT(&acknowledged);
    result = {};
    REQUIRE(utp_send_control_on_ack(&control, &delayed_ack, 10100u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.observation.reorder_depth_max == 69u);
    REQUIRE(control.packet_reordering_threshold == 64u);
    REQUIRE(other.packet_reordering_threshold == 3u);

    utp_send_control_cleanup(&other);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control adapts time tolerance with a bounded RTT-scaled window", "[send_control][loss]")
{
    struct TimeCase {
        uint64_t min_rtt;
        uint64_t srtt;
        uint32_t steps;
        uint64_t send_gap;
        bool lost;
    };
    const TimeCase cases[] = {
        {100u, 200u, 1u, 250u, false},
        {100u, 200u, 1u, 251u, true},
        {100u, 200u, 16u, 425u, false}, // 225 base + 200 cap
        {100u, 200u, 16u, 426u, true},
        {0u, 200u, 16u, 225u, false},
    };
    for (const TimeCase& item : cases) {
        utp_send_control_t control = {};
        utp_packet_out_t packet = make_packet(1u, 1000u);
        packet.frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
        control.packet_reordering_threshold = 64u;
        control.largest_acked_packet_number = 2u;
        control.largest_acked_sent_time_us = packet.sent_time_us + item.send_gap;
        control.rtt_stats.scaled_srtt = item.srtt << 3u;
        control.rtt_stats.latest = item.srtt;
        control.rtt_stats.minimum = item.min_rtt;
        control.time_reordering_steps = item.steps;
        control.pacer.clock_granularity_us = 1u;
        REQUIRE(utp_send_control_detect_losses_at(&control, 3000u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE((utp_send_control_lost_packet_count(&control) != 0u) == item.lost);
        utp_send_control_cleanup(&control);
    }
}

TEST_CASE("send control gradually decays adaptive thresholds after recovery rounds", "[send_control][loss]")
{
    utp_send_control_t control = {};
    utp_packet_out_t packets[32] = {};
    REQUIRE(utp_send_control_init(&control, 40u, UINT32_C(0x01), 40u, 100u) == UTP_INTERNAL_ERROR_OK);
    control.packet_reordering_threshold = 6u;
    control.time_reordering_steps = 2u;
    for (uint64_t i = 0u; i < 32u; ++i) {
        packets[i] = make_packet(i + 1u, (i + 1u) * 100u);
        packets[i].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[i]) == UTP_INTERNAL_ERROR_OK);
        control.largest_acked_packet_number = i + 8u;
        REQUIRE(utp_send_control_detect_losses_at(&control, 10000u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_send_control_next_lost(&control) == &packets[i]);
        if (i < 31u) {
            REQUIRE(control.packet_reordering_threshold == 6u);
            REQUIRE(control.time_reordering_steps == 2u);
        }
    }
    REQUIRE(control.packet_reordering_threshold == 5u);
    REQUIRE(control.time_reordering_steps == 1u);
    REQUIRE(control.recovery_rounds_without_spurious == 0u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control returns lost MTU probes and non-retransmittable packets for release", "[send_control]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[6] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{6u, 6u}};
    const utp_ack_info_t          ack      = {6u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 6u; ++number) {
        packets[number - 1u] = make_packet(number, number * 100u);
        if (number == 1u) {
            packets[number - 1u].po_flags = UTP_PO_MTU_PROBE;
        }
        if (number != 2u) {
            packets[number - 1u].frame_types = UINT32_C(0x01);
        }
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }

    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 0u);
    REQUIRE(utp_send_control_discarded_packet_count(&control) == 2u);
    REQUIRE(utp_send_control_next_discarded(&control) == &packets[0]);
    REQUIRE(utp_send_control_next_discarded(&control) == &packets[1]);
    REQUIRE((packets[0].po_flags & (UTP_PO_UNACKED | UTP_PO_LOST)) == 0u);

    utp_send_control_cleanup(&control);
}

TEST_CASE("send control detects send-time loss once without a FACK signal", "[send_control]")
{
    utp_send_control_t            control    = {};
    utp_packet_out_t              packets[4] = {};
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               first_ranges[]  = {{2u, 2u}};
    utp_ack_range_t               second_ranges[] = {{4u, 4u}};
    const utp_ack_info_t          first_ack       = {2u, 0u, first_ranges, 1u, 1u};
    const utp_ack_info_t          second_ack      = {4u, 0u, second_ranges, 1u, 1u};
    utp_send_control_ack_result_t result          = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 8u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t number = 1u; number <= 2u; ++number) {
        packets[number - 1u]             = make_packet(number, number * 100u);
        packets[number - 1u].frame_types = UINT32_C(0x01);
        REQUIRE(utp_send_control_on_packet_sent(&control, &packets[number - 1u]) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(utp_send_control_on_ack(&control, &first_ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);

    packets[2]             = make_packet(3u, 300u);
    packets[2].frame_types = UINT32_C(0x01);
    packets[3]             = make_packet(4u, 2000u);
    packets[3].frame_types = UINT32_C(0x01);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packets[2]) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packets[3]) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_ack(&control, &second_ack, 3000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 2u);
    REQUIRE((packets[0].local_flags & UTP_POL_FACKED) == 0u);
    REQUIRE((packets[2].local_flags & UTP_POL_FACKED) == 0u);
    REQUIRE(utp_send_control_detect_losses(&control) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 2u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control applies bounded handshake, TLP, and RTO delays", "[send_control]")
{
    utp_send_control_t control = {};

    REQUIRE(utp_send_control_init(&control, 4u, UINT32_C(0x01), 16u, 100000u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_calculate_handshake_delay(&control) == 150000u);
    REQUIRE(utp_send_control_calculate_handshake_delay(&control) == 300000u);
    REQUIRE(utp_send_control_calculate_rto(&control) == 500000u);
    REQUIRE(utp_rtt_stats_update(&control.rtt_stats, 10000u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_calculate_tlp_delay(&control) == 115000u);
    REQUIRE(utp_send_control_calculate_rto(&control) == 200000u);

    control.consecutive_rto_count = 10u;
    REQUIRE(utp_send_control_calculate_rto(&control) == 60000000u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control prioritizes handshake, loss, TLP, and RTO retransmission modes", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   packet  = make_packet(1u, 100u);

    packet.frame_types = UINT32_C(0x01);
    packet.po_flags    = UTP_PO_HELLO;
    REQUIRE(utp_send_control_init(&control, 4u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_retransmission_mode(&control) == UTP_SEND_CONTROL_RETRANSMISSION_HANDSHAKE);

    utp_send_control_set_connected(&control, true);
    utp_send_control_set_loss_pending(&control, true);
    REQUIRE(utp_send_control_retransmission_mode(&control) == UTP_SEND_CONTROL_RETRANSMISSION_LOSS);
    utp_send_control_set_loss_pending(&control, false);
    REQUIRE(utp_send_control_retransmission_mode(&control) == UTP_SEND_CONTROL_RETRANSMISSION_TLP);
    control.tlp_count = 2u;
    REQUIRE(utp_send_control_retransmission_mode(&control) == UTP_SEND_CONTROL_RETRANSMISSION_RTO);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control timeout moves every retransmittable packet to the loss queue", "[send_control]")
{
    utp_send_control_t control = {};
    utp_packet_out_t   first   = make_packet(1u, 100u);
    utp_packet_out_t   second  = make_packet(2u, 200u);

    first.frame_types  = UINT32_C(0x01);
    second.frame_types = UINT32_C(0x01);
    REQUIRE(utp_send_control_init(&control, 4u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &first) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &second) == UTP_INTERNAL_ERROR_OK);
    utp_send_control_set_connected(&control, true);
    control.tlp_count = 2u;

    REQUIRE(utp_send_control_on_retransmission_timeout(&control) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.consecutive_rto_count == 1u);
    REQUIRE(utp_send_control_unacked_packet_count(&control) == 0u);
    REQUIRE(utp_send_control_lost_packet_count(&control) == 2u);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control resets retransmission backoff after ACK progress", "[send_control]")
{
    utp_send_control_t            control = {};
    utp_packet_out_t              packet  = make_packet(1u, 100u);
    struct utp_packet_out_tailq   acknowledged;
    utp_ack_range_t               ranges[] = {{1u, 1u}};
    const utp_ack_info_t          ack      = {1u, 0u, ranges, 1u, 1u};
    utp_send_control_ack_result_t result   = {};

    TAILQ_INIT(&acknowledged);
    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_on_packet_sent(&control, &packet) == UTP_INTERNAL_ERROR_OK);
    control.consecutive_rto_count          = 3u;
    control.handshake_retransmission_count = 2u;
    control.tlp_count                      = 1u;
    control.loss_pending                   = true;

    REQUIRE(utp_send_control_on_ack(&control, &ack, 1000u, &acknowledged, &result) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(control.consecutive_rto_count == 0u);
    REQUIRE(control.handshake_retransmission_count == 0u);
    REQUIRE(control.tlp_count == 0u);
    REQUIRE_FALSE(control.loss_pending);
    utp_send_control_cleanup(&control);
}

TEST_CASE("send control allocates packet numbers without reuse", "[send_control]")
{
    utp_send_control_t control = {};
    uint64_t           first   = 0u;
    uint64_t           second  = 0u;

    REQUIRE(utp_send_control_init(&control, 2u, UINT32_C(0x01), 16u, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_allocate_packet_number(&control, &first) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_allocate_packet_number(&control, &second) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(first == 1u);
    REQUIRE(second == 2u);
    utp_send_control_cleanup(&control);
}
