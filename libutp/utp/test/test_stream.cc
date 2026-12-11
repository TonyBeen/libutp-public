#define CATCH_CONFIG_MAIN

#include <array>
#include <cstring>
#include <vector>

#include <catch2/catch.hpp>

extern "C" {
#include <utp/context.h>

#include "connection/connection.h"
}

#include "connection_test_util.h"

namespace {

utp_address_t loopback_address(uint16_t port)
{
    utp_address_t address = {};

    REQUIRE(utp_address_parse(&address, "127.0.0.1", port) == UTP_INTERNAL_ERROR_OK);
    return address;
}

void init_writable_stream(utp_stream_t* stream, utp_send_block_pool_t* pool, uint16_t block_capacity,
                          size_t send_buffer_capacity)
{
    REQUIRE(stream != nullptr);
    REQUIRE(pool != nullptr);
    REQUIRE(utp_send_block_pool_init(pool, nullptr, block_capacity) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(stream, 0u);
    stream->send_block_pool      = pool;
    stream->send_buffer_capacity = send_buffer_capacity;
}

void cleanup_writable_stream(utp_stream_t* stream, utp_send_block_pool_t* pool)
{
    REQUIRE(stream != nullptr);
    REQUIRE(pool != nullptr);
    utp_stream_cleanup(stream);
    utp_send_block_pool_cleanup(pool);
}

utp_packet_in_t* stream_frame_packet(utp_packet_in_pool_t* pool, uint32_t stream_id, uint64_t offset, const char* data,
                                     bool fin, utp_frame_stream_t* decoded)
{
    utp_packet_in_t*         packet = nullptr;
    const size_t             length = std::strlen(data);
    const utp_frame_stream_t frame = {static_cast<uint8_t>(fin ? UTP_STREAM_FLAG_FIN : UTP_STREAM_FLAG_NONE), stream_id,
                                      offset, reinterpret_cast<const uint8_t*>(data), static_cast<uint16_t>(length)};

    REQUIRE(decoded != nullptr);
    REQUIRE(utp_packet_in_pool_acquire(pool, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_frame_stream_encode(packet->data, packet->capacity, &frame) == UTP_INTERNAL_ERROR_OK);
    packet->length = UTP_FRAME_STREAM_HEADER_SIZE + frame.data_length;
    REQUIRE(utp_frame_stream_decode(decoded, packet->data, packet->length) == UTP_INTERNAL_ERROR_OK);
    return packet;
}

void transfer_next_packet(utp_connection_t* sender, utp_connection_t* receiver, const utp_address_t* sender_address,
                          uint64_t now_us, utp_packet_in_pool_t* receive_pool)
{
    utp_packet_out_t* packet = utp_connection_next_packet_to_send(sender);
    utp_packet_in_t*  wire   = nullptr;
    size_t            length;

    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_in_pool_acquire(receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == packet->data_size);
    wire->length = static_cast<uint16_t>(length);
    REQUIRE(utp_connection_on_packet_sent(sender, packet, now_us) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_in_received(receiver, wire, sender_address, now_us) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(wire);
}

utp_internal_error_t transfer_control_payload(utp_connection_t* sender, utp_connection_t* receiver,
                                              const utp_address_t* sender_address, const uint8_t* payload,
                                              size_t payload_length, uint64_t now_us,
                                              utp_packet_in_pool_t* receive_pool)
{
    utp_packet_out_t*    packet;
    utp_packet_in_t*     wire = nullptr;
    size_t               length;
    utp_internal_error_t error;

    REQUIRE(utp_connection_queue_packet(sender, UTP_PACKET_TYPE_CTRL, payload, payload_length, false) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(sender);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_in_pool_acquire(receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &length) == UTP_INTERNAL_ERROR_OK);
    wire->length = static_cast<uint16_t>(length);
    REQUIRE(utp_connection_on_packet_sent(sender, packet, now_us) == UTP_INTERNAL_ERROR_OK);
    error = utp_connection_on_packet_in_received(receiver, wire, sender_address, now_us);
    utp_packet_in_release(wire);
    return error;
}

const uint8_t* first_packet_frame(utp_packet_out_t* packet, uint8_t* out_frame_type, size_t* out_frame_length)
{
    utp_packet_view_t view         = {};
    size_t            offset       = 0u;
    const uint8_t*    frame        = nullptr;
    uint8_t           frame_type   = 0u;
    size_t            frame_length = 0u;

    REQUIRE(packet != nullptr);
    REQUIRE(out_frame_type != nullptr);
    REQUIRE(out_frame_length != nullptr);
    REQUIRE(utp_packet_view_decode(&view, packet->raw_data, packet->data_size) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) == UTP_INTERNAL_ERROR_OK);
    *out_frame_type   = frame_type;
    *out_frame_length = frame_length;
    return frame;
}

const uint8_t* packet_frame_of_type(utp_packet_out_t* packet, uint8_t requested_type, size_t* out_frame_length)
{
    utp_packet_view_t view   = {};
    size_t            offset = 0u;

    REQUIRE(packet != nullptr);
    REQUIRE(out_frame_length != nullptr);
    REQUIRE(utp_packet_view_decode(&view, packet->raw_data, packet->data_size) == UTP_INTERNAL_ERROR_OK);
    while (offset < view.payload_length) {
        const uint8_t* frame        = nullptr;
        uint8_t        frame_type   = UTP_FRAME_TYPE_INVALID;
        size_t         frame_length = 0u;

        REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) ==
                UTP_INTERNAL_ERROR_OK);
        if (frame_type == requested_type) {
            *out_frame_length = frame_length;
            return frame;
        }
    }
    return nullptr;
}

struct stream_callback_probe {
    int32_t closed_count;
};

struct incoming_terminal_probe {
    int32_t incoming_count;
    int32_t closed_count;
    bool    reset_visible;
    bool    read_cancelled;
    bool    write_cancelled;
};

void on_stream_closed(utp_stream_t* stream, void* user_data)
{
    auto* probe = static_cast<stream_callback_probe*>(user_data);

    REQUIRE(stream != nullptr);
    ++probe->closed_count;
}

void on_incoming_terminal_closed(utp_stream_t* stream, void* user_data)
{
    auto* probe = static_cast<incoming_terminal_probe*>(user_data);

    REQUIRE(stream != nullptr);
    ++probe->closed_count;
}

void on_incoming_terminal(utp_connection_t* connection, utp_stream_t* stream, void* user_data)
{
    auto*   probe = static_cast<incoming_terminal_probe*>(user_data);
    uint8_t byte;
    size_t  length = 0u;

    REQUIRE(connection != nullptr);
    REQUIRE(stream != nullptr);
    ++probe->incoming_count;
    probe->reset_visible = stream->peer_reset;
    probe->read_cancelled =
        utp_stream_read(stream, &byte, sizeof(byte), &length) == UTP_STATUS_CANCELLED && length == 0u;
    utp_stream_set_on_closed(stream, on_incoming_terminal_closed, probe);
    REQUIRE(utp_stream_reset(stream, UTP_PROTOCOL_STOP_SENDING_CANCELLED) == UTP_STATUS_OK);
}

void on_incoming_stopped(utp_connection_t* connection, utp_stream_t* stream, void* user_data)
{
    auto* probe = static_cast<incoming_terminal_probe*>(user_data);

    REQUIRE(connection != nullptr);
    REQUIRE(stream != nullptr);
    ++probe->incoming_count;
    probe->write_cancelled =
        utp_stream_write(stream, "x", 1u) == UTP_STATUS_CANCELLED && stream->peer_stop_sending_received;
}

}  // namespace

TEST_CASE("stream releases a dynamically sized set of out-of-order send acknowledgements", "[stream][send]")
{
    utp_stream_t stream = {};

    utp_stream_init(&stream, 0u);
    stream.send_buffer_length   = 128u;
    stream.send_in_flight_bytes = 128u;

    // Insert 64 disjoint ranges before their preceding bytes are acknowledged.
    for (uint64_t offset = 1u; offset < 128u; offset += 2u) {
        REQUIRE(utp_stream_on_packet_acked_range(&stream, offset, 1u) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(stream.send_ack_ranges.count == 64u);
    REQUIRE(stream.send_buffer_length == 128u);

    // Filling each gap must merge and retire the newly contiguous prefix immediately.
    for (uint64_t offset = 0u; offset < 128u; offset += 2u) {
        REQUIRE(utp_stream_on_packet_acked_range(&stream, offset, 1u) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(stream.send_ack_ranges.count == 0u);
    REQUIRE(stream.send_buffer_length == 0u);
    REQUIRE(stream.send_in_flight_bytes == 0u);

    utp_stream_cleanup(&stream);
}

TEST_CASE("stream closed callback follows terminal state", "[stream][callback]")
{
    utp_packet_in_pool_t  pool                                       = {};
    utp_stream_t          receive                                    = {};
    utp_frame_stream_t    frame                                      = {};
    utp_packet_in_t*      packet                                     = nullptr;
    stream_callback_probe receive_probe                              = {};
    uint8_t               payload[UTP_FRAME_STREAM_HEADER_SIZE + 1u] = {};
    uint8_t               read_buffer[8]                             = {};
    size_t                payload_length                             = 0u;
    size_t                read_length                                = 0u;
    uint32_t              stream_data_size                           = 0u;
    uint64_t              stream_offset                              = 0u;
    bool                  fin                                        = false;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&receive, 0u);
    utp_stream_set_on_closed(&receive, on_stream_closed, &receive_probe);
    packet = stream_frame_packet(&pool, 0u, 0u, "hello", true, &frame);
    REQUIRE(utp_stream_on_frame_packet(&receive, &frame, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(receive_probe.closed_count == 0);
    REQUIRE(utp_stream_close_internal(&receive) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_build_frame(&receive, payload, sizeof(payload), &payload_length, &stream_data_size,
                                   &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_data_size == 0u);
    REQUIRE(fin);
    REQUIRE(utp_stream_commit_built_frame(&receive, stream_data_size, fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_read_internal(&receive, read_buffer, sizeof(read_buffer), &read_length, &fin) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(read_length == 5u);
    REQUIRE(receive_probe.closed_count == 1);

    utp_stream_cleanup(&receive);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream reassembles out-of-order frames and reports FIN after data is consumed", "[stream]")
{
    utp_packet_in_pool_t pool       = {};
    utp_stream_t         stream     = {};
    uint8_t              buffer[16] = {};
    size_t               length     = 0u;
    bool                 fin        = false;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 2u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_WOULD_BLOCK);
    REQUIRE(length == 0u);
    REQUIRE_FALSE(fin);
    {
        utp_frame_stream_t tail    = {};
        utp_frame_stream_t head    = {};
        utp_packet_in_t*   tail_in = stream_frame_packet(&pool, 0u, 5u, "world", true, &tail);
        utp_packet_in_t*   head_in = stream_frame_packet(&pool, 0u, 0u, "hello", false, &head);

        REQUIRE(utp_stream_on_frame_packet(&stream, &tail, tail_in) == UTP_INTERNAL_ERROR_OK);
        utp_packet_in_release(tail_in);
        REQUIRE(utp_stream_readable_bytes(&stream) == 0u);
        REQUIRE(utp_stream_on_frame_packet(&stream, &head, head_in) == UTP_INTERNAL_ERROR_OK);
        utp_packet_in_release(head_in);
    }
    REQUIRE(utp_stream_readable_bytes(&stream) == 10u);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == 10u);
    REQUIRE(std::memcmp(buffer, "helloworld", 10u) == 0);
    REQUIRE_FALSE(fin);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(length == 0u);
    REQUIRE(fin);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream rejects data and RESET beyond a FIN final offset", "[stream][fin][reset]")
{
    utp_packet_in_pool_t pool      = {};
    utp_stream_t         stream    = {};
    utp_frame_stream_t   fin_frame = {};
    utp_frame_stream_t   overflow  = {};
    utp_packet_in_t*     fin_packet;
    utp_packet_in_t*     overflow_packet;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 2u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    fin_packet = stream_frame_packet(&pool, 0u, 0u, "abc", true, &fin_frame);
    REQUIRE(utp_stream_on_frame_packet(&stream, &fin_frame, fin_packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(fin_packet);
    REQUIRE(stream.peer_final_size_known);
    REQUIRE(stream.peer_final_size == 3u);

    overflow_packet = stream_frame_packet(&pool, 0u, 3u, "d", false, &overflow);
    REQUIRE(utp_stream_on_frame_packet(&stream, &overflow, overflow_packet) == UTP_INTERNAL_ERROR_PROTOCOL);
    utp_packet_in_release(overflow_packet);
    REQUIRE(utp_stream_on_peer_reset(&stream, 4u) == UTP_INTERNAL_ERROR_PROTOCOL);
    REQUIRE(utp_stream_on_peer_reset(&stream, 3u) == UTP_INTERNAL_ERROR_OK);

    utp_stream_cleanup(&stream);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream packet-backed fragments keep packet_in referenced until consumed", "[stream][packet_in]")
{
    utp_packet_in_pool_t     pool       = {};
    utp_packet_in_t*         packet     = nullptr;
    utp_stream_t             stream     = {};
    uint8_t                  buffer[16] = {};
    size_t                   length     = 0u;
    bool                     fin        = false;
    const char*              data       = "hello";
    const utp_frame_stream_t frame      = {UTP_STREAM_FLAG_NONE, 0u, 0u, reinterpret_cast<const uint8_t*>(data), 5u};
    utp_frame_stream_t       decoded    = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_frame_stream_encode(packet->data, packet->capacity, &frame) == UTP_INTERNAL_ERROR_OK);
    packet->length = UTP_FRAME_STREAM_HEADER_SIZE + frame.data_length;
    REQUIRE(utp_frame_stream_decode(&decoded, packet->data, packet->length) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(packet->ref_count == 2u);
    utp_packet_in_release(packet);
    REQUIRE(packet->in_use);
    REQUIRE(packet->ref_count == 1u);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == 5u);
    REQUIRE(std::memcmp(buffer, data, length) == 0);
    REQUIRE_FALSE(fin);
    REQUIRE_FALSE(packet->in_use);
    REQUIRE(packet->ref_count == 0u);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream packet-backed fragments accept payloads larger than the 1280 MTU floor", "[stream][packet_in]")
{
    static constexpr size_t  payload_length = 1464u;
    utp_packet_in_pool_t     pool           = {};
    utp_packet_in_t*         packet         = nullptr;
    utp_stream_t             stream         = {};
    std::vector<uint8_t>     payload(payload_length, 0xabu);
    const utp_frame_stream_t frame   = {UTP_STREAM_FLAG_NONE, 0u, 0u, payload.data(),
                                        static_cast<uint16_t>(payload.size())};
    utp_frame_stream_t       decoded = {};
    utp_stream_read_view_t   view    = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 2048u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_frame_stream_encode(packet->data, packet->capacity, &frame) == UTP_INTERNAL_ERROR_OK);
    packet->length = UTP_FRAME_STREAM_HEADER_SIZE + frame.data_length;
    REQUIRE(utp_frame_stream_decode(&decoded, packet->data, packet->length) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(view.length == payload.size());
    REQUIRE(view.data == decoded.data);
    REQUIRE(std::memcmp(view.data, payload.data(), payload.size()) == 0);
    REQUIRE(utp_stream_commit_read_view_internal(&stream, view.offset, view.length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE_FALSE(packet->in_use);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream read views consume packet-backed fragments without copying", "[stream][read_view][packet_in]")
{
    utp_packet_in_pool_t     pool    = {};
    utp_packet_in_t*         packet  = nullptr;
    utp_stream_t             stream  = {};
    const char*              data    = "hello";
    const utp_frame_stream_t frame   = {UTP_STREAM_FLAG_FIN, 0u, 0u, reinterpret_cast<const uint8_t*>(data), 5u};
    utp_frame_stream_t       decoded = {};
    utp_stream_read_view_t   view    = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_frame_stream_encode(packet->data, packet->capacity, &frame) == UTP_INTERNAL_ERROR_OK);
    packet->length = UTP_FRAME_STREAM_HEADER_SIZE + frame.data_length;
    REQUIRE(utp_frame_stream_decode(&decoded, packet->data, packet->length) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(packet->in_use);
    REQUIRE(packet->ref_count == 1u);

    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(view.offset == 0u);
    REQUIRE(view.length == 5u);
    REQUIRE(view.fin);
    REQUIRE(view.data == decoded.data);
    REQUIRE(std::memcmp(view.data, data, view.length) == 0);
    REQUIRE(utp_stream_commit_read_view_internal(&stream, view.offset, 2u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(packet->in_use);
    REQUIRE(packet->ref_count == 1u);

    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(view.offset == 2u);
    REQUIRE(view.length == 3u);
    REQUIRE(view.fin);
    REQUIRE(std::memcmp(view.data, data + 2u, view.length) == 0);
    REQUIRE(utp_stream_commit_read_view_internal(&stream, view.offset, view.length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE_FALSE(packet->in_use);
    REQUIRE(packet->ref_count == 0u);

    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_CLOSED);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream read view delivers and consumes a standalone FIN", "[stream][read_view][fin]")
{
    utp_stream_t             stream = {};
    utp_stream_read_view_t   view   = {};
    const utp_frame_stream_t frame  = {UTP_STREAM_FLAG_FIN, 0u, 0u, nullptr, 0u};

    utp_stream_init(&stream, 0u);
    REQUIRE(utp_stream_on_frame(&stream, &frame) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(view.offset == 0u);
    REQUIRE(view.data == nullptr);
    REQUIRE(view.length == 0u);
    REQUIRE(view.fin);
    REQUIRE(utp_stream_commit_read_view_internal(&stream, view.offset, view.length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_CLOSED);
}

TEST_CASE("stream read view joins a FIN received before the final data", "[stream][read_view][fin]")
{
    utp_packet_in_pool_t   pool    = {};
    utp_packet_in_t*       packet  = nullptr;
    utp_stream_t           stream  = {};
    utp_frame_stream_t     decoded = {};
    utp_stream_read_view_t view    = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 2u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    packet = stream_frame_packet(&pool, 0u, 5u, "", true, &decoded);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(stream.peer_fin);
    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_WOULD_BLOCK);

    packet = stream_frame_packet(&pool, 0u, 0u, "hello", false, &decoded);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(view.offset == 0u);
    REQUIRE(view.length == 5u);
    REQUIRE(view.fin);
    REQUIRE(std::memcmp(view.data, "hello", view.length) == 0);
    REQUIRE(utp_stream_commit_read_view_internal(&stream, view.offset, view.length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_acquire_read_view_internal(&stream, &view) == UTP_INTERNAL_ERROR_CLOSED);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream write credit includes in-flight bytes until ACKed", "[stream]")
{
    utp_stream_t                                                                                stream           = {};
    utp_send_block_pool_t                                                                       pool             = {};
    std::array<uint8_t, UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY>                                data             = {};
    std::array<uint8_t, UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY + UTP_FRAME_STREAM_HEADER_SIZE> payload          = {};
    size_t                                                                                      payload_length   = 0u;
    uint32_t                                                                                    stream_data_size = 0u;
    uint64_t                                                                                    stream_offset    = 0u;
    bool                                                                                        fin = false;

    init_writable_stream(&stream, &pool, UINT16_MAX, UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY);
    REQUIRE(utp_stream_write_internal(&stream, data.data(), data.size()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_build_frame(&stream, payload.data(), payload.size(), &payload_length, &stream_data_size,
                                   &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_data_size == UINT16_MAX);
    REQUIRE_FALSE(fin);
    REQUIRE(utp_stream_commit_built_frame(&stream, stream_data_size, fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_send_in_flight_bytes(&stream) == stream_data_size);
    REQUIRE(utp_stream_write_internal(&stream, data.data(), 1u) == UTP_INTERNAL_ERROR_WOULD_BLOCK);
    REQUIRE(utp_stream_on_packet_acked(&stream, stream_data_size) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_send_in_flight_bytes(&stream) == 0u);
    REQUIRE(utp_stream_write_internal(&stream, data.data(), 1u) == UTP_INTERNAL_ERROR_OK);
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream send blocks are allocated lazily with configured capacity", "[stream][memory]")
{
    utp_stream_t            stream = {};
    utp_send_block_pool_t   pool   = {};
    std::array<uint8_t, 65> data   = {};

    init_writable_stream(&stream, &pool, 64u, 64u);
    REQUIRE(TAILQ_FIRST(&stream.send_blocks) == nullptr);
    REQUIRE(utp_stream_write_internal(&stream, data.data(), 64u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(TAILQ_FIRST(&stream.send_blocks) != nullptr);
    REQUIRE(TAILQ_FIRST(&stream.send_blocks)->data_length == 64u);
    REQUIRE(pool.allocated_count == pool.blocks_per_slab);
    REQUIRE(pool.free_count == pool.blocks_per_slab - 1u);
    REQUIRE(utp_stream_write_internal(&stream, data.data(), 1u) == UTP_INTERNAL_ERROR_WOULD_BLOCK);
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream send blocks freeze the current MTU payload capacity", "[stream][memory][mtu]")
{
    utp_stream_t              stream       = {};
    utp_send_block_pool_t     pool         = {};
    utp_connection_t          connection   = {};
    utp_mtu_config_t          mtu_config   = UTP_MTU_CONFIG_INIT;
    std::array<uint8_t, 3000> first_write  = {};
    std::array<uint8_t, 500>  second_write = {};
    utp_send_block_t*         first;
    utp_send_block_t*         second;
    utp_send_block_t*         third;

    mtu_config.enabled  = false;
    mtu_config.mtu_min  = 1280u;
    mtu_config.mtu_base = 1450u;
    mtu_config.mtu_max  = 1500u;
    utp_mtu_discovery_init(&connection.mtu_discovery, &mtu_config, UTP_ADDRESS_FAMILY_IPV4);
    connection.crypto_ready = true;
    init_writable_stream(&stream, &pool, 1436u, 4096u);
    stream.connection = &connection;

    REQUIRE(utp_stream_write_internal(&stream, first_write.data(), first_write.size()) == UTP_INTERNAL_ERROR_OK);
    first  = TAILQ_FIRST(&stream.send_blocks);
    second = TAILQ_NEXT(first, stream_next);
    third  = TAILQ_NEXT(second, stream_next);
    REQUIRE(first != nullptr);
    REQUIRE(second != nullptr);
    REQUIRE(third != nullptr);
    REQUIRE(TAILQ_NEXT(third, stream_next) == nullptr);
    REQUIRE(first->capacity == 1370u);
    REQUIRE(second->capacity == 1370u);
    REQUIRE(third->capacity == 1370u);
    REQUIRE(first->stream_offset == 0u);
    REQUIRE(second->stream_offset == 1370u);
    REQUIRE(third->stream_offset == 2740u);
    REQUIRE(first->data_length == 1370u);
    REQUIRE(second->data_length == 1370u);
    REQUIRE(third->data_length == 260u);

    REQUIRE(utp_stream_write_internal(&stream, second_write.data(), second_write.size()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(TAILQ_NEXT(third, stream_next) == nullptr);
    REQUIRE(third->data_length == 760u);
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream ACK prefix releases only completed send blocks", "[stream][memory][ack]")
{
    utp_stream_t             stream           = {};
    utp_send_block_pool_t    pool             = {};
    std::array<uint8_t, 192> data             = {};
    std::array<uint8_t, 128> frame_payload    = {};
    size_t                   payload_length   = 0u;
    uint32_t                 stream_data_size = 0u;
    uint64_t                 stream_offset    = 0u;
    bool                     fin              = false;
    utp_send_block_t*        first;
    utp_send_block_t*        second;

    init_writable_stream(&stream, &pool, 64u, data.size());
    REQUIRE(utp_stream_write_internal(&stream, data.data(), data.size()) == UTP_INTERNAL_ERROR_OK);
    first  = TAILQ_FIRST(&stream.send_blocks);
    second = TAILQ_NEXT(first, stream_next);
    REQUIRE(first != nullptr);
    REQUIRE(second != nullptr);
    REQUIRE(utp_stream_build_frame(&stream, frame_payload.data(), frame_payload.size(), &payload_length,
                                   &stream_data_size, &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_offset == 0u);
    REQUIRE(stream_data_size == 64u);
    REQUIRE_FALSE(fin);
    REQUIRE(utp_stream_commit_built_frame(&stream, stream_data_size, fin) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(utp_stream_on_packet_acked_range(&stream, 0u, 16u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(TAILQ_FIRST(&stream.send_blocks) == first);
    REQUIRE(first->ref_count == 1u);
    REQUIRE(utp_stream_on_packet_acked_range(&stream, 16u, 48u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(TAILQ_FIRST(&stream.send_blocks) == second);
    REQUIRE(stream.send_buffer_offset == 64u);
    REQUIRE(stream.send_buffer_length == 128u);
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream reset retains queued send block storage until cleanup", "[stream][memory][reset]")
{
    utp_stream_t          stream    = {};
    utp_send_block_pool_t pool      = {};
    const uint8_t         payload[] = {'u', 't', 'p'};
    utp_send_block_t*     block;

    init_writable_stream(&stream, &pool, 64u, 64u);
    REQUIRE(utp_stream_write_internal(&stream, payload, sizeof(payload)) == UTP_INTERNAL_ERROR_OK);
    block = TAILQ_FIRST(&stream.send_blocks);
    REQUIRE(block != nullptr);
    REQUIRE(block->ref_count == 1u);

    REQUIRE(utp_stream_abort_write_internal(&stream) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream.local_write_reset);
    REQUIRE(stream.send_buffer_length == 0u);
    REQUIRE(TAILQ_FIRST(&stream.send_blocks) == block);
    REQUIRE(block->in_use);
    REQUIRE(block->data_length == sizeof(payload));
    REQUIRE(std::memcmp(block->data, payload, sizeof(payload)) == 0);

    cleanup_writable_stream(&stream, &pool);
    REQUIRE(pool.free_count == pool.blocks_per_slab);
}

TEST_CASE("stream write views commit caller-filled data without an extra copy", "[stream][write_view]")
{
    utp_stream_t            stream                               = {};
    utp_send_block_pool_t   pool                                 = {};
    utp_stream_write_view_t views[2]                             = {};
    size_t                  view_count                           = 0u;
    size_t                  writable                             = 0u;
    uint8_t                 header[UTP_FRAME_STREAM_HEADER_SIZE] = {};
    size_t                  header_length                        = 0u;
    const uint8_t*          stream_data                          = nullptr;
    uint32_t                stream_data_size                     = 0u;
    uint64_t                stream_offset                        = 0u;
    bool                    fin                                  = false;

    init_writable_stream(&stream, &pool, 64u, UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY);
    REQUIRE(utp_stream_acquire_write_views_internal(&stream, views, 2u, &view_count, &writable) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(view_count == 1u);
    REQUIRE(writable == 64u);
    REQUIRE(views[0].data == TAILQ_FIRST(&stream.send_blocks)->data);
    REQUIRE(views[0].length == 64u);
    std::memcpy(views[0].data, "abc", 3u);
    REQUIRE(utp_stream_commit_write_views_internal(&stream, 3u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(&stream) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(&stream, reinterpret_cast<const uint8_t*>("d"), 1u) == UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(utp_stream_build_frame_view(&stream, header, sizeof(header), &header_length, &stream_data,
                                        &stream_data_size, &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(header_length == UTP_FRAME_STREAM_HEADER_SIZE);
    REQUIRE(stream_data == views[0].data);
    REQUIRE(stream_data_size == 3u);
    REQUIRE(stream_offset == 0u);
    REQUIRE(fin);
    REQUIRE(std::memcmp(stream_data, "abc", 3u) == 0);
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream write views stay within one send block", "[stream][write_view]")
{
    utp_stream_t            stream     = {};
    utp_send_block_pool_t   pool       = {};
    utp_stream_write_view_t views[2]   = {};
    size_t                  view_count = 0u;
    size_t                  writable   = 0u;

    init_writable_stream(&stream, &pool, 64u, 128u);
    REQUIRE(utp_stream_write_internal(&stream, reinterpret_cast<const uint8_t*>("abcdefghijklmnopqrstuvwxyz"), 26u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(&stream,
                                      reinterpret_cast<const uint8_t*>("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@"),
                                      38u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_acquire_write_views_internal(&stream, views, 2u, &view_count, &writable) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(view_count == 1u);
    REQUIRE(writable == 64u);
    REQUIRE(views[0].data == TAILQ_FIRST(&stream.send_blocks)->stream_next.tqe_next->data);
    REQUIRE(utp_stream_commit_write_views_internal(&stream, 0u) == UTP_INTERNAL_ERROR_OK);
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream close sends an empty FIN and keeps the read side open", "[stream][close]")
{
    utp_packet_in_pool_t    pool                                 = {};
    utp_stream_t            stream                               = {};
    utp_stream_write_view_t write_view                           = {};
    utp_frame_stream_t      decoded                              = {};
    utp_packet_in_t*        packet                               = nullptr;
    uint8_t                 header[UTP_FRAME_STREAM_HEADER_SIZE] = {};
    uint8_t                 buffer[8]                            = {};
    const uint8_t*          stream_data                          = nullptr;
    size_t                  header_length                        = 0u;
    uint32_t                stream_data_size                     = 0u;
    uint64_t                stream_offset                        = 0u;
    size_t                  view_count                           = 0u;
    size_t                  writable                             = 0u;
    size_t                  read_length                          = 0u;
    bool                    fin                                  = false;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    REQUIRE(utp_stream_close_internal(&stream) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(&stream) == UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(utp_stream_acquire_write_views_internal(&stream, &write_view, 1u, &view_count, &writable) ==
            UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(utp_stream_build_frame_view(&stream, header, sizeof(header), &header_length, &stream_data,
                                        &stream_data_size, &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_data_size == 0u);
    REQUIRE(stream_offset == 0u);
    REQUIRE(fin);

    packet = stream_frame_packet(&pool, 0u, 0u, "peer", false, &decoded);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &read_length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(read_length == 4u);
    REQUIRE(std::memcmp(buffer, "peer", 4u) == 0);
    REQUIRE_FALSE(fin);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &read_length, &fin) ==
            UTP_INTERNAL_ERROR_WOULD_BLOCK);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream send and receive paths enforce stream-level flow-control limits", "[stream][flow]")
{
    utp_stream_t            stream           = {};
    utp_send_block_pool_t   pool             = {};
    std::array<uint8_t, 64> payload          = {};
    size_t                  payload_length   = 0u;
    uint32_t                stream_data_size = 0u;
    uint64_t                stream_offset    = 0u;
    bool                    fin              = false;

    init_writable_stream(&stream, &pool, 64u, UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY);
    stream.peer_max_stream_data = 2u;
    REQUIRE(utp_stream_write_internal(&stream, reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_build_frame(&stream, payload.data(), payload.size(), &payload_length, &stream_data_size,
                                   &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_data_size == 2u);
    REQUIRE(utp_stream_commit_built_frame(&stream, stream_data_size, fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_build_frame(&stream, payload.data(), payload.size(), &payload_length, &stream_data_size,
                                   &stream_offset, &fin) == UTP_INTERNAL_ERROR_WOULD_BLOCK);
    utp_stream_update_peer_max_stream_data(&stream, 3u);
    REQUIRE(utp_stream_build_frame(&stream, payload.data(), payload.size(), &payload_length, &stream_data_size,
                                   &stream_offset, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_data_size == 1u);

    stream.local_max_stream_data_advertised = 1u;
    {
        utp_packet_in_pool_t receive_pool = {};
        utp_frame_stream_t   decoded      = {};
        utp_packet_in_t*     packet;

        REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
        packet = stream_frame_packet(&receive_pool, 0u, 0u, "ab", false, &decoded);
        REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL);
        REQUIRE(utp_internal_error_to_status(UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL) == UTP_STATUS_STREAM_FLOW_CONTROL);
        utp_packet_in_release(packet);
        utp_packet_in_pool_cleanup(&receive_pool);
    }
    cleanup_writable_stream(&stream, &pool);
}

TEST_CASE("stream rejects malformed peer frame fields as protocol errors", "[stream][protocol]")
{
    utp_packet_in_pool_t pool   = {};
    utp_packet_in_t*     packet = nullptr;
    utp_stream_t         stream = {};
    utp_frame_stream_t   frame  = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);

    frame.flags       = UINT8_C(0x80);
    frame.stream_id   = 0u;
    frame.offset      = 0u;
    frame.data        = reinterpret_cast<const uint8_t*>("x");
    frame.data_length = 1u;
    REQUIRE(utp_stream_on_frame_packet(&stream, &frame, packet) == UTP_INTERNAL_ERROR_PROTOCOL);

    frame.flags       = UTP_STREAM_FLAG_NONE;
    frame.data        = nullptr;
    frame.data_length = 0u;
    REQUIRE(utp_stream_on_frame_packet(&stream, &frame, packet) == UTP_INTERNAL_ERROR_PROTOCOL);

    utp_packet_in_release(packet);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream rejects excessive receive gap without copying packet data", "[stream][flow]")
{
    utp_packet_in_pool_t pool    = {};
    utp_frame_stream_t   decoded = {};
    utp_packet_in_t*     packet;
    utp_stream_t         stream = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    stream.local_max_stream_data_advertised = UINT64_C(4) * UINT64_C(1024) * UINT64_C(1024);

    packet = stream_frame_packet(&pool, 0u, (uint64_t)UTP_STREAM_RECV_MAX_GAP + 1u, "x", false, &decoded);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_WOULD_BLOCK);
    REQUIRE(stream.recv_fragment_count == 0u);

    utp_packet_in_release(packet);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream rolls back partial receive fragments when a split frame hits memory limit", "[stream][flow]")
{
    utp_packet_in_pool_t pool        = {};
    utp_stream_t         stream      = {};
    utp_frame_stream_t   middle      = {};
    utp_frame_stream_t   full        = {};
    utp_packet_in_t*     middle_in   = nullptr;
    utp_packet_in_t*     full_in     = nullptr;
    const size_t         new_cost    = sizeof(utp_stream_recv_fragment_t) + 128u;
    const size_t         pinned_base = UTP_STREAM_RECV_REASSEMBLY_MEMORY_LIMIT - new_cost;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 2u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);

    middle_in = stream_frame_packet(&pool, 0u, 1u, "b", false, &middle);
    REQUIRE(utp_stream_on_frame_packet(&stream, &middle, middle_in) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(middle_in);
    REQUIRE(stream.recv_fragment_count == 1u);
    REQUIRE(stream.recv_fragments[stream.recv_fragment_begin].offset == 1u);

    stream.recv_pinned_memory_bytes = pinned_base;
    full_in                         = stream_frame_packet(&pool, 0u, 0u, "abc", false, &full);
    REQUIRE(utp_stream_on_frame_packet(&stream, &full, full_in) == UTP_INTERNAL_ERROR_WOULD_BLOCK);
    REQUIRE(stream.recv_fragment_count == 1u);
    REQUIRE(stream.recv_fragments[stream.recv_fragment_begin].offset == 1u);
    REQUIRE(stream.recv_fragments[stream.recv_fragment_begin].length == 1u);
    REQUIRE(stream.recv_pinned_memory_bytes == pinned_base);

    utp_packet_in_release(full_in);
    utp_stream_cleanup(&stream);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream lazily grows receive fragments beyond the former fixed limit", "[stream][reassembly]")
{
    constexpr size_t     fragment_count = 1100u;
    utp_packet_in_pool_t pool           = {};
    utp_stream_t         stream         = {};
    utp_packet_in_t*     packet;
    utp_frame_stream_t   frame     = {};
    uint8_t              buffer[2] = {};
    size_t               length    = 0u;
    bool                 fin       = false;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, fragment_count + 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    for (size_t index = 0u; index < fragment_count; ++index) {
        REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
        packet->data[0] = static_cast<uint8_t>(index);
        frame           = {UTP_STREAM_FLAG_NONE, 0u, (uint64_t)(index * 2u + 1u), packet->data, 1u};
        REQUIRE(utp_stream_on_frame_packet(&stream, &frame, packet) == UTP_INTERNAL_ERROR_OK);
        utp_packet_in_release(packet);
    }
    REQUIRE(stream.recv_fragment_count == fragment_count);
    REQUIRE(stream.recv_fragment_capacity >= fragment_count);
    REQUIRE(stream.recv_fragment_begin == 0u);

    REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
    packet->data[0] = 0u;
    packet->data[1] = 1u;
    frame           = {UTP_STREAM_FLAG_NONE, 0u, 0u, packet->data, 2u};
    REQUIRE(utp_stream_on_frame_packet(&stream, &frame, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(utp_stream_read_internal(&stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == sizeof(buffer));
    REQUIRE(stream.recv_fragment_begin == 2u);
    REQUIRE(stream.recv_fragment_count == fragment_count - 1u);

    utp_stream_cleanup(&stream);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("stream FIN data frame reserves only its data fragment", "[stream][reassembly]")
{
    constexpr size_t     fragment_count = UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY - 1u;
    utp_packet_in_pool_t pool           = {};
    utp_stream_t         stream         = {};
    utp_packet_in_t*     packet;
    utp_frame_stream_t   frame = {};

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, fragment_count + 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    utp_stream_init(&stream, 0u);
    for (size_t index = 0u; index < fragment_count; ++index) {
        REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
        packet->data[0] = static_cast<uint8_t>(index);
        frame           = {UTP_STREAM_FLAG_NONE, 0u, (uint64_t)(index * 2u), packet->data, 1u};
        REQUIRE(utp_stream_on_frame_packet(&stream, &frame, packet) == UTP_INTERNAL_ERROR_OK);
        utp_packet_in_release(packet);
    }

    REQUIRE(utp_packet_in_pool_acquire(&pool, &packet) == UTP_INTERNAL_ERROR_OK);
    packet->data[0] = 0u;
    frame           = {UTP_STREAM_FLAG_FIN, 0u, (uint64_t)(fragment_count * 2u), packet->data, 1u};
    REQUIRE(utp_stream_on_frame_packet(&stream, &frame, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(stream.recv_fragment_count == UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY);
    REQUIRE(stream.recv_fragment_capacity == UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY);
    REQUIRE(stream.recv_fragments[stream.recv_fragment_begin + fragment_count].fin);

    utp_stream_cleanup(&stream);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("peer reset only closes the read direction", "[stream][reset]")
{
    utp_packet_in_pool_t  pool      = {};
    utp_send_block_pool_t send_pool = {};
    utp_stream_t          stream    = {};
    utp_frame_stream_t    decoded   = {};
    utp_packet_in_t*      packet;

    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 1u, 128u) == UTP_INTERNAL_ERROR_OK);
    init_writable_stream(&stream, &send_pool, 64u, UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY);
    REQUIRE(utp_stream_write_internal(&stream, reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    packet = stream_frame_packet(&pool, 0u, 0u, "xy", false, &decoded);
    REQUIRE(utp_stream_on_frame_packet(&stream, &decoded, packet) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(packet);
    REQUIRE(stream.send_buffer_length == 3u);
    REQUIRE(stream.recv_fragment_count == 1u);
    REQUIRE(stream.recv_pinned_memory_bytes != 0u);

    REQUIRE(utp_stream_on_peer_reset(&stream, 2u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream.peer_reset);
    REQUIRE_FALSE(stream.local_fin_queued);
    REQUIRE_FALSE(stream.local_fin_sent);
    REQUIRE(stream.send_buffer_length == 3u);
    REQUIRE(stream.send_in_flight_bytes == 0u);
    REQUIRE(stream.recv_fragment_count == 0u);
    REQUIRE(stream.recv_pinned_memory_bytes == 0u);
    REQUIRE(utp_stream_write_internal(&stream, reinterpret_cast<const uint8_t*>("z"), 1u) == UTP_INTERNAL_ERROR_OK);

    cleanup_writable_stream(&stream, &send_pool);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("connection allocates a local stream, sends STREAM frames, and the peer reads the data", "[stream]")
{
    const utp_address_t  active_address  = loopback_address(13001u);
    const utp_address_t  passive_address = loopback_address(13002u);
    utp_packet_in_pool_t receive_pool    = {};
    utp_connection_t     active          = {};
    utp_connection_t     passive         = {};
    uint32_t             stream_id       = UINT32_MAX;
    uint8_t              buffer[32]      = {};
    size_t               length          = 0u;
    bool                 fin             = false;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 11u, 22u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 22u, 11u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 0u);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(utp_connection_find_stream_internal(&active, stream_id)) ==
            UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 100u, &receive_pool);
    REQUIRE(utp_connection_find_stream_internal(&passive, stream_id)->recv_fragment_count == 1u);
    REQUIRE(passive.recv_reassembly_memory_bytes >= 1280u);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(utp_stream_send_in_flight_bytes(stream) == 3u);
    }

    REQUIRE(utp_stream_read_internal(utp_connection_find_stream_internal(&passive, stream_id), buffer, sizeof(buffer),
                                     &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == 3u);
    REQUIRE(std::memcmp(buffer, "abc", 3u) == 0);
    REQUIRE_FALSE(fin);
    REQUIRE(utp_connection_find_stream_internal(&passive, stream_id)->recv_fragment_count == 0u);
    REQUIRE(passive.recv_reassembly_memory_bytes == 0u);
    REQUIRE(utp_stream_read_internal(utp_connection_find_stream_internal(&passive, stream_id), buffer, sizeof(buffer),
                                     &length, &fin) == UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(length == 0u);
    REQUIRE(fin);
    REQUIRE(utp_connection_queue_ack(&passive, 200u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 200u, &receive_pool);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(utp_stream_send_in_flight_bytes(stream) == 0u);
    }

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection stream rejects write-side operations after connection close begins", "[stream][close]")
{
    const utp_address_t     peer       = loopback_address(13003u);
    utp_connection_t        connection = {};
    utp_stream_t*           stream;
    utp_stream_write_view_t view       = {};
    uint32_t                stream_id  = UINT32_MAX;
    size_t                  view_count = 0u;
    size_t                  capacity   = 0u;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 13u, 14u, &peer, 4u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    stream = utp_connection_find_stream_internal(&connection, stream_id);
    REQUIRE(stream != nullptr);
    connection.state = UTP_CONNECTION_STATE_DRAINING;

    REQUIRE(utp_stream_write_internal(stream, reinterpret_cast<const uint8_t*>("data"), 4u) ==
            UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(utp_stream_acquire_write_views_internal(stream, &view, 1u, &view_count, &capacity) ==
            UTP_INTERNAL_ERROR_CLOSED);
    REQUIRE(utp_stream_commit_write_views_internal(stream, 1u) == UTP_INTERNAL_ERROR_CLOSED);

    utp_connection_cleanup(&connection);
}

TEST_CASE("connection piggybacks a pending ACK on one zero-copy STREAM packet", "[stream][ack]")
{
    const utp_address_t            active_address  = loopback_address(13031u);
    const utp_address_t            passive_address = loopback_address(13032u);
    const uint8_t                  ping            = UTP_FRAME_TYPE_PING;
    utp_connection_t               active          = {};
    utp_connection_t               passive         = {};
    std::array<uint8_t, 1280>      wire            = {};
    utp_packet_out_t*              packet;
    utp_packet_view_t              view = {};
    uint32_t                       stream_id;
    size_t                         length;
    size_t                         offset;
    uint8_t                        frame_type;
    const uint8_t*                 frame;
    size_t                         frame_length;
    std::array<uint8_t, 9u>        blocked       = {};
    const utp_frame_data_blocked_t blocked_frame = {UINT64_C(1234)};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 31u, 32u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 32u, 31u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_queue_packet(&passive, UTP_PACKET_TYPE_CTRL, &ping, sizeof(ping), true) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&passive);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_out_flatten(packet, wire.data(), wire.size(), &length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_sent(&passive, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_received(&active, wire.data(), length, &passive_address, 100u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_ack_pending_count(&active) == 1u);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("data"), 4u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(utp_connection_find_stream_internal(&active, stream_id)) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send_at(&active, 200u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->frame_types == (UTP_FRAME_BIT(UTP_FRAME_TYPE_ACK) | UTP_FRAME_BIT(UTP_FRAME_TYPE_STREAM)));
    REQUIRE(packet->transient_ack_size != 0u);
    REQUIRE(packet->slice_count == 2u);
    REQUIRE(packet->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    REQUIRE(utp_connection_ack_pending_count(&active) == 0u);
    REQUIRE(utp_packet_out_flatten(packet, wire.data(), wire.size(), &length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_view_decode(&view, wire.data(), length) == UTP_INTERNAL_ERROR_OK);
    offset = 0u;
    REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(frame_type == UTP_FRAME_TYPE_ACK);
    REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(frame_type == UTP_FRAME_TYPE_STREAM);
    REQUIRE(offset == view.payload_length);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 200u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_ack_pending_count(&active) == 0u);

    REQUIRE(utp_frame_data_blocked_encode(blocked.data(), blocked.size(), &blocked_frame) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_queue_packet(&passive, UTP_PACKET_TYPE_CTRL, blocked.data(), blocked.size(), true) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&passive);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_out_flatten(packet, wire.data(), wire.size(), &length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_sent(&passive, packet, 300u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_received(&active, wire.data(), length, &passive_address, 300u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("next"), 4u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(utp_connection_find_stream_internal(&active, stream_id)) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send_at(&active, 400u);
    REQUIRE(packet != nullptr);
    REQUIRE((packet->frame_types & (UTP_FRAME_BIT(UTP_FRAME_TYPE_ACK) | UTP_FRAME_BIT(UTP_FRAME_TYPE_MAX_DATA) |
                                    UTP_FRAME_BIT(UTP_FRAME_TYPE_STREAM))) ==
            (UTP_FRAME_BIT(UTP_FRAME_TYPE_ACK) | UTP_FRAME_BIT(UTP_FRAME_TYPE_MAX_DATA) |
             UTP_FRAME_BIT(UTP_FRAME_TYPE_STREAM)));
    REQUIRE(utp_packet_out_flatten(packet, wire.data(), wire.size(), &length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_view_decode(&view, wire.data(), length) == UTP_INTERNAL_ERROR_OK);
    offset = 0u;
    REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(frame_type == UTP_FRAME_TYPE_ACK);
    REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(frame_type == UTP_FRAME_TYPE_MAX_DATA);
    REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame, &frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(frame_type == UTP_FRAME_TYPE_STREAM);
    REQUIRE(offset == view.payload_length);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 400u) == UTP_INTERNAL_ERROR_OK);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
}

TEST_CASE("connection restores an unsent STREAM frame after a UDP write failure", "[stream][send]")
{
    const utp_address_t passive_address = loopback_address(13034u);
    utp_connection_t    active          = {};
    uint32_t            stream_id;
    utp_packet_out_t*   packet;
    utp_packet_out_t*   retry;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 33u, 34u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("data"), 4u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(utp_connection_find_stream_internal(&active, stream_id)) ==
            UTP_INTERNAL_ERROR_OK);

    packet = utp_connection_next_packet_to_send_at(&active, 200u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_offset == 0u);
    REQUIRE(packet->stream_data_size == 4u);
    REQUIRE(utp_connection_find_stream_internal(&active, stream_id)->send_in_flight_bytes == 4u);
    utp_connection_on_packet_abandoned(&active, packet);
    utp_packet_out_pool_release(&active.packet_pool, active.packet_buffer_pool, packet);
    REQUIRE(utp_connection_find_stream_internal(&active, stream_id)->send_in_flight_bytes == 0u);
    REQUIRE(active.stream_data_sent_total == 0u);

    retry = utp_connection_next_packet_to_send_at(&active, 201u);
    REQUIRE(retry != nullptr);
    REQUIRE(retry->stream_offset == 0u);
    REQUIRE(retry->stream_data_size == 4u);
    utp_connection_on_packet_abandoned(&active, retry);
    utp_packet_out_pool_release(&active.packet_pool, active.packet_buffer_pool, retry);
    utp_connection_cleanup(&active);
}

TEST_CASE("strict stream scheduler honors priority and round-robins equal priorities", "[stream][scheduler]")
{
    const utp_address_t passive_address = loopback_address(13037u);
    utp_connection_t    connection      = {};
    uint32_t            first_id;
    uint32_t            second_id;
    utp_packet_out_t*   packet;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 37u, 38u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &first_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &second_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&connection, first_id),
                                      reinterpret_cast<const uint8_t*>("first"), 5u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&connection, second_id),
                                      reinterpret_cast<const uint8_t*>("second"), 6u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_priority(utp_connection_find_stream_internal(&connection, first_id)) ==
            UTP_STREAM_PRIORITY_DEFAULT);
    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, first_id), 6u) == UTP_STATUS_OK);
    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, second_id), 1u) == UTP_STATUS_OK);
    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, second_id), 8u) ==
            UTP_STATUS_INVALID_ARGUMENT);

    packet = utp_connection_next_packet_to_send_at(&connection, 100u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_id == second_id);
    utp_connection_on_packet_abandoned(&connection, packet);
    utp_packet_out_pool_release(&connection.packet_pool, connection.packet_buffer_pool, packet);

    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, first_id), 4u) == UTP_STATUS_OK);
    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, second_id), 4u) == UTP_STATUS_OK);
    connection.stream_scheduler_cursor = 0u;
    packet                             = utp_connection_next_packet_to_send_at(&connection, 101u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_id == first_id);
    utp_connection_on_packet_abandoned(&connection, packet);
    utp_packet_out_pool_release(&connection.packet_pool, connection.packet_buffer_pool, packet);
    packet = utp_connection_next_packet_to_send_at(&connection, 102u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_id == second_id);
    utp_connection_on_packet_abandoned(&connection, packet);
    utp_packet_out_pool_release(&connection.packet_pool, connection.packet_buffer_pool, packet);
    utp_connection_cleanup(&connection);
}

TEST_CASE("drr scheduler limits each STREAM fragment by its weighted deficit", "[stream][scheduler]")
{
    const utp_address_t        passive_address = loopback_address(13038u);
    std::array<uint8_t, 2048u> data            = {};
    utp_connection_t           connection      = {};
    uint32_t                   high_id;
    uint32_t                   low_id;
    utp_packet_out_t*          packet;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 38u, 39u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(utp_connection_set_stream_scheduler_mode(&connection, UTP_STREAM_SCHEDULER_DRR) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &high_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &low_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, high_id), 0u) == UTP_STATUS_OK);
    REQUIRE(utp_stream_set_priority(utp_connection_find_stream_internal(&connection, low_id), 7u) == UTP_STATUS_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&connection, high_id), data.data(),
                                      data.size()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&connection, low_id), data.data(),
                                      data.size()) == UTP_INTERNAL_ERROR_OK);

    packet = utp_connection_next_packet_to_send_at(&connection, 100u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_id == high_id);
    REQUIRE(packet->stream_data_size == 1244u);
    utp_connection_on_packet_abandoned(&connection, packet);
    utp_packet_out_pool_release(&connection.packet_pool, connection.packet_buffer_pool, packet);
    packet = utp_connection_next_packet_to_send_at(&connection, 101u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_id == low_id);
    REQUIRE(packet->stream_data_size == 1200u);
    utp_connection_on_packet_abandoned(&connection, packet);
    utp_packet_out_pool_release(&connection.packet_pool, connection.packet_buffer_pool, packet);
    utp_connection_cleanup(&connection);
}

TEST_CASE("connection stream reset sends RESET_STREAM and peer records reset", "[stream][reset]")
{
    const utp_address_t      active_address  = loopback_address(13035u);
    const utp_address_t      passive_address = loopback_address(13036u);
    utp_packet_in_pool_t     receive_pool    = {};
    utp_connection_t         active          = {};
    utp_connection_t         passive         = {};
    uint32_t                 stream_id       = UINT32_MAX;
    utp_packet_out_t*        packet;
    utp_packet_in_t*         wire = nullptr;
    size_t                   length;
    uint8_t                  frame_type;
    size_t                   frame_length;
    const uint8_t*           frame_data;
    utp_frame_reset_stream_t reset = {};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 111u, 112u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 112u, 111u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 1u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_reset_internal(utp_connection_find_stream_internal(&active, stream_id), UINT16_C(0x7788)) ==
            UTP_INTERNAL_ERROR_OK);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(stream->local_write_reset);
        REQUIRE(stream->send_buffer_length == 0u);
    }

    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    frame_data = first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_RESET_STREAM);
    REQUIRE(utp_frame_reset_stream_decode(&reset, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(reset.error_code == UINT16_C(0x7788));
    REQUIRE(reset.stream_id == stream_id);
    REQUIRE(reset.final_size == 0u);

    REQUIRE(utp_packet_in_pool_acquire(&receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &length) == UTP_INTERNAL_ERROR_OK);
    wire->length = static_cast<uint16_t>(length);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_in_received(&passive, wire, &active_address, 100u) == UTP_INTERNAL_ERROR_OK);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&passive, stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(stream->peer_reset);
    }

    utp_packet_in_release(wire);
    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection commits RESET state before incoming stream callback", "[stream][reset][callback]")
{
    const utp_address_t     active_address  = loopback_address(13041u);
    const utp_address_t     passive_address = loopback_address(13042u);
    utp_packet_in_pool_t    receive_pool    = {};
    utp_connection_t        active          = {};
    utp_connection_t        passive         = {};
    incoming_terminal_probe probe           = {};
    uint32_t                stream_id       = UINT32_MAX;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 141u, 142u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 142u, 141u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 2u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);
    utp_connection_set_on_incoming_stream_internal(&active, on_incoming_terminal, &probe);

    REQUIRE(utp_connection_create_stream_internal(&passive, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_reset_internal(utp_connection_find_stream_internal(&passive, stream_id), UINT16_C(0x1234)) ==
            UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);

    REQUIRE(probe.incoming_count == 1);
    REQUIRE(probe.reset_visible);
    REQUIRE(probe.read_cancelled);
    REQUIRE(probe.closed_count == 1);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection commits STOP_SENDING before incoming stream callback", "[stream][shutdown][callback]")
{
    const utp_address_t            active_address                       = loopback_address(13043u);
    const utp_address_t            passive_address                      = loopback_address(13044u);
    utp_packet_in_pool_t           receive_pool                         = {};
    utp_connection_t               active                               = {};
    utp_connection_t               passive                              = {};
    incoming_terminal_probe        probe                                = {};
    uint8_t                        payload[UTP_FRAME_STOP_SENDING_SIZE] = {};
    const utp_frame_stop_sending_t stop                                 = {UTP_PROTOCOL_STOP_SENDING_CANCELLED, 1u};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 151u, 152u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 152u, 151u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 2u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);
    utp_connection_set_on_incoming_stream_internal(&active, on_incoming_stopped, &probe);
    REQUIRE(utp_frame_stop_sending_encode(payload, sizeof(payload), &stop) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(transfer_control_payload(&passive, &active, &passive_address, payload, sizeof(payload), 100u,
                                     &receive_pool) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(probe.incoming_count == 1);
    REQUIRE(probe.write_cancelled);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection validates RESET final size and retires skipped receive bytes", "[stream][reset][flow]")
{
    const utp_address_t      active_address                       = loopback_address(13045u);
    const utp_address_t      passive_address                      = loopback_address(13046u);
    utp_packet_in_pool_t     receive_pool                         = {};
    utp_connection_t         active                               = {};
    utp_connection_t         passive                              = {};
    uint32_t                 stream_id                            = UINT32_MAX;
    uint8_t                  payload[UTP_FRAME_RESET_STREAM_SIZE] = {};
    utp_frame_reset_stream_t reset                                = {UINT16_C(0x2233), 0u, 2u};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 161u, 162u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 162u, 161u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&passive, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 1u);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&passive, stream_id),
                                      reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);
    reset.stream_id = stream_id;
    REQUIRE(utp_frame_reset_stream_encode(payload, sizeof(payload), &reset) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(transfer_control_payload(&passive, &active, &passive_address, payload, sizeof(payload), 200u,
                                     &receive_pool) == UTP_INTERNAL_ERROR_PROTOCOL);

    reset.final_size = 4u;
    REQUIRE(utp_frame_reset_stream_encode(payload, sizeof(payload), &reset) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(transfer_control_payload(&passive, &active, &passive_address, payload, sizeof(payload), 300u,
                                     &receive_pool) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(active.local_stream_data_received_total == 4u);
    REQUIRE(active.local_stream_data_consumed_total == 4u);
    REQUIRE(utp_connection_find_stream_internal(&active, stream_id)->peer_final_size == 4u);

    REQUIRE(transfer_control_payload(&passive, &active, &passive_address, payload, sizeof(payload), 400u,
                                     &receive_pool) == UTP_INTERNAL_ERROR_OK);
    reset.final_size = 5u;
    REQUIRE(utp_frame_reset_stream_encode(payload, sizeof(payload), &reset) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(transfer_control_payload(&passive, &active, &passive_address, payload, sizeof(payload), 500u,
                                     &receive_pool) == UTP_INTERNAL_ERROR_PROTOCOL);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("stream shutdown read sends STOP_SENDING and peer replies RESET_STREAM", "[stream][shutdown]")
{
    const utp_address_t      active_address  = loopback_address(13039u);
    const utp_address_t      passive_address = loopback_address(13040u);
    utp_packet_in_pool_t     receive_pool    = {};
    utp_connection_t         active          = {};
    utp_connection_t         passive         = {};
    utp_stream_t*            stream;
    uint32_t                 stream_id = UINT32_MAX;
    utp_packet_out_t*        packet;
    utp_packet_in_t*         wire = nullptr;
    uint8_t                  frame_type;
    uint8_t                  read_buffer[1] = {};
    bool                     fin            = false;
    size_t                   read_length    = 0u;
    size_t                   frame_length;
    size_t                   wire_length;
    const uint8_t*           frame_data;
    utp_frame_stop_sending_t stop = {};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 131u, 132u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 132u, 131u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 2u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    stream = utp_connection_find_stream_internal(&active, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_shutdown_internal(stream, UTP_STREAM_SHUTDOWN_READ) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream->local_read_shutdown);
    REQUIRE(utp_stream_read_internal(stream, read_buffer, sizeof(read_buffer), &read_length, &fin) ==
            UTP_INTERNAL_ERROR_CLOSED);

    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    frame_data = first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_STOP_SENDING);
    REQUIRE(utp_frame_stop_sending_decode(&stop, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stop.stream_id == stream_id);
    REQUIRE(stop.error_code == UTP_PROTOCOL_STOP_SENDING_CANCELLED);
    REQUIRE(utp_packet_in_pool_acquire(&receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &wire_length) == UTP_INTERNAL_ERROR_OK);
    wire->length = static_cast<uint16_t>(wire_length);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_in_received(&passive, wire, &active_address, 100u) == UTP_INTERNAL_ERROR_OK);
    utp_packet_in_release(wire);

    stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(stream->local_write_reset);
    REQUIRE(utp_stream_write_internal(stream, reinterpret_cast<const uint8_t*>("x"), 1u) ==
            UTP_INTERNAL_ERROR_CANCELLED);
    packet = utp_connection_next_packet_to_send(&passive);
    REQUIRE(packet != nullptr);
    (void)first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_RESET_STREAM);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection does not retransmit old STREAM data after local stream reset", "[stream][reset]")
{
    const utp_address_t active_address  = loopback_address(13037u);
    const utp_address_t passive_address = loopback_address(13038u);
    utp_connection_t    active          = {};
    uint32_t            stream_id       = UINT32_MAX;
    utp_packet_out_t*   packet;
    uint8_t             frame_type;
    size_t              frame_length;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 121u, 122u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);

    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    (void)first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_STREAM);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(utp_stream_reset_internal(utp_connection_find_stream_internal(&active, stream_id), UINT16_C(0x0102)) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    (void)first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_RESET_STREAM);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 110u) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(utp_connection_on_retransmission_timeout(&active, 200u) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    (void)first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_RESET_STREAM);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 210u) == UTP_INTERNAL_ERROR_OK);

    utp_connection_cleanup(&active);
    (void)active_address;
}

TEST_CASE("connection drops scheduled STREAM bytes when reset precedes transmission", "[stream][reset][flow]")
{
    const utp_address_t      passive_address = loopback_address(13047u);
    utp_connection_t         active          = {};
    utp_stream_t*            stream;
    utp_packet_out_t*        packet;
    uint32_t                 stream_id = UINT32_MAX;
    uint8_t                  frame_type;
    size_t                   frame_length;
    const uint8_t*           frame_data;
    utp_frame_reset_stream_t reset = {};
    const uint8_t            ping  = UTP_FRAME_TYPE_PING;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 171u, 172u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    REQUIRE(utp_connection_queue_packet(&active, UTP_PACKET_TYPE_CTRL, &ping, sizeof(ping), true) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send_at(&active, 50u);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 50u) == UTP_INTERNAL_ERROR_OK);
    active.bbr_congestion.cwnd = 1u;

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    stream = utp_connection_find_stream_internal(&active, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_write_internal(stream, reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_next_packet_to_send_at(&active, 100u) == nullptr);
    REQUIRE(utp_send_control_scheduled_packet_count(&active.send_control) == 1u);
    REQUIRE(active.stream_data_sent_total == 3u);
    REQUIRE(stream->local_max_stream_offset_sent == 0u);

    REQUIRE(utp_stream_reset_internal(stream, UINT16_C(0x3344)) == UTP_INTERNAL_ERROR_OK);
    active.bbr_congestion.cwnd = UINT64_MAX;
    packet                     = utp_connection_next_packet_to_send_at(&active, 200u);
    REQUIRE(packet != nullptr);
    frame_data = first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_RESET_STREAM);
    REQUIRE(utp_frame_reset_stream_decode(&reset, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(reset.final_size == 0u);
    REQUIRE(active.stream_data_sent_total == 0u);

    REQUIRE(utp_connection_on_packet_sent(&active, packet, 200u) == UTP_INTERNAL_ERROR_OK);
    utp_connection_cleanup(&active);
}

TEST_CASE("connection reset final size tracks bytes actually transmitted", "[stream][reset]")
{
    const utp_address_t      passive_address = loopback_address(13048u);
    utp_connection_t         active          = {};
    utp_stream_t*            stream;
    utp_packet_out_t*        packet;
    uint32_t                 stream_id = UINT32_MAX;
    uint8_t                  frame_type;
    size_t                   frame_length;
    const uint8_t*           frame_data;
    utp_frame_reset_stream_t reset = {};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 181u, 182u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    stream = utp_connection_find_stream_internal(&active, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_write_internal(stream, reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream->local_max_stream_offset_sent == 3u);

    REQUIRE(utp_stream_reset_internal(stream, UINT16_C(0x4455)) == UTP_INTERNAL_ERROR_OK);
    packet     = utp_connection_next_packet_to_send(&active);
    frame_data = first_packet_frame(packet, &frame_type, &frame_length);
    REQUIRE(frame_type == UTP_FRAME_TYPE_RESET_STREAM);
    REQUIRE(utp_frame_reset_stream_decode(&reset, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(reset.final_size == 3u);

    REQUIRE(utp_connection_on_packet_sent(&active, packet, 200u) == UTP_INTERNAL_ERROR_OK);
    utp_connection_cleanup(&active);
}

TEST_CASE("shutdown read retires buffered and later in-flight bytes", "[stream][shutdown][flow]")
{
    const utp_address_t  active_address  = loopback_address(13049u);
    const utp_address_t  passive_address = loopback_address(13050u);
    utp_packet_in_pool_t receive_pool    = {};
    utp_connection_t     active          = {};
    utp_connection_t     passive         = {};
    utp_stream_t*        stream;
    uint32_t             stream_id = UINT32_MAX;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 191u, 192u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 192u, 191u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 100u, &receive_pool);
    stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(stream->recv_buffered_bytes == 3u);
    REQUIRE(utp_stream_shutdown_internal(stream, UTP_STREAM_SHUTDOWN_READ) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream->recv_buffered_bytes == 0u);
    REQUIRE(passive.local_stream_data_received_total == 3u);
    REQUIRE(passive.local_stream_data_consumed_total == 3u);

    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("de"), 2u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 200u, &receive_pool);
    REQUIRE(stream->recv_buffered_bytes == 0u);
    REQUIRE(passive.local_stream_data_received_total == 5u);
    REQUIRE(passive.local_stream_data_consumed_total == 5u);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection stream terminal table evicts and reuses its oldest slot", "[stream][terminal]")
{
    const utp_address_t passive_address = loopback_address(13051u);
    utp_connection_t    connection      = {};
    utp_stream_t*       stream;
    uint32_t            stream_id = UINT32_MAX;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 201u, 202u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_set_stream_terminal_capacity(&connection, 2u) == UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);

    for (uint32_t index = 0u; index < 4u; ++index) {
        REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
        stream = utp_connection_find_stream_internal(&connection, stream_id);
        REQUIRE(stream != nullptr);
        stream->local_write_reset = true;
        stream->peer_reset        = true;
    }
    REQUIRE(connection.stream_terminal_count == 2u);
    REQUIRE(connection.stream_terminal_allocated == 2u);
    REQUIRE(utp_hash_table_count(&connection.stream_terminals) == 2u);
    REQUIRE(connection.stream_terminal_oldest != nullptr);
    REQUIRE(connection.stream_terminal_newest != nullptr);
    REQUIRE(connection.stream_terminal_oldest->stream_id == 4u);
    REQUIRE(connection.stream_terminal_newest->stream_id == 8u);

    utp_connection_cleanup(&connection);
}

TEST_CASE("connection stream terminal table grows from small blocks", "[stream][terminal]")
{
    const utp_address_t passive_address = loopback_address(13052u);
    utp_connection_t    connection      = {};
    utp_stream_t*       stream;
    uint32_t            stream_id = UINT32_MAX;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 203u, 204u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(connection.stream_terminal_allocated == 0u);

    for (uint32_t index = 0u; index < 9u; ++index) {
        REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
        stream = utp_connection_find_stream_internal(&connection, stream_id);
        REQUIRE(stream != nullptr);
        stream->local_write_reset = true;
        stream->peer_reset        = true;
    }
    REQUIRE(connection.stream_terminal_count == 8u);
    REQUIRE(connection.stream_terminal_allocated == 8u);

    REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    stream = utp_connection_find_stream_internal(&connection, stream_id);
    REQUIRE(stream != nullptr);
    stream->local_write_reset = true;
    stream->peer_reset        = true;
    REQUIRE(connection.stream_terminal_count == 9u);
    REQUIRE(connection.stream_terminal_allocated == 16u);

    utp_connection_cleanup(&connection);
}

TEST_CASE("connection STREAM packets use an external data slice", "[stream][zero-copy]")
{
    const utp_address_t active_address  = loopback_address(13011u);
    const utp_address_t passive_address = loopback_address(13012u);
    utp_connection_t    active          = {};
    uint32_t            stream_id       = UINT32_MAX;
    utp_packet_out_t*   packet;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 31u, 32u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abcd"), 4u) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->slice_count == 2u);
    REQUIRE(packet->slices[0].source == UTP_PACKET_OUT_SLICE_RAW_OFFSET);
    REQUIRE(packet->slices[0].length == UTP_PACKET_HEADER_SIZE + UTP_FRAME_STREAM_HEADER_SIZE);
    REQUIRE(packet->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    REQUIRE(packet->slices[1].length == 4u);
    REQUIRE(packet->slices[1].data != nullptr);

    utp_packet_out_pool_release(&active.packet_pool, active.packet_buffer_pool, packet);
    utp_connection_cleanup(&active);
    (void)active_address;
}

TEST_CASE("connection applies incoming flow-control limit updates monotonically", "[stream][flow]")
{
    const utp_address_t               active_address  = loopback_address(13003u);
    const utp_address_t               passive_address = loopback_address(13004u);
    utp_packet_in_pool_t              receive_pool    = {};
    utp_connection_t                  active          = {};
    utp_connection_t                  passive         = {};
    uint32_t                          stream_id       = UINT32_MAX;
    uint8_t                           payload[13]     = {};
    const utp_frame_max_data_t        max_data        = {UINT64_C(123456)};
    const utp_frame_max_stream_data_t max_stream_data = {0u, UINT64_C(654321)};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 11u, 22u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 22u, 11u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 2u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 0u);
    active.peer_max_data = 1u;
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, stream_id);

        REQUIRE(stream != nullptr);
        stream->peer_max_stream_data = 1u;
    }

    REQUIRE(utp_frame_max_data_encode(payload, sizeof(payload), &max_data) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_queue_packet(&passive, UTP_PACKET_TYPE_CTRL, payload, 9u, false) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);
    REQUIRE(active.peer_max_data == max_data.maximum_data);

    REQUIRE(utp_frame_max_stream_data_encode(payload, sizeof(payload), &max_stream_data) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_queue_packet(&passive, UTP_PACKET_TYPE_CTRL, payload, sizeof(payload), false) ==
            UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 200u, &receive_pool);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(stream->peer_max_stream_data == max_stream_data.maximum_stream_data);
    }

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection applies MAX_STREAM_DATA received before a local stream exists", "[stream][flow]")
{
    const utp_address_t               active_address  = loopback_address(13031u);
    const utp_address_t               passive_address = loopback_address(13032u);
    utp_packet_in_pool_t              receive_pool    = {};
    utp_connection_t                  active          = {};
    utp_connection_t                  passive         = {};
    uint32_t                          stream_id       = UINT32_MAX;
    uint8_t                           payload[13]     = {};
    const utp_frame_max_stream_data_t max_stream_data = {0u, UINT64_C(12345678)};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 91u, 92u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 92u, 91u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 1u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_frame_max_stream_data_encode(payload, sizeof(payload), &max_stream_data) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_queue_packet(&passive, UTP_PACKET_TYPE_CTRL, payload, sizeof(payload), false) ==
            UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);
    REQUIRE(utp_hash_table_count(&active.pending_peer_max_stream_data) == 1u);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == max_stream_data.stream_id);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(stream->peer_max_stream_data == max_stream_data.maximum_stream_data);
    }
    REQUIRE(utp_hash_table_count(&active.pending_peer_max_stream_data) == 0u);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection receive reassembly accounting rejects connection-level memory exhaustion", "[stream][flow]")
{
    const utp_address_t  active_address  = loopback_address(13033u);
    const utp_address_t  passive_address = loopback_address(13034u);
    utp_packet_in_pool_t receive_pool    = {};
    utp_connection_t     active          = {};
    utp_connection_t     passive         = {};
    uint32_t             stream_id       = UINT32_MAX;
    utp_packet_out_t*    packet;
    utp_packet_in_t*     wire = nullptr;
    size_t               length;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 101u, 102u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 102u, 101u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 1u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    passive.recv_reassembly_memory_bytes = UTP_CONNECTION_RECV_REASSEMBLY_MEMORY_LIMIT;

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("x"), 1u) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_in_pool_acquire(&receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &length) == UTP_INTERNAL_ERROR_OK);
    wire->length = static_cast<uint16_t>(length);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_in_received(&passive, wire, &active_address, 100u) ==
            UTP_INTERNAL_ERROR_WOULD_BLOCK);
    REQUIRE(passive.recv_reassembly_memory_bytes == UTP_CONNECTION_RECV_REASSEMBLY_MEMORY_LIMIT);
    REQUIRE(utp_connection_find_stream_internal(&passive, stream_id) == nullptr);

    passive.recv_reassembly_memory_bytes = 0u;
    REQUIRE(utp_connection_on_packet_in_received(&passive, wire, &active_address, 200u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_find_stream_internal(&passive, stream_id) != nullptr);

    utp_packet_in_release(wire);
    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection send path respects peer MAX_DATA", "[stream][flow]")
{
    const utp_address_t active_address  = loopback_address(13021u);
    const utp_address_t passive_address = loopback_address(13022u);
    utp_connection_t    active          = {};
    uint32_t            stream_id       = UINT32_MAX;
    utp_packet_out_t*   packet;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 41u, 42u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    active.peer_max_data = 2u;

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abcde"), 5u) == UTP_INTERNAL_ERROR_OK);

    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_data_size == 2u);
    REQUIRE(packet->slices[1].length == 2u);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(active.stream_data_sent_total == 2u);
    packet = utp_connection_next_packet_to_send_at(&active, 200u);
    REQUIRE(packet != nullptr);
    {
        uint8_t        frame_type;
        size_t         frame_length;
        const uint8_t* frame_data = first_packet_frame(packet, &frame_type, &frame_length);

        REQUIRE(frame_type == UTP_FRAME_TYPE_DATA_BLOCKED);
        REQUIRE(frame_length == 9u);
        (void)frame_data;
    }
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 200u) == UTP_INTERNAL_ERROR_OK);

    utp_connection_cleanup(&active);
    (void)active_address;
}

TEST_CASE("zero transport credits block peer streams and data", "[stream][flow][transport_params]")
{
    const utp_address_t          peer       = loopback_address(13026u);
    utp_connection_t             connection = {};
    utp_frame_transport_params_t params;
    uint32_t                     stream_id = UINT32_MAX;
    utp_packet_out_t*            packet;
    utp_stream_t*                stream;
    uint8_t                      frame_type;
    size_t                       frame_length;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 41u, 42u, &peer, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 0u);
    params                                     = connection.peer_transport_params;
    params.flags                               = UTP_TRANSPORT_PARAMS_DEFAULT_FLAGS;
    params.initial_max_streams_bidi            = 0u;
    params.initial_max_streams_uni             = 0u;
    params.initial_max_data                    = 0u;
    params.initial_max_stream_data_bidi_local  = UTP_STREAM_DEFAULT_FLOW_WINDOW;
    params.initial_max_stream_data_bidi_remote = UTP_STREAM_DEFAULT_FLOW_WINDOW;
    params.initial_max_stream_data_uni         = UTP_STREAM_DEFAULT_FLOW_WINDOW;
    REQUIRE(utp_connection_apply_peer_transport_params(&connection, &params) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(connection.peer_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] == 0u);
    REQUIRE(connection.peer_max_streams[UTP_FRAME_STREAM_TYPE_UNIDIRECTIONAL] == 0u);
    REQUIRE(connection.peer_max_data == 0u);
    REQUIRE(utp_connection_creatable_stream_count(&connection, UTP_STREAM_TYPE_BIDIRECTIONAL) == 0);
    REQUIRE(utp_connection_creatable_stream_count(&connection, UTP_STREAM_TYPE_UNIDIRECTIONAL) == 0);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_STREAM_LIMIT);
    REQUIRE(utp_connection_create_stream_internal(&connection, false, &stream_id) == UTP_INTERNAL_ERROR_STREAM_LIMIT);

    stream = utp_connection_find_stream_internal(&connection, 0u);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_write_internal(stream, reinterpret_cast<const uint8_t*>("x"), 1u) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send_at(&connection, 100u);
    REQUIRE(packet != nullptr);
    REQUIRE(first_packet_frame(packet, &frame_type, &frame_length) != nullptr);
    REQUIRE(frame_type == UTP_FRAME_TYPE_DATA_BLOCKED);
    REQUIRE(frame_length == UTP_FRAME_DATA_BLOCKED_SIZE);
    REQUIRE(utp_connection_on_packet_sent(&connection, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    utp_connection_cleanup(&connection);
}

TEST_CASE("connection responds to DataBlocked and StreamDataBlocked with current limits", "[stream][flow]")
{
    const utp_address_t             active_address  = loopback_address(13027u);
    const utp_address_t             passive_address = loopback_address(13028u);
    utp_packet_in_pool_t            receive_pool    = {};
    utp_connection_t                active          = {};
    utp_connection_t                passive         = {};
    uint32_t                        stream_id       = UINT32_MAX;
    uint8_t                         payload[13]     = {};
    const utp_frame_data_blocked_t  data_blocked    = {0u};
    utp_frame_stream_data_blocked_t stream_blocked  = {0u, 0u};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 71u, 72u, &passive_address, 16u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 72u, 71u, &active_address, 16u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("x"), 1u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 100u, &receive_pool);

    REQUIRE(utp_frame_data_blocked_encode(payload, sizeof(payload), &data_blocked) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_queue_packet(&active, UTP_PACKET_TYPE_CTRL, payload, 9u, false) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 200u, &receive_pool);
    {
        uint8_t              frame_type;
        size_t               frame_length;
        const uint8_t*       frame_data;
        utp_frame_max_data_t max_data = {};
        utp_packet_out_t*    packet   = utp_connection_next_packet_to_send(&passive);

        frame_data = first_packet_frame(packet, &frame_type, &frame_length);
        REQUIRE(frame_type == UTP_FRAME_TYPE_MAX_DATA);
        REQUIRE(utp_frame_max_data_decode(&max_data, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(max_data.maximum_data == passive.local_max_data_advertised);
        REQUIRE(utp_connection_on_packet_sent(&passive, packet, 201u) == UTP_INTERNAL_ERROR_OK);
    }

    stream_blocked.stream_id = stream_id;
    REQUIRE(utp_frame_stream_data_blocked_encode(payload, sizeof(payload), &stream_blocked) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_queue_packet(&active, UTP_PACKET_TYPE_CTRL, payload, 13u, false) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 300u, &receive_pool);
    {
        uint8_t                     frame_type;
        size_t                      frame_length;
        const uint8_t*              frame_data;
        utp_frame_max_stream_data_t max_stream_data = {};
        utp_packet_out_t*           packet          = utp_connection_next_packet_to_send(&passive);

        frame_data = first_packet_frame(packet, &frame_type, &frame_length);
        REQUIRE(frame_type == UTP_FRAME_TYPE_MAX_STREAM_DATA);
        REQUIRE(utp_frame_max_stream_data_decode(&max_stream_data, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(max_stream_data.stream_id == stream_id);
        REQUIRE(max_stream_data.maximum_stream_data == UTP_STREAM_DEFAULT_FLOW_WINDOW);
        REQUIRE(utp_connection_on_packet_sent(&passive, packet, 301u) == UTP_INTERNAL_ERROR_OK);
    }

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection rejects STREAM data beyond local connection receive window", "[stream][flow]")
{
    const utp_address_t  active_address  = loopback_address(13023u);
    const utp_address_t  passive_address = loopback_address(13024u);
    utp_packet_in_pool_t receive_pool    = {};
    utp_connection_t     active          = {};
    utp_connection_t     passive         = {};
    uint32_t             stream_id       = UINT32_MAX;
    utp_packet_out_t*    packet;
    utp_packet_in_t*     wire = nullptr;
    size_t               length;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 51u, 52u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 52u, 51u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 1u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    passive.local_max_data_advertised = 0u;

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abc"), 3u) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&active);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_in_pool_acquire(&receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &length) == UTP_INTERNAL_ERROR_OK);
    wire->length = static_cast<uint16_t>(length);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_in_received(&passive, wire, &active_address, 100u) ==
            UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL);
    REQUIRE(utp_internal_error_to_status(UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL) == UTP_STATUS_STREAM_FLOW_CONTROL);
    REQUIRE(passive.local_stream_data_received_total == 0u);

    utp_packet_in_release(wire);
    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection sends MAX_DATA and MAX_STREAM_DATA after application consumes stream bytes", "[stream][flow]")
{
    const uint64_t       connection_window = (uint64_t)UTP_STREAM_DEFAULT_FLOW_WINDOW * 4u;
    const uint64_t       stream_window     = UTP_STREAM_DEFAULT_FLOW_WINDOW;
    const utp_address_t  active_address    = loopback_address(13025u);
    const utp_address_t  passive_address   = loopback_address(13026u);
    utp_packet_in_pool_t receive_pool      = {};
    utp_connection_t     active            = {};
    utp_connection_t     passive           = {};
    uint32_t             stream_id         = UINT32_MAX;
    uint8_t              buffer[16]        = {};
    size_t               length            = 0u;
    bool                 fin               = false;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &passive_address, 16u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 62u, 61u, &active_address, 16u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abcdefghij"), 10u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 100u, &receive_pool);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&passive, stream_id);

        REQUIRE(stream != nullptr);
        passive.local_max_data_advertised        = connection_window - (connection_window / 10u);
        stream->local_max_stream_data_advertised = stream_window - (stream_window / 10u);
    }

    REQUIRE(utp_stream_read_internal(utp_connection_find_stream_internal(&passive, stream_id), buffer, sizeof(buffer),
                                     &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == 10u);
    REQUIRE(passive.local_stream_data_consumed_total == 10u);

    {
        uint8_t                     first_frame_type;
        uint8_t                     second_frame_type;
        size_t                      first_frame_length;
        size_t                      second_frame_length;
        size_t                      offset = 0u;
        const uint8_t*              first_frame_data;
        const uint8_t*              second_frame_data;
        utp_frame_max_data_t        max_data        = {};
        utp_frame_max_stream_data_t max_stream_data = {};
        utp_packet_out_t* const     packet          = utp_connection_next_packet_to_send(&passive);

        REQUIRE(packet != nullptr);
        {
            utp_packet_view_t view = {};

            REQUIRE(utp_packet_view_decode(&view, packet->raw_data, packet->data_size) == UTP_INTERNAL_ERROR_OK);
            REQUIRE(utp_packet_view_next_frame(&view, &offset, &first_frame_type, &first_frame_data,
                                               &first_frame_length) == UTP_INTERNAL_ERROR_OK);
            REQUIRE(utp_packet_view_next_frame(&view, &offset, &second_frame_type, &second_frame_data,
                                               &second_frame_length) == UTP_INTERNAL_ERROR_OK);
            while (offset < view.payload_length) {
                uint8_t        frame_type;
                const uint8_t* frame_data;
                size_t         frame_length;

                REQUIRE(utp_packet_view_next_frame(&view, &offset, &frame_type, &frame_data, &frame_length) ==
                        UTP_INTERNAL_ERROR_OK);
                REQUIRE(frame_type == UTP_FRAME_TYPE_PADDING);
            }
            REQUIRE(offset == view.payload_length);
        }
        REQUIRE(first_frame_type == UTP_FRAME_TYPE_MAX_DATA);
        REQUIRE(second_frame_type == UTP_FRAME_TYPE_MAX_STREAM_DATA);
        REQUIRE(utp_frame_max_data_decode(&max_data, first_frame_data, first_frame_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(max_data.maximum_data == connection_window + 10u);
        REQUIRE(utp_frame_max_stream_data_decode(&max_stream_data, second_frame_data, second_frame_length) ==
                UTP_INTERNAL_ERROR_OK);
        REQUIRE(max_stream_data.stream_id == stream_id);
        REQUIRE(max_stream_data.maximum_stream_data == stream_window + 10u);
        REQUIRE(passive.local_max_data_advertised == connection_window - (connection_window / 10u));
        REQUIRE(utp_connection_on_packet_sent(&passive, packet, 200u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(passive.local_max_data_advertised == connection_window + 10u);
        REQUIRE(utp_send_control_unacked_packet_count(&passive.send_control) == 1u);
    }

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("new flow credit can overtake an unacknowledged older update", "[stream][flow][reordering]")
{
    const utp_address_t active_address = loopback_address(13055u);
    const utp_address_t passive_address = loopback_address(13056u);
    utp_packet_in_pool_t pool = {};
    utp_connection_t active = {}, passive = {};
    uint32_t stream_id = UINT32_MAX;
    uint8_t buffer[10] = {};
    size_t length = 0u;
    bool fin = false;
    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &passive_address, 16u, 1280u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 62u, 61u, &active_address, 16u, 1280u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abcdefghijklmnopqrst"), 20u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 100u, &pool);
    utp_stream_t* stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    passive.local_max_data_advertised -= passive.local_max_data_advertised / 10u;
    stream->local_max_stream_data_advertised -= stream->local_max_stream_data_advertised / 10u;
    REQUIRE(utp_stream_read_internal(stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == 10u);
    utp_packet_out_t* first = utp_connection_next_packet_to_send_at(&passive, 200u);
    REQUIRE(first != nullptr);
    const uint64_t first_number = first->packet_number;
    REQUIRE(utp_connection_on_packet_sent(&passive, first, 200u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_read_internal(stream, buffer, sizeof(buffer), &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == 10u);
    utp_packet_out_t* second = utp_connection_next_packet_to_send_at(&passive, 50000u);
    REQUIRE(second != nullptr);
    utp_connection_control_slot_t* slot = nullptr;
    for (size_t i = 0; i < second->frame_meta_count; ++i) {
        if (second->frame_meta[i].frame_type == UTP_FRAME_TYPE_MAX_STREAM_DATA)
            slot = static_cast<utp_connection_control_slot_t*>(second->frame_meta[i].owner);
    }
    REQUIRE(slot != nullptr);
    const uint32_t second_generation = slot->queued_generation;
    REQUIRE(slot->queued);
    REQUIRE(slot->in_flight);
    REQUIRE(slot->in_flight_generation != second_generation);
    bool second_sent = false;
    SECTION("old acknowledgement arrives before new send") {
        // ACK the older generation while the newer packet is awaiting send.
        utp_ack_range_t range[] = {{first_number, first_number}};
        const utp_ack_info_t ack = {first_number, 0u, range, 1u, 1u};
        std::array<uint8_t, UTP_ACK_FRAME_HEADER_SIZE> ack_frame = {};
        std::array<uint8_t, UTP_PACKET_HEADER_SIZE + UTP_ACK_FRAME_HEADER_SIZE> wire = {};
        size_t ack_length = 0u;
        REQUIRE(utp_ack_encode(ack_frame.data(), ack_frame.size(), &ack, 0u, &ack_length) == UTP_INTERNAL_ERROR_OK);
        const utp_packet_header_t header = {61u, 62u, 99u, (uint16_t)ack_length, UTP_PACKET_TYPE_CTRL, 0u};
        REQUIRE(utp_proto_encode_header(wire.data(), wire.size(), &header) == UTP_INTERNAL_ERROR_OK);
        std::memcpy(wire.data() + UTP_PACKET_HEADER_SIZE, ack_frame.data(), ack_length);
        REQUIRE(utp_connection_on_packet_received(&passive, wire.data(), UTP_PACKET_HEADER_SIZE + ack_length,
                                                   &active_address, 51000u) == UTP_INTERNAL_ERROR_OK);
    }
    SECTION("old generation is lost before new send") {
        REQUIRE(utp_connection_on_retransmission_timeout(&passive, 51000u) == UTP_INTERNAL_ERROR_OK);
        utp_packet_out_t* retry = utp_connection_next_packet_to_send_at(&passive, 51001u);
        REQUIRE(utp_send_control_lost_packet_count(&passive.send_control) == 0u);
        if (retry != nullptr) {
            utp_connection_on_packet_abandoned(&passive, retry);
            utp_packet_out_pool_release(&passive.packet_pool, passive.packet_buffer_pool, retry);
        }
    }
    SECTION("old control keeps a closed stream alive until its ACK") {
        const uint64_t second_number = second->packet_number;
        REQUIRE(utp_connection_on_packet_sent(&passive, second, 50010u) == UTP_INTERNAL_ERROR_OK);
        second_sent = true;
        auto acknowledge = [&](uint64_t acked, uint64_t incoming_number, uint64_t time) {
            utp_ack_range_t range[] = {{acked, acked}};
            const utp_ack_info_t ack = {acked, 0u, range, 1u, 1u};
            std::array<uint8_t, UTP_ACK_FRAME_HEADER_SIZE> frame = {};
            std::array<uint8_t, UTP_PACKET_HEADER_SIZE + UTP_ACK_FRAME_HEADER_SIZE> wire = {};
            size_t ack_length = 0u;
            REQUIRE(utp_ack_encode(frame.data(), frame.size(), &ack, 0u, &ack_length) == UTP_INTERNAL_ERROR_OK);
            const utp_packet_header_t header = {61u, 62u, incoming_number, (uint16_t)ack_length, UTP_PACKET_TYPE_CTRL, 0u};
            REQUIRE(utp_proto_encode_header(wire.data(), wire.size(), &header) == UTP_INTERNAL_ERROR_OK);
            std::memcpy(wire.data() + UTP_PACKET_HEADER_SIZE, frame.data(), ack_length);
            REQUIRE(utp_connection_on_packet_received(&passive, wire.data(), UTP_PACKET_HEADER_SIZE + ack_length,
                                                       &active_address, time) == UTP_INTERNAL_ERROR_OK);
        };
        acknowledge(second_number, 99u, 51000u);
        stream->local_write_reset = true;
        stream->peer_reset = true;
        stream->stream_limit_released = true;
        uint32_t next_id = UINT32_MAX;
        REQUIRE(utp_connection_create_stream_internal(&passive, true, &next_id) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_connection_find_stream_internal(&passive, stream_id) != nullptr);
        acknowledge(first_number, 100u, 52000u);
        REQUIRE(utp_connection_create_stream_internal(&passive, true, &next_id) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_connection_find_stream_internal(&passive, stream_id) == nullptr);
    }
    if (!second_sent) {
        REQUIRE(slot->queued);
        REQUIRE(slot->queued_generation == second_generation);
        REQUIRE(utp_connection_on_packet_sent(&passive, second, 52000u) == UTP_INTERNAL_ERROR_OK);
    }
    if (!second_sent) {
        REQUIRE(slot->in_flight);
        REQUIRE(slot->in_flight_generation == second_generation);
    }
    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("connection read-view commit advances flow-control windows", "[stream][read_view][flow]")
{
    const uint64_t         connection_window = (uint64_t)UTP_STREAM_DEFAULT_FLOW_WINDOW * 4u;
    const utp_address_t    active_address    = loopback_address(13029u);
    const utp_address_t    passive_address   = loopback_address(13030u);
    utp_packet_in_pool_t   receive_pool      = {};
    utp_connection_t       active            = {};
    utp_connection_t       passive           = {};
    uint32_t               stream_id         = UINT32_MAX;
    utp_stream_read_view_t view              = {};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 81u, 82u, &passive_address, 16u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 82u, 81u, &active_address, 16u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&active, stream_id),
                                      reinterpret_cast<const uint8_t*>("abcd"), 4u) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 100u, &receive_pool);
    passive.local_max_data_advertised = connection_window - (connection_window / 10u);

    REQUIRE(utp_stream_acquire_read_view_internal(utp_connection_find_stream_internal(&passive, stream_id), &view) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(view.length == 4u);
    REQUIRE(utp_stream_commit_read_view_internal(utp_connection_find_stream_internal(&passive, stream_id), view.offset,
                                                 view.length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(passive.local_stream_data_consumed_total == 4u);
    {
        uint8_t              frame_type;
        size_t               frame_length;
        const uint8_t*       frame_data;
        utp_frame_max_data_t max_data = {};
        utp_packet_out_t*    packet   = utp_connection_next_packet_to_send(&passive);

        frame_data = first_packet_frame(packet, &frame_type, &frame_length);
        REQUIRE(frame_type == UTP_FRAME_TYPE_MAX_DATA);
        REQUIRE(utp_frame_max_data_decode(&max_data, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(max_data.maximum_data == connection_window + 4u);
        REQUIRE(utp_connection_on_packet_sent(&passive, packet, 200u) == UTP_INTERNAL_ERROR_OK);
    }

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("stream creation waits for MAX_STREAMS after sending STREAMS_BLOCKED", "[stream][stream_limit]")
{
    const utp_address_t       active_address  = loopback_address(13035u);
    const utp_address_t       passive_address = loopback_address(13036u);
    utp_packet_in_pool_t      receive_pool    = {};
    utp_connection_t          active          = {};
    utp_connection_t          passive         = {};
    uint32_t                  stream_id       = UINT32_MAX;
    uint8_t                   frame_type      = UTP_FRAME_TYPE_INVALID;
    size_t                    frame_length    = 0u;
    utp_frame_streams_limit_t blocked         = {};

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 101u, 102u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 102u, 101u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    active.peer_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] = 1u;

    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 0u);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_STREAM_LIMIT);
    {
        utp_packet_out_t* packet     = utp_connection_next_packet_to_send_at(&active, 100u);
        const uint8_t*    frame_data = first_packet_frame(packet, &frame_type, &frame_length);

        REQUIRE(frame_type == UTP_FRAME_TYPE_STREAMS_BLOCKED);
        REQUIRE(utp_frame_streams_blocked_decode(&blocked, frame_data, frame_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(blocked.stream_type == UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL);
        REQUIRE(blocked.stream_limit == 1u);
        REQUIRE(utp_connection_on_packet_sent(&active, packet, 100u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_connection_on_packet_received(&passive, packet->raw_data, packet->data_size, &active_address,
                                                  100u) == UTP_INTERNAL_ERROR_OK);
    }
    {
        utp_packet_out_t* packet = utp_connection_next_packet_to_send_at(&passive, 200u);

        REQUIRE(packet != nullptr);
        REQUIRE(utp_connection_on_packet_sent(&passive, packet, 200u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_connection_on_packet_received(&active, packet->raw_data, packet->data_size, &passive_address,
                                                  200u) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(active.peer_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] ==
            passive.local_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL]);
    REQUIRE(utp_connection_create_stream_internal(&active, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 4u);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("connection supports the default bidirectional and unidirectional stream quotas", "[stream][stream_limit]")
{
    const utp_address_t peer       = loopback_address(13037u);
    utp_connection_t    connection = {};
    uint32_t            stream_id  = UINT32_MAX;
    uint32_t            index;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 103u, 104u, &peer, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);

    for (index = 0u; index < 64u; ++index) {
        REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(stream_id == index * UTP_STREAM_TYPES);
    }
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_STREAM_LIMIT);

    for (index = 0u; index < 32u; ++index) {
        REQUIRE(utp_connection_create_stream_internal(&connection, false, &stream_id) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(stream_id == index * UTP_STREAM_TYPES + UTP_STREAM_UNIDIRECTIONAL);
    }
    REQUIRE(utp_connection_create_stream_internal(&connection, false, &stream_id) == UTP_INTERNAL_ERROR_STREAM_LIMIT);

    utp_connection_cleanup(&connection);
}

TEST_CASE("connection stream table has no fixed local concurrency cap", "[stream][stream_limit]")
{
    const utp_address_t peer       = loopback_address(13042u);
    utp_connection_t    connection = {};
    uint32_t            stream_id  = UINT32_MAX;
    uint32_t            index;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 109u, 110u, &peer, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);
    connection.peer_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] = 97u;

    for (index = 0u; index < 97u; ++index) {
        REQUIRE(utp_connection_create_stream_internal(&connection, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(stream_id == index * UTP_STREAM_TYPES);
    }
    REQUIRE(utp_hash_table_count(&connection.streams) == 97u);

    utp_connection_cleanup(&connection);
}

TEST_CASE("unidirectional streams enforce their sender and receiver roles and negotiated credit", "[stream][direction]")
{
    const utp_address_t  active_address  = loopback_address(13043u);
    const utp_address_t  passive_address = loopback_address(13044u);
    utp_packet_in_pool_t receive_pool    = {};
    utp_connection_t     active          = {};
    utp_connection_t     passive         = {};
    uint8_t              received[8]     = {};
    const uint8_t        data[]          = {'u', 'n', 'i'};
    uint32_t             local_stream_id;
    uint32_t             peer_stream_id;
    size_t               received_length;
    bool                 fin;
    utp_packet_out_t*    packet;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 111u, 112u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 112u, 111u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    {
        utp_frame_transport_params_t params = active.local_transport_params;

        params.initial_max_stream_data_uni = 64u;
        REQUIRE(utp_connection_set_local_transport_config(&active, &params, &active.local_ack_frequency, true, 30000u,
                                                          1500u, 3u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_connection_apply_peer_transport_params(&passive, &params) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 2u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);

    REQUIRE(utp_connection_create_stream_internal(&active, false, &local_stream_id) == UTP_INTERNAL_ERROR_OK);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, local_stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE(utp_stream_local_can_send(stream));
        REQUIRE_FALSE(utp_stream_local_can_receive(stream));
        REQUIRE(utp_stream_read_internal(stream, received, sizeof(received), &received_length, &fin) ==
                UTP_INTERNAL_ERROR_STATE);
    }

    REQUIRE(utp_connection_create_stream_internal(&passive, false, &peer_stream_id) == UTP_INTERNAL_ERROR_OK);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&passive, peer_stream_id);

        REQUIRE(stream->peer_max_stream_data == 64u);
        REQUIRE(utp_stream_write_internal(stream, data, sizeof(data)) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    }
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);
    {
        utp_stream_t* stream = utp_connection_find_stream_internal(&active, peer_stream_id);

        REQUIRE(stream != nullptr);
        REQUIRE_FALSE(utp_stream_local_can_send(stream));
        REQUIRE(utp_stream_local_can_receive(stream));
        REQUIRE(stream->local_max_stream_data_advertised == 64u);
        REQUIRE(utp_stream_write_internal(stream, data, sizeof(data)) == UTP_INTERNAL_ERROR_STATE);
        REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_STATE);
        REQUIRE(utp_stream_reset_internal(stream, 7u) == UTP_INTERNAL_ERROR_STATE);
        stream->local_max_stream_data_advertised = 61u;
        REQUIRE(utp_stream_read_internal(stream, received, sizeof(received), &received_length, &fin) ==
                UTP_INTERNAL_ERROR_OK);
        REQUIRE(received_length == sizeof(data));
        REQUIRE(std::memcmp(received, data, sizeof(data)) == 0);
        {
            size_t                      frame_length    = 0u;
            utp_frame_max_stream_data_t max_stream_data = {};
            const uint8_t*              frame;

            packet = utp_connection_next_packet_to_send(&active);
            frame  = packet_frame_of_type(packet, UTP_FRAME_TYPE_MAX_STREAM_DATA, &frame_length);
            REQUIRE(frame != nullptr);
            REQUIRE(utp_frame_max_stream_data_decode(&max_stream_data, frame, frame_length) == UTP_INTERNAL_ERROR_OK);
            REQUIRE(max_stream_data.stream_id == peer_stream_id);
            REQUIRE(max_stream_data.maximum_stream_data == 67u);
            REQUIRE(utp_connection_on_packet_sent(&active, packet, 200u) == UTP_INTERNAL_ERROR_OK);
        }
        REQUIRE(utp_stream_read_internal(stream, received, sizeof(received), &received_length, &fin) ==
                UTP_INTERNAL_ERROR_CLOSED);
        REQUIRE(utp_stream_is_closed(stream));
    }

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("peer STREAM on a locally initiated unidirectional stream is a protocol error", "[stream][direction]")
{
    const utp_address_t      active_address  = loopback_address(13045u);
    const utp_address_t      passive_address = loopback_address(13046u);
    utp_connection_t         active          = {};
    utp_connection_t         passive         = {};
    uint32_t                 stream_id;
    const uint8_t            data[]                                               = {'x'};
    uint8_t                  payload[UTP_FRAME_STREAM_HEADER_SIZE + sizeof(data)] = {};
    const utp_frame_stream_t frame      = {UTP_STREAM_FLAG_NONE, 0u, 0u, data, (uint16_t)sizeof(data)};
    uint8_t                  wire[1280] = {};
    utp_packet_out_t*        packet;
    size_t                   wire_length;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 113u, 114u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 114u, 113u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&active, false, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 2u);
    {
        utp_frame_stream_t invalid = frame;

        invalid.stream_id = stream_id;
        REQUIRE(utp_frame_stream_encode(payload, sizeof(payload), &invalid) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(utp_connection_queue_packet(&passive, UTP_PACKET_TYPE_CTRL, payload, sizeof(payload), false) ==
            UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&passive);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_out_flatten(packet, wire, sizeof(wire), &wire_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_sent(&passive, packet, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_received(&active, wire, wire_length, &passive_address, 100u) ==
            UTP_INTERNAL_ERROR_PROTOCOL);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
}

TEST_CASE("stream reclamation retains a stream referenced by an unacked FIN packet", "[stream][lifetime]")
{
    const utp_address_t peer       = loopback_address(13047u);
    utp_connection_t    connection = {};
    uint32_t            first_id;
    uint32_t            second_id;
    utp_stream_t*       first;
    utp_packet_out_t*   packet;

    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 115u, 116u, &peer, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &first_id) == UTP_INTERNAL_ERROR_OK);
    first           = utp_connection_find_stream_internal(&connection, first_id);
    first->peer_fin = true;
    REQUIRE(utp_stream_close_internal(first) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send_at(&connection, 100u);
    REQUIRE(packet != nullptr);
    REQUIRE(packet->stream_id == first_id);
    REQUIRE(packet->stream_data_size == 0u);
    REQUIRE(utp_connection_on_packet_sent(&connection, packet, 100u) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(utp_connection_create_stream_internal(&connection, true, &second_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(second_id != first_id);
    REQUIRE(utp_connection_find_stream_internal(&connection, first_id) == first);

    utp_connection_cleanup(&connection);
}

TEST_CASE("a completed peer stream releases a MAX_STREAMS credit", "[stream][stream_limit]")
{
    const utp_address_t       active_address  = loopback_address(13038u);
    const utp_address_t       passive_address = loopback_address(13039u);
    utp_packet_in_pool_t      receive_pool    = {};
    utp_connection_t          active          = {};
    utp_connection_t          passive         = {};
    utp_stream_t*             stream          = nullptr;
    utp_packet_out_t*         packet          = nullptr;
    utp_frame_streams_limit_t maximum         = {};
    const uint8_t*            frame           = nullptr;
    size_t                    frame_length    = 0u;
    uint32_t                  stream_id       = UINT32_MAX;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 105u, 106u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 106u, 105u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 4u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);
    active.local_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] = 1u;

    REQUIRE(utp_connection_create_stream_internal(&passive, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 1u);
    stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);

    stream = utp_connection_find_stream_internal(&active, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(stream->peer_fin);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&active, &passive, &active_address, 200u, &receive_pool);

    packet = utp_connection_next_packet_to_send_at(&active, 300u);
    REQUIRE(packet != nullptr);
    frame = packet_frame_of_type(packet, UTP_FRAME_TYPE_MAX_STREAMS, &frame_length);
    REQUIRE(frame != nullptr);
    REQUIRE(utp_frame_max_streams_decode(&maximum, frame, frame_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(maximum.stream_type == UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL);
    REQUIRE(maximum.stream_limit == 2u);
    REQUIRE(active.local_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] == 2u);
    REQUIRE(utp_connection_on_packet_sent(&active, packet, 300u) == UTP_INTERNAL_ERROR_OK);

    REQUIRE(utp_connection_create_stream_internal(&passive, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 5u);
    stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 400u, &receive_pool);
    REQUIRE(utp_connection_find_stream_internal(&active, stream_id) != nullptr);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("peer streams beyond MAX_STREAMS are rejected", "[stream][stream_limit]")
{
    const utp_address_t  active_address  = loopback_address(13040u);
    const utp_address_t  passive_address = loopback_address(13041u);
    utp_packet_in_pool_t receive_pool    = {};
    utp_connection_t     active          = {};
    utp_connection_t     passive         = {};
    utp_stream_t*        stream          = nullptr;
    utp_packet_out_t*    packet          = nullptr;
    utp_packet_in_t*     wire            = nullptr;
    uint32_t             stream_id       = UINT32_MAX;
    size_t               length          = 0u;

    REQUIRE(utp_connection_init(&active, UTP_CONNECTION_ROLE_ACTIVE, 107u, 108u, &passive_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&passive, UTP_CONNECTION_ROLE_PASSIVE, 108u, 107u, &active_address, 8u, 1280u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&receive_pool, nullptr, 2u, 1280u) == UTP_INTERNAL_ERROR_OK);
    active.state  = UTP_CONNECTION_STATE_CONNECTED;
    passive.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&active.send_control, true);
    utp_send_control_set_connected(&passive.send_control, true);
    active.local_max_streams[UTP_FRAME_STREAM_TYPE_BIDIRECTIONAL] = 1u;

    REQUIRE(utp_connection_create_stream_internal(&passive, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 1u);
    stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&passive, &active, &passive_address, 100u, &receive_pool);

    REQUIRE(utp_connection_create_stream_internal(&passive, true, &stream_id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(stream_id == 5u);
    stream = utp_connection_find_stream_internal(&passive, stream_id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    packet = utp_connection_next_packet_to_send(&passive);
    REQUIRE(packet != nullptr);
    REQUIRE(utp_packet_in_pool_acquire(&receive_pool, &wire) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_out_flatten(packet, wire->data, wire->capacity, &length) == UTP_INTERNAL_ERROR_OK);
    wire->length = static_cast<uint16_t>(length);
    REQUIRE(utp_connection_on_packet_sent(&passive, packet, 200u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_packet_in_received(&active, wire, &passive_address, 200u) ==
            UTP_INTERNAL_ERROR_STREAM_LIMIT);
    utp_packet_in_release(wire);

    utp_connection_cleanup(&passive);
    utp_connection_cleanup(&active);
    utp_packet_in_pool_cleanup(&receive_pool);
}

TEST_CASE("queued flow control survives stream repacketization", "[stream][flow][mtu]")
{
    const utp_address_t a_addr = loopback_address(13101u), b_addr = loopback_address(13102u);
    utp_connection_t a = {}, b = {};
    utp_packet_in_pool_t pool = {};
    uint32_t id = UINT32_MAX;
    uint8_t input[10] = {}, output[10] = {};
    std::array<uint8_t, 1400> outgoing = {};
    size_t length = 0u;
    bool fin = false;
    REQUIRE(utp_connection_init(&a, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &b_addr, 16u, 1500u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&b, UTP_CONNECTION_ROLE_PASSIVE, 62u, 61u, &a_addr, 16u, 1500u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 4u, 1500u) == UTP_INTERNAL_ERROR_OK);
    a.state = UTP_CONNECTION_STATE_CONNECTED;
    b.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&a.send_control, true);
    utp_send_control_set_connected(&b.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&a, true, &id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&a, id), input, sizeof(input)) == UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&a, &b, &a_addr, 100u, &pool);
    utp_stream_t* stream = utp_connection_find_stream_internal(&b, id);
    REQUIRE(stream != nullptr);
    b.local_max_data_advertised -= b.local_max_data_advertised / 10u;
    REQUIRE(utp_stream_read_internal(stream, output, sizeof(output), &length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(length == sizeof(input));
    REQUIRE(utp_stream_write_internal(stream, outgoing.data(), outgoing.size()) == UTP_INTERNAL_ERROR_OK);
    b.ack_scheduler.pending_count = 0u;
    utp_packet_out_t* original = utp_connection_next_packet_to_send_at(&b, 200u);
    REQUIRE(original != nullptr);
    REQUIRE((original->frame_types & UTP_FRAME_BIT(UTP_FRAME_TYPE_MAX_DATA)) != 0u);
    REQUIRE((original->frame_types & UTP_FRAME_BIT(UTP_FRAME_TYPE_STREAM)) != 0u);
    REQUIRE(original->data_size > 1252u);
    REQUIRE(original->slice_count == 2u);
    REQUIRE(original->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    const auto* original_data = static_cast<const uint8_t*>(original->slices[1].data);
    uint8_t* original_raw = original->raw_data;
    utp_connection_control_slot_t* slot = nullptr;
    for (size_t i = 0; i < original->frame_meta_count; ++i) {
        if (original->frame_meta[i].frame_type == UTP_FRAME_TYPE_MAX_DATA)
            slot = static_cast<utp_connection_control_slot_t*>(original->frame_meta[i].owner);
    }
    REQUIRE(slot != nullptr);
    const uint32_t generation = slot->queued_generation;
    REQUIRE(slot->queued);
    REQUIRE(utp_send_control_reschedule_packet(&b.send_control, original) == UTP_INTERNAL_ERROR_OK);
    b.mtu_discovery.current_mtu = 1280u;
    utp_packet_out_t* replacement = utp_connection_next_packet_to_send_at(&b, 201u);
    REQUIRE(replacement == original);
    REQUIRE(replacement->raw_data == original_raw);
    REQUIRE(replacement->slice_count == 2u);
    REQUIRE(replacement->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    REQUIRE(replacement->slices[1].data == original_data);
    REQUIRE(replacement->data_size <= 1252u);
    utp_packet_out_t* remainder = TAILQ_FIRST(&b.send_control.lost_packets);
    REQUIRE(remainder != nullptr);
    REQUIRE(TAILQ_NEXT(remainder, po_next) == nullptr);
    REQUIRE(remainder->slice_count == 2u);
    REQUIRE(remainder->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    REQUIRE(remainder->slices[1].data == original_data + replacement->stream_data_size);
    REQUIRE((replacement->frame_types & UTP_FRAME_BIT(UTP_FRAME_TYPE_MAX_DATA)) != 0u);
    REQUIRE(slot->queued);
    REQUIRE(slot->queued_generation == generation);
    const uint64_t sent_number = replacement->packet_number;
    REQUIRE(utp_connection_on_packet_sent(&b, replacement, 202u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE_FALSE(slot->queued);
    REQUIRE(slot->in_flight);
    REQUIRE(slot->in_flight_generation == generation);
    SECTION("acknowledgement clears the retained control") {
        utp_ack_range_t range[] = {{sent_number, sent_number}};
        const utp_ack_info_t ack = {sent_number, 0u, range, 1u, 1u};
        std::array<uint8_t, UTP_ACK_FRAME_HEADER_SIZE> frame = {};
        std::array<uint8_t, UTP_PACKET_HEADER_SIZE + UTP_ACK_FRAME_HEADER_SIZE> wire = {};
        size_t ack_length = 0u;
        REQUIRE(utp_ack_encode(frame.data(), frame.size(), &ack, 0u, &ack_length) == UTP_INTERNAL_ERROR_OK);
        const utp_packet_header_t header = {61u, 62u, 99u, (uint16_t)ack_length, UTP_PACKET_TYPE_CTRL, 0u};
        REQUIRE(utp_proto_encode_header(wire.data(), wire.size(), &header) == UTP_INTERNAL_ERROR_OK);
        std::memcpy(wire.data() + UTP_PACKET_HEADER_SIZE, frame.data(), ack_length);
        REQUIRE(utp_connection_on_packet_received(&b, wire.data(), UTP_PACKET_HEADER_SIZE + ack_length, &a_addr, 300u) == UTP_INTERNAL_ERROR_OK);
        REQUIRE_FALSE(slot->in_flight);
    }
    SECTION("loss requeues the retained control") {
        utp_packet_out_t* tracked = utp_send_ledger_find(&b.send_control.ledger, sent_number);
        REQUIRE(tracked != nullptr);
        REQUIRE(utp_send_ledger_remove(&b.send_control.ledger, tracked) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_send_control_reschedule_lost(&b.send_control, tracked) == UTP_INTERNAL_ERROR_OK);
        utp_packet_out_t* retry = utp_connection_next_packet_to_send_at(&b, 10000u);
        REQUIRE(retry != nullptr);
        REQUIRE(slot->pending);
        REQUIRE_FALSE(slot->in_flight);
        utp_connection_on_packet_abandoned(&b, retry);
        utp_packet_out_pool_release(&b.packet_pool, b.packet_buffer_pool, retry);
    }
    utp_connection_cleanup(&b);
    utp_connection_cleanup(&a);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("MTU loss split reuses stream slices across reordered acknowledgements", "[stream][mtu][reordering]")
{
    const utp_address_t        peer       = loopback_address(13103u);
    utp_connection_t           connection = {};
    std::array<uint8_t, 1400u> payload    = {};
    uint32_t                   id         = UINT32_MAX;
    for (size_t i = 0u; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>((i * 37u) % 251u);
    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &peer, 16u, 1500u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state                     = UTP_CONNECTION_STATE_CONNECTED;
    connection.mtu_discovery.enabled     = false;
    connection.mtu_discovery.current_mtu = 1500u;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &id) == UTP_INTERNAL_ERROR_OK);
    utp_stream_t* stream = utp_connection_find_stream_internal(&connection, id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_write_internal(stream, payload.data(), payload.size()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_close_internal(stream) == UTP_INTERNAL_ERROR_OK);
    utp_packet_out_t* original = utp_connection_next_packet_to_send(&connection);
    REQUIRE(original != nullptr);
    REQUIRE(original->stream_data_size == payload.size());
    REQUIRE(original->slice_count == 2u);
    REQUIRE(original->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    const auto*    original_data = static_cast<const uint8_t*>(original->slices[1].data);
    uint8_t*       original_raw  = original->raw_data;
    uint8_t*       original_wire = original->wire_data;
    const uint64_t old_number    = original->packet_number;
    REQUIRE(utp_connection_on_packet_sent(&connection, original, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_on_retransmission_timeout(&connection, 200u) == UTP_INTERNAL_ERROR_OK);
    connection.mtu_discovery.current_mtu = 1280u;
    size_t            free_before        = 0u;
    utp_packet_out_t* free_packet;
    TAILQ_FOREACH(free_packet, &connection.packet_pool.free_structs, po_next) { ++free_before; }
    REQUIRE(free_before > 0u);
    bool tested_allocation_failure = false;
    SECTION("allocation failure leaves the original available for retry")
    {
        tested_allocation_failure = true;
        std::vector<utp_packet_out_t*> held;
        while (!TAILQ_EMPTY(&connection.packet_pool.free_structs)) {
            utp_packet_out_t* packet = nullptr;
            REQUIRE(utp_packet_out_pool_acquire(&connection.packet_pool, connection.packet_buffer_pool,
                                                UTP_PACKET_HEADER_SIZE + UTP_FRAME_STREAM_HEADER_SIZE,
                                                &packet) == UTP_INTERNAL_ERROR_OK);
            held.push_back(packet);
        }
        const utp_allocator_t  fail      = {[](void*, size_t) -> void* { return nullptr; },
                                            [](void*, void*, size_t) -> void* { return nullptr; }, [](void*, void*) {},
                                            nullptr};
        const utp_allocator_t* allocator = connection.packet_pool.allocator;
        connection.packet_pool.allocator = &fail;
        REQUIRE(utp_connection_next_packet_to_send(&connection) == nullptr);
        REQUIRE(connection.packetization_error == UTP_INTERNAL_ERROR_NOMEM);
        connection.packet_pool.allocator = allocator;
        REQUIRE(TAILQ_FIRST(&connection.send_control.lost_packets) == original);
        REQUIRE(original->stream_data_size == payload.size());
        REQUIRE(original->slices[1].data == original_data);
        REQUIRE(original->attempt_count != 0u);
        REQUIRE(std::memcmp(original_data, payload.data(), payload.size()) == 0);
        for (utp_packet_out_t* packet : held)
            utp_packet_out_pool_release(&connection.packet_pool, connection.packet_buffer_pool, packet);
    }
    utp_packet_out_t* first = utp_connection_next_packet_to_send(&connection);
    REQUIRE(first == original);
    REQUIRE(first->raw_data == original_raw);
    REQUIRE(first->wire_data == original_wire);
    REQUIRE(first->slice_count == 2u);
    REQUIRE(first->slices[1].data == original_data);
    REQUIRE(first->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    const size_t first_length = first->stream_data_size;
    REQUIRE(first_length > 0u);
    REQUIRE(first_length < payload.size());
    REQUIRE((first->frame_meta[0].frame_flags & UTP_FRAME_META_FIN) == 0u);
    size_t free_after = 0u;
    TAILQ_FOREACH(free_packet, &connection.packet_pool.free_structs, po_next) { ++free_after; }
    REQUIRE(free_after + 1u == free_before);
    const uint64_t first_number = first->packet_number;
    REQUIRE(utp_connection_on_packet_sent(&connection, first, 300u) == UTP_INTERNAL_ERROR_OK);
    utp_packet_out_t* second = utp_connection_next_packet_to_send(&connection);
    REQUIRE(second != nullptr);
    REQUIRE(second != original);
    REQUIRE(second->slice_count == 2u);
    REQUIRE(second->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
    REQUIRE(second->slices[1].data == original_data + first_length);
    REQUIRE(second->stream_offset == first_length);
    REQUIRE(second->stream_data_size == payload.size() - first_length);
    REQUIRE((second->frame_meta[0].frame_flags & UTP_FRAME_META_FIN) != 0u);
    const uint64_t second_number = second->packet_number;
    REQUIRE(utp_connection_on_packet_sent(&connection, second, 400u) == UTP_INTERNAL_ERROR_OK);
    auto acknowledge = [&](uint64_t number, uint64_t incoming) {
        utp_ack_range_t                                                         range[] = {{number, number}};
        const utp_ack_info_t                                                    ack     = {number, 0u, range, 1u, 1u};
        std::array<uint8_t, UTP_ACK_FRAME_HEADER_SIZE>                          frame   = {};
        std::array<uint8_t, UTP_PACKET_HEADER_SIZE + UTP_ACK_FRAME_HEADER_SIZE> wire    = {};
        size_t                                                                  length  = 0u;
        REQUIRE(utp_ack_encode(frame.data(), frame.size(), &ack, 0u, &length) == UTP_INTERNAL_ERROR_OK);
        const utp_packet_header_t header = {62u, 61u, incoming, (uint16_t)length, UTP_PACKET_TYPE_CTRL, 0u};
        REQUIRE(utp_proto_encode_header(wire.data(), wire.size(), &header) == UTP_INTERNAL_ERROR_OK);
        std::memcpy(wire.data() + UTP_PACKET_HEADER_SIZE, frame.data(), length);
        REQUIRE(utp_connection_on_packet_received(&connection, wire.data(), UTP_PACKET_HEADER_SIZE + length, &peer,
                                                  1000u + incoming) == UTP_INTERNAL_ERROR_OK);
    };
    // An ACK for the old full-sized attempt must not release either split range.
    acknowledge(old_number, 100u);
    REQUIRE(stream->send_buffer_length == payload.size());
    SECTION("first fragment acknowledged first")
    {
        acknowledge(first_number, 101u);
        REQUIRE(stream->send_buffer_offset == first_length);
        REQUIRE(std::memcmp(second->slices[1].data, payload.data() + first_length, payload.size() - first_length) == 0);
        acknowledge(second_number, 102u);
    }
    SECTION("last fragment acknowledged first")
    {
        acknowledge(second_number, 101u);
        REQUIRE(stream->send_buffer_offset == 0u);
        REQUIRE(std::memcmp(first->slices[1].data, payload.data(), first_length) == 0);
        acknowledge(first_number, 102u);
    }
    if (tested_allocation_failure) {
        acknowledge(first_number, 101u);
        acknowledge(second_number, 102u);
    }
    REQUIRE(stream->send_buffer_offset == payload.size());
    REQUIRE(stream->send_buffer_length == 0u);
    REQUIRE(connection.stream_acked_bytes == payload.size());
    utp_connection_cleanup(&connection);
}

TEST_CASE("MTU split sizes every mixed-wire fragment for its payload", "[stream][mtu]")
{
    const utp_address_t        peer       = loopback_address(13104u);
    utp_connection_t           connection = {};
    std::array<uint8_t, 3500u> payload    = {};
    uint32_t                   id         = UINT32_MAX;
    REQUIRE(utp_connection_init(&connection, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &peer, 16u, 4096u) ==
            UTP_INTERNAL_ERROR_OK);
    connection.state                     = UTP_CONNECTION_STATE_CONNECTED;
    connection.mtu_discovery.enabled     = false;
    connection.mtu_discovery.current_mtu = 4096u;
    utp_send_control_set_connected(&connection.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&connection, true, &id) == UTP_INTERNAL_ERROR_OK);
    utp_stream_t* stream = utp_connection_find_stream_internal(&connection, id);
    REQUIRE(stream != nullptr);
    REQUIRE(utp_stream_write_internal(stream, payload.data(), payload.size()) == UTP_INTERNAL_ERROR_OK);
    utp_packet_out_t* original = utp_connection_next_packet_to_send(&connection);
    REQUIRE(original != nullptr);
    REQUIRE(original->stream_data_size == payload.size());
    REQUIRE(utp_send_control_reschedule_packet(&connection.send_control, original) == UTP_INTERNAL_ERROR_OK);
    connection.mtu_discovery.current_mtu = 1400u;
    size_t total                         = 0u;
    for (size_t i = 0u; i < 3u; ++i) {
        utp_packet_out_t* packet = utp_connection_next_packet_to_send(&connection);
        REQUIRE(packet != nullptr);
        if (i == 0u) REQUIRE(packet == original);
        REQUIRE(packet->stream_offset == total);
        REQUIRE(packet->data_size <= 1372u);
        REQUIRE(packet->slice_count == 2u);
        REQUIRE(packet->slices[1].source == UTP_PACKET_OUT_SLICE_EXTERNAL);
#if UTP_ENABLE_WIRE_OBFUSCATION
        REQUIRE(packet->wire_data != nullptr);
        REQUIRE(packet->wire_alloc_size >= packet->data_size);
#endif
        total += packet->stream_data_size;
        REQUIRE(utp_connection_on_packet_sent(&connection, packet, 100u + i) == UTP_INTERNAL_ERROR_OK);
    }
    REQUIRE(total == payload.size());
    utp_connection_cleanup(&connection);
}

TEST_CASE("lost mixed packet strips controls and reuses the stream slice", "[stream][flow][mtu]")
{
    const utp_address_t        a_addr = loopback_address(13105u), b_addr = loopback_address(13106u);
    utp_connection_t           a = {}, b = {};
    utp_packet_in_pool_t       pool      = {};
    std::array<uint8_t, 1400u> payload   = {};
    uint8_t                    input[10] = {}, output[10] = {};
    size_t                     read_length = 0u;
    bool                       fin         = false;
    uint32_t                   id          = UINT32_MAX;
    REQUIRE(utp_connection_init(&a, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &b_addr, 16u, 1500u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_connection_init(&b, UTP_CONNECTION_ROLE_PASSIVE, 62u, 61u, &a_addr, 16u, 1500u) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_packet_in_pool_init(&pool, nullptr, 4u, 1500u) == UTP_INTERNAL_ERROR_OK);
    a.state = b.state = UTP_CONNECTION_STATE_CONNECTED;
    utp_send_control_set_connected(&a.send_control, true);
    utp_send_control_set_connected(&b.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&a, true, &id) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(utp_connection_find_stream_internal(&a, id), input, sizeof(input)) ==
            UTP_INTERNAL_ERROR_OK);
    transfer_next_packet(&a, &b, &a_addr, 100u, &pool);
    utp_stream_t* stream = utp_connection_find_stream_internal(&b, id);
    REQUIRE(stream != nullptr);
    b.local_max_data_advertised -= b.local_max_data_advertised / 10u;
    REQUIRE(utp_stream_read_internal(stream, output, sizeof(output), &read_length, &fin) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_stream_write_internal(stream, payload.data(), payload.size()) == UTP_INTERNAL_ERROR_OK);
    b.ack_scheduler.pending_count = 0u;
    utp_packet_out_t* original    = utp_connection_next_packet_to_send_at(&b, 200u);
    REQUIRE(original != nullptr);
    REQUIRE((original->frame_types & UTP_FRAME_BIT(UTP_FRAME_TYPE_MAX_DATA)) != 0u);
    REQUIRE(original->slice_count == 2u);
    const auto*    source = static_cast<const uint8_t*>(original->slices[1].data);
    const uint64_t number = original->packet_number;
    REQUIRE(utp_connection_on_packet_sent(&b, original, 201u) == UTP_INTERNAL_ERROR_OK);
    utp_packet_out_t* tracked = utp_send_ledger_find(&b.send_control.ledger, number);
    REQUIRE(tracked == original);
    REQUIRE(utp_send_ledger_remove(&b.send_control.ledger, tracked) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_send_control_reschedule_lost(&b.send_control, tracked) == UTP_INTERNAL_ERROR_OK);
    b.mtu_discovery.current_mtu = 1280u;
    utp_packet_out_t* first     = utp_connection_next_packet_to_send_at(&b, 202u);
    REQUIRE(first == original);
    REQUIRE(first->control_prefix_size == 0u);
    REQUIRE(first->frame_types == UTP_FRAME_BIT(UTP_FRAME_TYPE_STREAM));
    REQUIRE(first->slice_count == 2u);
    REQUIRE(first->slices[1].data == source);
    REQUIRE(first->data_size <= 1252u);
    utp_packet_out_t* second = TAILQ_FIRST(&b.send_control.lost_packets);
    REQUIRE(second != nullptr);
    REQUIRE(second->slices[1].data == source + first->stream_data_size);
    REQUIRE(utp_connection_on_packet_sent(&b, first, 203u) == UTP_INTERNAL_ERROR_OK);
    utp_connection_cleanup(&b);
    utp_connection_cleanup(&a);
    utp_packet_in_pool_cleanup(&pool);
}

TEST_CASE("MTU shrink preserves queued ACK and STREAM before later stream data", "[stream][mtu][ack]") {
 const utp_address_t peer = loopback_address(14001u);
 utp_connection_t c = {}; uint32_t id = UINT32_MAX; std::array<uint8_t, 3500u> data = {};
 REQUIRE(utp_connection_init(&c, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &peer, 16u, 1500u) == UTP_INTERNAL_ERROR_OK);
 c.state = UTP_CONNECTION_STATE_CONNECTED; c.mtu_discovery.enabled = false; c.mtu_discovery.current_mtu = 1500u;
 utp_send_control_set_connected(&c.send_control, true);
 REQUIRE(utp_connection_create_stream_internal(&c, true, &id) == UTP_INTERNAL_ERROR_OK);
 auto* stream = utp_connection_find_stream_internal(&c, id);
 REQUIRE(utp_stream_write_internal(stream, data.data(), data.size()) == UTP_INTERNAL_ERROR_OK);
 REQUIRE(utp_receive_history_insert(&c.receive_history, 1u, 100u) == UTP_INTERNAL_ERROR_OK);
 (void)utp_ack_scheduler_on_packet(&c.ack_scheduler, 1u, 0u, true, false, 100u);
 auto* first = utp_connection_next_packet_to_send_at(&c, 200u);
 REQUIRE(first != nullptr); REQUIRE(first->transient_ack_size > 0u); REQUIRE(first->stream_offset == 0u);
 const auto first_len = first->stream_data_size;
 auto* second = utp_connection_next_packet_to_send_at(&c, 201u);
 REQUIRE(second != nullptr); REQUIRE(second->stream_offset == first_len);
 REQUIRE(utp_send_control_reschedule_packet(&c.send_control, second) == UTP_INTERNAL_ERROR_OK);
 REQUIRE(utp_send_control_reschedule_packet(&c.send_control, first) == UTP_INTERNAL_ERROR_OK);
 c.mtu_discovery.current_mtu = 1280u;
 auto* next = utp_connection_next_packet_to_send_at(&c, 202u);
 REQUIRE(next != nullptr);
 INFO("first_len=" << first_len << " next_offset=" << next->stream_offset << " next_send_offset=" << stream->next_send_offset);
 REQUIRE(next == first);
 REQUIRE(next->stream_offset == 0u);
 REQUIRE(next->transient_ack_size > 0u);
 REQUIRE(next->stream_data_size < first_len);
 REQUIRE(TAILQ_FIRST(&c.send_control.lost_packets)->stream_offset == next->stream_data_size);
 REQUIRE(stream->next_send_offset > first_len);
 utp_connection_on_packet_abandoned(&c, next); utp_packet_out_pool_release(&c.packet_pool,c.packet_buffer_pool,next);
 utp_connection_cleanup(&c);
}

TEST_CASE("MTU shrink rebuilds oversized ACK prefix while retaining STREAM", "[stream][mtu][ack]")
{
    const utp_address_t peer = loopback_address(14002u);
    utp_connection_t c = {};
    uint32_t id = UINT32_MAX;
    std::array<uint8_t, 1400u> data = {};
    REQUIRE(utp_connection_init(&c, UTP_CONNECTION_ROLE_ACTIVE, 61u, 62u, &peer, 16u, 1500u) == UTP_INTERNAL_ERROR_OK);
    c.state = UTP_CONNECTION_STATE_CONNECTED;
    c.mtu_discovery.enabled = false;
    c.mtu_discovery.current_mtu = 1500u;
    utp_send_control_set_connected(&c.send_control, true);
    REQUIRE(utp_connection_create_stream_internal(&c, true, &id) == UTP_INTERNAL_ERROR_OK);
    auto* stream = utp_connection_find_stream_internal(&c, id);
    REQUIRE(utp_stream_write_internal(stream, data.data(), data.size()) == UTP_INTERNAL_ERROR_OK);
    for (uint64_t n = 2u; n <= 320u; n += 2u)
        REQUIRE(utp_receive_history_insert(&c.receive_history, n, 100u) == UTP_INTERNAL_ERROR_OK);
    (void)utp_ack_scheduler_on_packet(&c.ack_scheduler, 320u, 0u, true, false, 100u);
    auto* original = utp_connection_next_packet_to_send_at(&c, 200u);
    REQUIRE(original != nullptr);
    REQUIRE(original->transient_ack_size > 1220u);
    REQUIRE(original->stream_data_size > 0u);
    REQUIRE(utp_send_control_reschedule_packet(&c.send_control, original) == UTP_INTERNAL_ERROR_OK);
    c.mtu_discovery.current_mtu = 1280u;
    auto* next = utp_connection_next_packet_to_send_at(&c, 201u);
    REQUIRE(next == original);
    REQUIRE(next->stream_offset == 0u);
    REQUIRE(next->transient_ack_size == 0u);
    REQUIRE(utp_connection_ack_pending_count(&c) > 0u);
    REQUIRE(utp_send_control_scheduled_packet_count(&c.send_control) == 0u);
    REQUIRE(utp_send_control_scheduled_bytes(&c.send_control) == 0u);
    utp_connection_on_packet_abandoned(&c, next);
    utp_packet_out_pool_release(&c.packet_pool, c.packet_buffer_pool, next);
    utp_connection_cleanup(&c);
}
