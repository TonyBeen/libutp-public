#include "context/send_control.h"

#include <assert.h>
#include <limits.h>
#include <string.h>

#include "proto/proto.h"
#include "util/allocator.h"

#define UTP_SEND_CONTROL_DEFAULT_PACKET_REORDERING_THRESHOLD 3u
#define UTP_SEND_CONTROL_MAX_PACKET_REORDERING_THRESHOLD     64u
#define UTP_SEND_CONTROL_MAX_TIME_REORDERING_STEPS            16u
#define UTP_SEND_CONTROL_REORDER_DECAY_ROUNDS                 32u
#define UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US UINT64_C(60000000)
#define UTP_SEND_CONTROL_DEFAULT_RTO_US              UINT64_C(500000)
#define UTP_SEND_CONTROL_MIN_RTO_US                  UINT64_C(200000)
#define UTP_SEND_CONTROL_INITIAL_RTT_US              UINT64_C(333333)
#define UTP_SEND_CONTROL_MAX_RTO_BACKOFFS            10u
#define UTP_SEND_CONTROL_MAX_TLP_COUNT               2u
#define UTP_SEND_CONTROL_PACER_GRANULARITY_US        1000u
#define UTP_SEND_CONTROL_ATTEMPT_BLOCK_SIZE          32u

static utp_internal_error_t utp_send_control_attempt_add_block(utp_send_control_t* control)
{
    utp_send_attempt_block_t* block;
    size_t                    allocation_size;
    size_t                    index;

    assert(control != NULL);
    allocation_size = control->attempt_block_size * sizeof(*block->nodes);
    block           = utp_allocator_alloc(NULL, sizeof(*block));
    if (block == NULL) {
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    block->nodes = utp_allocator_alloc(NULL, allocation_size);
    if (block->nodes == NULL) {
        utp_allocator_free(NULL, block);
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    block->next                = control->attempt_blocks;
    block->capacity            = control->attempt_block_size;
    control->attempt_blocks    = block;
    control->attempt_capacity += block->capacity;
    for (index = 0u; index < block->capacity; ++index) {
        block->nodes[index].free_next = control->attempt_free;
        control->attempt_free         = &block->nodes[index];
    }
    return UTP_INTERNAL_ERROR_OK;
}

static uint8_t utp_send_control_attempt_level(uint64_t packet_number)
{
    uint64_t value = packet_number ^ (packet_number >> 17u) ^ (packet_number >> 31u);
    uint8_t  level = 1u;

    while (level < UTP_SEND_ATTEMPT_MAX_LEVEL && (value & UINT64_C(3)) == 0u) {
        ++level;
        value >>= 2u;
    }
    return level;
}

static utp_send_attempt_node_t* utp_send_control_attempt_lower_bound(const utp_send_control_t* control,
                                                                     uint64_t                  packet_number)
{
    utp_send_attempt_node_t* node;
    uint8_t                  level;

    assert(control != NULL);
    node  = NULL;
    level = control->attempt_level;
    while (level != 0u) {
        --level;
        while ((node == NULL ? control->attempt_head[level] : node->next[level]) != NULL &&
               (node == NULL ? control->attempt_head[level] : node->next[level])->packet_number < packet_number) {
            node = node == NULL ? control->attempt_head[level] : node->next[level];
        }
    }
    return node == NULL ? control->attempt_head[0] : node->next[0];
}

static void utp_send_control_attempt_find_predecessors(
    const utp_send_control_t* control, uint64_t packet_number,
    utp_send_attempt_node_t* predecessors[UTP_SEND_ATTEMPT_MAX_LEVEL])
{
    utp_send_attempt_node_t* node;
    uint8_t                  level;
    uint8_t                  clear_index;

    assert(control != NULL);
    assert(predecessors != NULL);
    node = NULL;
    for (level = control->attempt_level; level != 0u; --level) {
        const uint8_t index = (uint8_t)(level - 1u);

        while ((node == NULL ? control->attempt_head[index] : node->next[index]) != NULL &&
               (node == NULL ? control->attempt_head[index] : node->next[index])->packet_number < packet_number) {
            node = node == NULL ? control->attempt_head[index] : node->next[index];
        }
        predecessors[index] = node;
    }
    for (clear_index = control->attempt_level; clear_index < UTP_SEND_ATTEMPT_MAX_LEVEL; ++clear_index) {
        predecessors[clear_index] = NULL;
    }
}

static void utp_send_control_attempt_unlink_index(utp_send_control_t* control, utp_send_attempt_node_t* target)
{
    utp_send_attempt_node_t* predecessors[UTP_SEND_ATTEMPT_MAX_LEVEL];
    uint8_t                  level;

    assert(control != NULL);
    assert(target != NULL);
    utp_send_control_attempt_find_predecessors(control, target->packet_number, predecessors);
    for (level = 0u; level < control->attempt_level; ++level) {
        utp_send_attempt_node_t** link =
            predecessors[level] == NULL ? &control->attempt_head[level] : &predecessors[level]->next[level];

        if (*link == target) {
            *link = target->next[level];
        }
    }
    while (control->attempt_level > 1u && control->attempt_head[control->attempt_level - 1u] == NULL) {
        --control->attempt_level;
    }
}

static void utp_send_control_attempt_release(utp_send_control_t* control, utp_send_attempt_node_t* node)
{
    utp_packet_out_t* packet;

    assert(control != NULL);
    assert(node != NULL);
    packet = node->packet;
    assert(packet != NULL);
    utp_send_control_attempt_unlink_index(control, node);
    if (node->packet_prev != NULL) {
        node->packet_prev->packet_next = node->packet_next;
    } else {
        packet->attempts = node->packet_next;
    }
    if (node->packet_next != NULL) {
        node->packet_next->packet_prev = node->packet_prev;
    }
    node->packet          = NULL;
    node->packet_next     = NULL;
    node->packet_prev     = NULL;
    node->free_next       = control->attempt_free;
    control->attempt_free = node;
    assert(control->attempt_count != 0u);
    assert(packet->attempt_count != 0u);
    --control->attempt_count;
    --packet->attempt_count;
}

static utp_internal_error_t utp_send_control_record_attempt(utp_send_control_t* control, utp_packet_out_t* packet)
{
    utp_send_attempt_node_t* predecessors[UTP_SEND_ATTEMPT_MAX_LEVEL];
    utp_send_attempt_node_t* node;
    uint8_t                  level;

    assert(control != NULL);
    assert(packet != NULL);
    assert(packet->packet_number != 0u);
    assert(packet->sent_time_us != 0u);
    if (control->attempt_free == NULL) {
        const utp_internal_error_t error = utp_send_control_attempt_add_block(control);

        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    utp_send_control_attempt_find_predecessors(control, packet->packet_number, predecessors);
    node = predecessors[0] == NULL ? control->attempt_head[0] : predecessors[0]->next[0];
    if (node != NULL && node->packet_number == packet->packet_number) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    node                  = control->attempt_free;
    control->attempt_free = node->free_next;
    node->packet          = packet;
    node->packet_number   = packet->packet_number;
    node->sent_time_us    = packet->sent_time_us;
    node->packet_prev     = NULL;
    node->packet_next     = packet->attempts;
    if (packet->attempts != NULL) {
        packet->attempts->packet_prev = node;
    }
    packet->attempts = node;
    ++packet->attempt_count;
    level = utp_send_control_attempt_level(node->packet_number);
    if (level > control->attempt_level) {
        while (control->attempt_level < level) {
            predecessors[control->attempt_level] = NULL;
            ++control->attempt_level;
        }
    }
    for (uint8_t index = 0u; index < level; ++index) {
        node->next[index] =
            predecessors[index] == NULL ? control->attempt_head[index] : predecessors[index]->next[index];
        if (predecessors[index] == NULL) {
            control->attempt_head[index] = node;
        } else {
            predecessors[index]->next[index] = node;
        }
    }
    for (uint8_t index = level; index < UTP_SEND_ATTEMPT_MAX_LEVEL; ++index) {
        node->next[index] = NULL;
    }
    ++control->attempt_count;
    return UTP_INTERNAL_ERROR_OK;
}

static uint64_t utp_send_control_packet_size(const utp_packet_out_t* packet)
{
    assert(packet != NULL);
    return (packet->po_flags & UTP_PO_ENCRYPTED) != 0u ? packet->wire_data_size : packet->data_size;
}

static void utp_send_control_add_saturating(uint64_t* destination, uint64_t value)
{
    assert(destination != NULL);
    *destination = value > UINT64_MAX - *destination ? UINT64_MAX : *destination + value;
}

static uint32_t utp_send_control_delay_histogram_bucket(uint64_t value)
{
    uint32_t bucket = 0u;

    while (value > 1u) {
        value >>= 1u;
        ++bucket;
    }
    return bucket;
}

static uint64_t utp_send_control_histogram_percentile(const uint64_t* buckets, size_t bucket_count, uint32_t per_mille,
                                                      bool logarithmic)
{
    uint64_t total = 0u;
    uint64_t target;
    uint64_t observed = 0u;

    assert(buckets != NULL);
    if (per_mille == 0u || per_mille > 1000u) {
        return 0u;
    }
    for (size_t index = 0u; index < bucket_count; ++index) {
        utp_send_control_add_saturating(&total, buckets[index]);
    }
    if (total == 0u) {
        return 0u;
    }
    target = total / UINT64_C(1000) * per_mille;
    {
        const uint64_t remainder_product = total % UINT64_C(1000) * per_mille;

        target += remainder_product / UINT64_C(1000);
        if (remainder_product % UINT64_C(1000) != 0u) {
            ++target;
        }
    }
    for (size_t index = 0u; index < bucket_count; ++index) {
        utp_send_control_add_saturating(&observed, buckets[index]);
        if (observed >= target) {
            if (!logarithmic) {
                return (uint64_t)index;
            }
            return index >= 64u ? UINT64_MAX : UINT64_C(1) << index;
        }
    }
    return logarithmic ? UINT64_MAX : (uint64_t)(bucket_count - 1u);
}

static void utp_send_control_record_first_threshold_loss(utp_send_control_t* control, utp_packet_out_t* packet,
                                                         uint8_t reasons, uint64_t now_us)
{
    utp_send_control_observation_t* observation;
    const uint64_t                  packet_size = utp_send_control_packet_size(packet);

    assert(control != NULL);
    assert(packet != NULL);
    assert(reasons != UTP_PACKET_LOSS_REASON_NONE);
    if (packet->loss_reasons != UTP_PACKET_LOSS_REASON_NONE) {
        return;
    }
    observation                              = &control->observation;
    packet->loss_reasons                     = reasons;
    packet->loss_original_packet_number      = packet->packet_number;
    packet->loss_largest_acked_packet_number = control->largest_acked_packet_number;
    packet->loss_declared_time_us            = now_us;
    if (reasons == UTP_PACKET_LOSS_REASON_PACKET_THRESHOLD) {
        utp_send_control_add_saturating(&observation->packet_threshold_loss_packets, 1u);
        utp_send_control_add_saturating(&observation->packet_threshold_loss_bytes, packet_size);
    } else if (reasons == UTP_PACKET_LOSS_REASON_TIME_THRESHOLD) {
        utp_send_control_add_saturating(&observation->time_threshold_loss_packets, 1u);
        utp_send_control_add_saturating(&observation->time_threshold_loss_bytes, packet_size);
    } else {
        utp_send_control_add_saturating(&observation->combined_threshold_loss_packets, 1u);
        utp_send_control_add_saturating(&observation->combined_threshold_loss_bytes, packet_size);
    }
}

static void utp_send_control_record_spurious_threshold_loss(utp_send_control_t* control, const utp_packet_out_t* packet,
                                                            uint64_t matched_packet_number, uint64_t now_us)
{
    utp_send_control_observation_t* observation;
    uint64_t                        reorder_depth;
    uint64_t                        delay_us;
    uint32_t                        delay_bucket;
    const uint64_t                  packet_size = utp_send_control_packet_size(packet);

    assert(control != NULL);
    assert(packet != NULL);
    if (packet->loss_reasons == UTP_PACKET_LOSS_REASON_NONE ||
        matched_packet_number != packet->loss_original_packet_number) {
        return;
    }
    observation   = &control->observation;
    reorder_depth = packet->loss_largest_acked_packet_number > packet->loss_original_packet_number
                        ? packet->loss_largest_acked_packet_number - packet->loss_original_packet_number
                        : 0u;
    if ((packet->loss_reasons & UTP_PACKET_LOSS_REASON_PACKET_THRESHOLD) != 0u &&
        reorder_depth > control->packet_reordering_threshold) {
        control->packet_reordering_threshold =
            reorder_depth > UTP_SEND_CONTROL_MAX_PACKET_REORDERING_THRESHOLD
                ? UTP_SEND_CONTROL_MAX_PACKET_REORDERING_THRESHOLD
                : (uint32_t)reorder_depth;
    }
    control->recovery_rounds_without_spurious = 0u;
    if ((packet->loss_reasons & UTP_PACKET_LOSS_REASON_TIME_THRESHOLD) != 0u &&
        packet->loss_largest_acked_packet_number > control->last_time_reordering_ack_watermark) {
        control->last_time_reordering_ack_watermark = packet->loss_largest_acked_packet_number;
        if (control->time_reordering_steps < UTP_SEND_CONTROL_MAX_TIME_REORDERING_STEPS) {
            ++control->time_reordering_steps;
        }
    }
    delay_us      = now_us >= packet->loss_declared_time_us ? now_us - packet->loss_declared_time_us : 0u;
    if (reorder_depth > observation->reorder_depth_max) {
        observation->reorder_depth_max = reorder_depth;
    }
    if (delay_us > observation->late_ack_delay_max_us) {
        observation->late_ack_delay_max_us = delay_us;
    }
    ++observation->reorder_depth_histogram[reorder_depth < UTP_SEND_CONTROL_REORDER_HISTOGRAM_BUCKETS
                                               ? (size_t)reorder_depth
                                               : UTP_SEND_CONTROL_REORDER_HISTOGRAM_BUCKETS - 1u];
    delay_bucket = utp_send_control_delay_histogram_bucket(delay_us);
    ++observation->late_ack_delay_histogram[delay_bucket];
    if (packet->loss_reasons == UTP_PACKET_LOSS_REASON_PACKET_THRESHOLD) {
        utp_send_control_add_saturating(&observation->spurious_packet_threshold_loss_packets, 1u);
        utp_send_control_add_saturating(&observation->spurious_packet_threshold_loss_bytes, packet_size);
    } else if (packet->loss_reasons == UTP_PACKET_LOSS_REASON_TIME_THRESHOLD) {
        utp_send_control_add_saturating(&observation->spurious_time_threshold_loss_packets, 1u);
        utp_send_control_add_saturating(&observation->spurious_time_threshold_loss_bytes, packet_size);
    } else {
        utp_send_control_add_saturating(&observation->spurious_combined_threshold_loss_packets, 1u);
        utp_send_control_add_saturating(&observation->spurious_combined_threshold_loss_bytes, packet_size);
    }
}

static void utp_send_control_record_transmission(utp_send_control_t* control, const utp_packet_out_t* packet,
                                                 bool first_attempt)
{
    uint64_t*      destination;
    const uint64_t packet_size = utp_send_control_packet_size(packet);

    assert(control != NULL);
    assert(packet != NULL);
    destination =
        first_attempt ? &control->observation.original_transmitted_bytes : &control->observation.retransmitted_bytes;
    utp_send_control_add_saturating(destination, packet_size);
}

static void utp_send_control_packet_info(const utp_packet_out_t* packet, utp_congestion_packet_info_t* info)
{
    assert(packet != NULL);
    assert(info != NULL);
    info->packet_number = packet->packet_number;
    info->sent_time_us  = packet->sent_time_us;
    info->packet_size   = (uint32_t)utp_send_control_packet_size(packet);
    info->state         = packet->bw_state == NULL ? (void*)&packet->bw_packet_state : packet->bw_state;
}

static uint64_t utp_send_control_pacing_interval(const utp_send_control_t* control, uint64_t packet_size)
{
    uint64_t rate;
    uint64_t numerator;

    assert(control != NULL);
    assert(control->congestion != NULL);
    rate = utp_congestion_get_pacing_rate(control->congestion, 0);
    if (rate == 0u || packet_size == 0u || packet_size > UINT64_MAX / UINT64_C(1000000)) {
        return 1u;
    }
    numerator = packet_size * UINT64_C(1000000);
    return numerator / rate + (numerator % rate == 0u ? 0u : 1u);
}

static void utp_send_control_ack_result_add(utp_send_control_ack_result_t* result, const utp_packet_out_t* packet,
                                            uint64_t packet_number, uint64_t sent_time_us, bool in_flight)
{
    assert(result != NULL);
    assert(packet != NULL);
    const uint64_t packet_size = utp_send_control_packet_size(packet);

    if (in_flight) {
        result->ledger.acknowledged_bytes = packet_size > UINT64_MAX - result->ledger.acknowledged_bytes
                                                ? UINT64_MAX
                                                : result->ledger.acknowledged_bytes + packet_size;
    }
    ++result->ledger.acknowledged_packet_count;
    if (packet_number > result->ledger.largest_acknowledged_packet_number) {
        result->ledger.largest_acknowledged_packet_number = packet_number;
        result->ledger.largest_acknowledged_sent_time_us  = sent_time_us;
    }
}

static bool utp_send_control_ack_contains(const utp_ack_info_t* ack, uint64_t packet_number)
{
    assert(ack != NULL);
    for (size_t index = 0u; index < ack->range_count; ++index) {
        if (packet_number >= ack->ranges[index].low && packet_number <= ack->ranges[index].high) {
            return true;
        }
    }
    return false;
}

static utp_internal_error_t utp_send_control_acknowledge_packet(utp_send_control_t* control, const utp_ack_info_t* ack,
                                                                utp_packet_out_t* packet,
                                                                uint64_t          matched_packet_number,
                                                                uint64_t matched_sent_time_us, uint64_t now_us,
                                                                struct utp_packet_out_tailq*   acknowledged_packets,
                                                                utp_send_control_ack_result_t* result)
{
    assert(control != NULL);
    assert(ack != NULL);
    assert(packet != NULL);
    assert(acknowledged_packets != NULL);
    assert(result != NULL);
    assert(now_us != 0u);
    const bool           in_flight       = (packet->po_flags & UTP_PO_UNACKED) != 0u;
    const bool           current_attempt = in_flight && utp_send_control_ack_contains(ack, packet->packet_number);
    const uint64_t       acknowledged_packet_number = current_attempt ? packet->packet_number : matched_packet_number;
    const uint64_t       acknowledged_sent_time_us  = current_attempt ? packet->sent_time_us : matched_sent_time_us;
    utp_internal_error_t error;

    if (in_flight) {
        error = utp_send_ledger_remove(&control->ledger, packet);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    } else if ((packet->po_flags & UTP_PO_LOST) != 0u) {
        if (control->lost_packet_count == 0u) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        TAILQ_REMOVE(&control->lost_packets, packet, po_next);
        packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_LOST);
        --control->lost_packet_count;
    } else if ((packet->po_flags & (UTP_PO_SCHED | UTP_PO_RESET_PACKNO)) == (UTP_PO_SCHED | UTP_PO_RESET_PACKNO)) {
        const uint64_t packet_size = utp_send_control_packet_size(packet);

        /*
         * A packet selected from the loss queue can be put back on the
         * scheduled queue when UDP batching makes only a prefix writable. A
         * delayed ACK for its previous attempt remains valid until the new
         * packet number is actually sent. Cancel that pending retransmission
         * instead of treating the normal reordering race as state corruption.
         */
        if (control->scheduled_packet_count == 0u || packet_size > control->scheduled_byte_count) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        TAILQ_REMOVE(&control->scheduled_packets, packet, po_next);
        packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_SCHED);
        --control->scheduled_packet_count;
        control->scheduled_byte_count -= packet_size;
    } else {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (current_attempt && control->congestion != NULL) {
        utp_congestion_packet_info_t info;

        utp_send_control_packet_info(packet, &info);
        utp_congestion_on_ack(control->congestion, &info, now_us, control->app_limited ? 1 : 0);
        packet->bw_state = info.state;
    }
    utp_send_control_ack_result_add(result, packet, acknowledged_packet_number, acknowledged_sent_time_us, in_flight);
    utp_send_control_add_saturating(&control->observation.acknowledged_bytes, utp_send_control_packet_size(packet));
    utp_send_control_record_spurious_threshold_loss(control, packet, matched_packet_number, now_us);
    if (current_attempt && (!result->rtt_acknowledged_current_attempt ||
                            acknowledged_packet_number > result->rtt_acknowledged_packet_number)) {
        result->rtt_acknowledged_packet_number   = acknowledged_packet_number;
        result->rtt_acknowledged_sent_time_us    = acknowledged_sent_time_us;
        result->rtt_acknowledged_current_attempt = true;
    }
    utp_send_control_forget_packet_attempts(control, packet);
    TAILQ_INSERT_TAIL(acknowledged_packets, packet, po_next);
    return UTP_INTERNAL_ERROR_OK;
}

static utp_internal_error_t utp_send_control_acknowledge_attempts(utp_send_control_t*            control,
                                                                  const utp_ack_info_t*          ack,
                                                                  struct utp_packet_out_tailq*   acknowledged_packets,
                                                                  utp_send_control_ack_result_t* result,
                                                                  uint64_t                       now_us)
{
    assert(control != NULL);
    assert(ack != NULL);
    assert(acknowledged_packets != NULL);
    assert(result != NULL);
    assert(now_us != 0u);
    for (size_t range_index = 0u; range_index < ack->range_count; ++range_index) {
        const utp_ack_range_t*   range = &ack->ranges[range_index];
        utp_send_attempt_node_t* node  = utp_send_control_attempt_lower_bound(control, range->low);

        while (node != NULL && node->packet_number <= range->high) {
            utp_packet_out_t*    packet        = node->packet;
            const uint64_t       packet_number = node->packet_number;
            utp_internal_error_t error         = utp_send_control_acknowledge_packet(
                control, ack, packet, packet_number, node->sent_time_us, now_us, acknowledged_packets, result);

            if (error != UTP_INTERNAL_ERROR_OK) {
                return error;
            }
            node = packet_number == UTP_PACKET_NUMBER_MAX
                       ? NULL
                       : utp_send_control_attempt_lower_bound(control, packet_number + 1u);
        }
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_control_init(utp_send_control_t* control, size_t packet_limit,
                                           uint32_t retransmittable_frame_mask, uint64_t gap_warning_threshold,
                                           uint64_t peer_max_ack_delay_us)
{
    utp_internal_error_t error;

    if (control == NULL) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    memset(control, 0, sizeof(*control));
    error = utp_send_ledger_init(&control->ledger, packet_limit, retransmittable_frame_mask);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    // 发送尝试索引按固定批次增长，不能跟随逻辑队列上限预分配。
    control->attempt_block_size = UTP_SEND_CONTROL_ATTEMPT_BLOCK_SIZE;
    control->attempt_level      = 1u;
    error                       = utp_send_control_attempt_add_block(control);
    if (error != UTP_INTERNAL_ERROR_OK) {
        utp_send_ledger_cleanup(&control->ledger);
        return error;
    }
    utp_send_history_init(&control->send_history, gap_warning_threshold);
    TAILQ_INIT(&control->scheduled_packets);
    TAILQ_INIT(&control->lost_packets);
    TAILQ_INIT(&control->discarded_packets);
    control->peer_max_ack_delay_us           = peer_max_ack_delay_us;
    control->scheduled_packet_limit          = packet_limit;
    control->packet_reordering_threshold     = UTP_SEND_CONTROL_DEFAULT_PACKET_REORDERING_THRESHOLD;
    utp_pacer_init(&control->pacer, UTP_SEND_CONTROL_PACER_GRANULARITY_US);
    return UTP_INTERNAL_ERROR_OK;
}

void utp_send_control_cleanup(utp_send_control_t* control)
{
    utp_packet_out_t* packet;

    if (control == NULL) {
        return;
    }
    while ((packet = TAILQ_FIRST(&control->scheduled_packets)) != NULL) {
        TAILQ_REMOVE(&control->scheduled_packets, packet, po_next);
        packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_SCHED);
    }
    while ((packet = TAILQ_FIRST(&control->lost_packets)) != NULL) {
        TAILQ_REMOVE(&control->lost_packets, packet, po_next);
        packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_LOST);
    }
    while ((packet = TAILQ_FIRST(&control->discarded_packets)) != NULL) {
        TAILQ_REMOVE(&control->discarded_packets, packet, po_next);
    }
    utp_send_ledger_cleanup(&control->ledger);
    while (control->attempt_blocks != NULL) {
        utp_send_attempt_block_t* block = control->attempt_blocks;

        control->attempt_blocks = block->next;
        utp_allocator_free(NULL, block->nodes);
        utp_allocator_free(NULL, block);
    }
    memset(control, 0, sizeof(*control));
}

bool utp_send_control_can_record_attempt(utp_send_control_t* control, const utp_packet_out_t* packet)
{
    assert(control != NULL);
    assert(packet != NULL);
    if ((packet->local_flags & UTP_POL_NO_TRACK_ON_SEND) != 0u) {
        return true;
    }
    if (control->ledger.packet_count >= control->ledger.packet_limit) {
        return false;
    }
    return control->attempt_free != NULL || utp_send_control_attempt_add_block(control) == UTP_INTERNAL_ERROR_OK;
}

void utp_send_control_forget_packet_attempts(utp_send_control_t* control, utp_packet_out_t* packet)
{
    utp_send_attempt_node_t* node;

    assert(control != NULL);
    assert(packet != NULL);
    while ((node = packet->attempts) != NULL) {
        utp_send_control_attempt_release(control, node);
    }
}

utp_internal_error_t utp_send_control_on_packet_sent(utp_send_control_t* control, utp_packet_out_t* packet)
{
    utp_internal_error_t         error;
    utp_congestion_packet_info_t info;
    uint64_t                     packet_size;
    uint64_t                     inflight_before;
    uint64_t                     packet_count_before;
    bool                         first_attempt;

    assert(control != NULL);
    assert(packet != NULL);
    if (packet->sent_time_us == 0u) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if ((packet->po_flags & (UTP_PO_SCHED | UTP_PO_UNACKED | UTP_PO_LOST)) != 0u) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    first_attempt = packet->attempt_count == 0u && (packet->local_flags & UTP_POL_REPACKETIZED) == 0u;
    if ((packet->local_flags & UTP_POL_NO_TRACK_ON_SEND) != 0u) {
        // ACK-only 等非跟踪包仍占用包号；否则对端确认它们时会被误判为 ACK 了尚未发送的包。
        error = utp_send_history_update(&control->send_history, packet->packet_number);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
        control->last_sent_time_us = packet->sent_time_us;
        if (packet->packet_number > control->current_packet_number) {
            control->current_packet_number = packet->packet_number;
        }
        utp_send_control_record_transmission(control, packet, first_attempt);
        return UTP_INTERNAL_ERROR_OK;
    }
    error = utp_send_ledger_track(&control->ledger, packet);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    error = utp_send_control_record_attempt(control, packet);
    if (error != UTP_INTERNAL_ERROR_OK) {
        (void)utp_send_ledger_remove(&control->ledger, packet);
        return error;
    }
    error = utp_send_history_update(&control->send_history, packet->packet_number);
    if (error != UTP_INTERNAL_ERROR_OK) {
        (void)utp_send_ledger_remove(&control->ledger, packet);
        utp_send_control_attempt_release(control, packet->attempts);
        return error;
    }
    packet_size         = utp_send_control_packet_size(packet);
    inflight_before     = utp_send_ledger_bytes_in_flight(&control->ledger) - packet_size;
    packet_count_before = utp_send_ledger_packet_count(&control->ledger) - 1u;
    if (control->congestion != NULL) {
        utp_send_control_packet_info(packet, &info);
        utp_congestion_on_packet_sent(control->congestion, &info, inflight_before, control->app_limited ? 1 : 0);
        packet->bw_state = info.state;
    }
    if (control->pacing_enabled) {
        utp_pacer_packet_scheduled(&control->pacer, packet_count_before, false,
                                   utp_send_control_pacing_interval(control, packet_size));
    }
    control->last_sent_time_us = packet->sent_time_us;
    if (packet->packet_number > control->current_packet_number) {
        control->current_packet_number = packet->packet_number;
    }
    packet->po_flags &= (uint16_t)(UINT16_MAX ^ (UTP_PO_LOST | UTP_PO_LOSS_RECORDED | UTP_PO_RESET_PACKNO));
    packet->local_flags &=
        (uint16_t)(UINT16_MAX ^ (UTP_POL_FACKED | UTP_POL_LOSS | UTP_POL_RECOVERY_PROBE));
    utp_send_control_record_transmission(control, packet, first_attempt);
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_control_allocate_packet_number(utp_send_control_t* control, uint64_t* packet_number)
{
    assert(control != NULL);
    assert(packet_number != NULL);
    if (control->current_packet_number >= UTP_PACKET_NUMBER_MAX) {
        return UTP_INTERNAL_ERROR_LIMIT;
    }
    ++control->current_packet_number;
    *packet_number = control->current_packet_number;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_control_adopt_next_packet_number(utp_send_control_t* control, uint64_t next_packet_number)
{
    uint64_t             largest_adopted_packet_number;
    utp_internal_error_t error;

    assert(control != NULL);
    if (next_packet_number == 0u || next_packet_number > UTP_PACKET_NUMBER_MAX + 1u ||
        next_packet_number <= control->current_packet_number) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    largest_adopted_packet_number = next_packet_number - 1u;
    if (largest_adopted_packet_number != 0u) {
        // pending 握手包绕过了 Connection 的 ledger；晋升后仍须接受对端对这些包的迟到 ACK。
        error = utp_send_history_update(&control->send_history, largest_adopted_packet_number);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    control->current_packet_number = largest_adopted_packet_number;
    return UTP_INTERNAL_ERROR_OK;
}

static utp_internal_error_t utp_send_control_schedule_packet_at(utp_send_control_t* control, utp_packet_out_t* packet,
                                                                bool track_on_send, bool front)
{
    uint64_t packet_size;

    assert(control != NULL);
    assert(packet != NULL);
    if ((packet->po_flags & (UTP_PO_SCHED | UTP_PO_UNACKED | UTP_PO_LOST)) != 0u) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (control->scheduled_packet_count >= control->scheduled_packet_limit) {
        return UTP_INTERNAL_ERROR_LIMIT;
    }
    packet_size = utp_send_control_packet_size(packet);
    if (packet_size > UINT64_MAX - control->scheduled_byte_count) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }

    if (front) {
        TAILQ_INSERT_HEAD(&control->scheduled_packets, packet, po_next);
    } else {
        TAILQ_INSERT_TAIL(&control->scheduled_packets, packet, po_next);
    }
    packet->po_flags |= UTP_PO_SCHED;
    if (track_on_send) {
        packet->local_flags |= UTP_POL_TRACK_ON_SEND;
        packet->local_flags &= (uint16_t)(UINT16_MAX ^ UTP_POL_NO_TRACK_ON_SEND);
    } else {
        packet->local_flags &= (uint16_t)(UINT16_MAX ^ UTP_POL_TRACK_ON_SEND);
        packet->local_flags |= UTP_POL_NO_TRACK_ON_SEND;
    }
    control->scheduled_byte_count += packet_size;
    ++control->scheduled_packet_count;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_control_schedule_packet(utp_send_control_t* control, utp_packet_out_t* packet,
                                                      bool track_on_send)
{
    return utp_send_control_schedule_packet_at(control, packet, track_on_send, false);
}

utp_internal_error_t utp_send_control_schedule_packet_front(utp_send_control_t* control, utp_packet_out_t* packet,
                                                            bool track_on_send)
{
    return utp_send_control_schedule_packet_at(control, packet, track_on_send, true);
}

utp_internal_error_t utp_send_control_reschedule_packet(utp_send_control_t* control, utp_packet_out_t* packet)
{
    uint64_t packet_size;

    assert(control != NULL);
    assert(packet != NULL);
    if ((packet->po_flags & (UTP_PO_SCHED | UTP_PO_UNACKED | UTP_PO_LOST)) != 0u) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (control->scheduled_packet_count >= control->scheduled_packet_limit) {
        return UTP_INTERNAL_ERROR_LIMIT;
    }
    packet_size = utp_send_control_packet_size(packet);
    if (packet_size > UINT64_MAX - control->scheduled_byte_count) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    TAILQ_INSERT_HEAD(&control->scheduled_packets, packet, po_next);
    packet->po_flags              |= UTP_PO_SCHED;
    control->scheduled_byte_count += packet_size;
    ++control->scheduled_packet_count;
    return UTP_INTERNAL_ERROR_OK;
}

utp_packet_out_t* utp_send_control_next_scheduled(utp_send_control_t* control)
{
    utp_packet_out_t* packet;
    uint64_t          packet_size;

    assert(control != NULL);
    if ((packet = TAILQ_FIRST(&control->scheduled_packets)) == NULL) {
        return NULL;
    }
    packet_size = utp_send_control_packet_size(packet);
    assert(control->scheduled_packet_count != 0u);
    assert(packet_size <= control->scheduled_byte_count);

    TAILQ_REMOVE(&control->scheduled_packets, packet, po_next);
    packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_SCHED);
    --control->scheduled_packet_count;
    control->scheduled_byte_count -= packet_size;
    return packet;
}

utp_packet_out_t* utp_send_control_peek_scheduled(const utp_send_control_t* control)
{
    assert(control != NULL);
    return TAILQ_FIRST(&control->scheduled_packets);
}

static bool utp_send_control_packet_is_retransmittable(const utp_send_control_t* control,
                                                       const utp_packet_out_t*   packet)
{
    assert(control != NULL);
    assert(packet != NULL);
    return (packet->frame_types & control->ledger.retransmittable_frame_mask) != 0u;
}

static bool utp_send_control_is_fack_lost(const utp_send_control_t* control, const utp_packet_out_t* packet)
{
    assert(control != NULL);
    assert(packet != NULL);
    return packet->packet_number < control->largest_acked_packet_number &&
           control->largest_acked_packet_number - packet->packet_number > control->packet_reordering_threshold;
}

static uint64_t utp_send_control_loss_delay(const utp_send_control_t* control)
{
    uint64_t latest_rtt;
    uint64_t srtt;
    uint64_t rtt;
    uint64_t scaled_delay;
    uint64_t clock_granularity_us;
    uint64_t extra_delay;
    uint64_t step_us;

    assert(control != NULL);
    latest_rtt          = utp_rtt_stats_latest(&control->rtt_stats);
    srtt                = utp_rtt_stats_srtt(&control->rtt_stats);
    rtt                 = latest_rtt > srtt ? latest_rtt : srtt;
    clock_granularity_us = control->pacer.clock_granularity_us;
    if (rtt == 0u) {
        return 0u;
    }
    if (rtt > UINT64_MAX / 9u) {
        scaled_delay = UINT64_MAX;
    } else {
        const uint64_t numerator = rtt * 9u;

        scaled_delay = numerator / 8u + (numerator % 8u == 0u ? 0u : 1u);
    }
    step_us = utp_rtt_stats_minimum(&control->rtt_stats) / 4u;
    if (step_us != 0u && control->time_reordering_steps > UINT64_MAX / step_us) {
        extra_delay = UINT64_MAX;
    } else {
        extra_delay = step_us * control->time_reordering_steps;
    }
    if (extra_delay > srtt) {
        extra_delay = srtt;
    }
    scaled_delay = scaled_delay > UINT64_MAX - extra_delay ? UINT64_MAX : scaled_delay + extra_delay;
    return scaled_delay > clock_granularity_us ? scaled_delay : clock_granularity_us;
}

static bool utp_send_control_is_time_lost(const utp_send_control_t* control, const utp_packet_out_t* packet)
{
    uint64_t loss_delay;

    assert(control != NULL);
    assert(packet != NULL);
    loss_delay = utp_send_control_loss_delay(control);
    return packet->packet_number < control->largest_acked_packet_number && loss_delay != 0u &&
           packet->sent_time_us < control->largest_acked_sent_time_us &&
           control->largest_acked_sent_time_us - packet->sent_time_us > loss_delay;
}

static utp_internal_error_t utp_send_control_mark_packet_lost(utp_send_control_t* control, utp_packet_out_t* packet,
                                                              uint8_t loss_reasons, uint64_t now_us)
{
    utp_internal_error_t         error;
    utp_congestion_packet_info_t info;

    assert(control != NULL);
    assert(packet != NULL);
    assert((packet->po_flags & UTP_PO_UNACKED) != 0u);
    if (loss_reasons != UTP_PACKET_LOSS_REASON_NONE) {
        utp_send_control_record_first_threshold_loss(control, packet, loss_reasons, now_us);
    }
    if (control->congestion != NULL && (packet->po_flags & UTP_PO_MTU_PROBE) == 0u) {
        utp_send_control_packet_info(packet, &info);
        utp_congestion_on_lost(control->congestion, &info);
        packet->bw_state = info.state;
    }

    error = utp_send_ledger_remove(&control->ledger, packet);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    if ((packet->po_flags & UTP_PO_MTU_PROBE) != 0u || !utp_send_control_packet_is_retransmittable(control, packet)) {
        TAILQ_INSERT_TAIL(&control->discarded_packets, packet, po_next);
        ++control->discarded_packet_count;
        return UTP_INTERNAL_ERROR_OK;
    }
    packet->po_flags |= UTP_PO_LOST | UTP_PO_LOSS_RECORDED | UTP_PO_RESET_PACKNO;
    if ((loss_reasons & UTP_PACKET_LOSS_REASON_PACKET_THRESHOLD) != 0u) {
        packet->local_flags |= UTP_POL_FACKED;
    }
    packet->loss_chain = packet;
    TAILQ_INSERT_TAIL(&control->lost_packets, packet, po_next);
    ++control->lost_packet_count;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_control_detect_losses_at(utp_send_control_t* control, uint64_t now_us)
{
    utp_packet_out_t*    packet;
    utp_packet_out_t*    next;
    utp_internal_error_t error;
    uint64_t             largest_lost_packet_number = 0u;

    if (control == NULL) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    for (packet = TAILQ_FIRST(&control->ledger.unacked_packets); packet != NULL; packet = next) {
        bool    fack_lost;
        bool    time_lost;
        uint8_t loss_reasons;

        next = TAILQ_NEXT(packet, po_next);
        if (packet->packet_number >= control->largest_acked_packet_number ||
            (packet->po_flags & UTP_PO_LOSS_RECORDED) != 0u) {
            continue;
        }
        fack_lost = utp_send_control_is_fack_lost(control, packet);
        time_lost = utp_send_control_is_time_lost(control, packet);
        if (!fack_lost && !time_lost) {
            continue;
        }
        loss_reasons = (uint8_t)((fack_lost ? UTP_PACKET_LOSS_REASON_PACKET_THRESHOLD : UTP_PACKET_LOSS_REASON_NONE) |
                                 (time_lost ? UTP_PACKET_LOSS_REASON_TIME_THRESHOLD : UTP_PACKET_LOSS_REASON_NONE));

        if (utp_send_control_packet_is_retransmittable(control, packet) &&
            (packet->po_flags & UTP_PO_MTU_PROBE) == 0u && packet->packet_number > largest_lost_packet_number) {
            largest_lost_packet_number = packet->packet_number;
        }

        error = utp_send_control_mark_packet_lost(control, packet, loss_reasons, now_us);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    if (largest_lost_packet_number > control->largest_sent_at_cutback) {
        utp_send_control_observation_t* observation = &control->observation;

        if (++control->recovery_rounds_without_spurious >= UTP_SEND_CONTROL_REORDER_DECAY_ROUNDS) {
            control->recovery_rounds_without_spurious = 0u;
            if (control->packet_reordering_threshold > UTP_SEND_CONTROL_DEFAULT_PACKET_REORDERING_THRESHOLD) {
                --control->packet_reordering_threshold;
            }
            if (control->time_reordering_steps != 0u) {
                --control->time_reordering_steps;
            }
        }
        observation->last_loss_cutback_cwnd_before            = utp_congestion_get_cwnd(control->congestion);
        observation->last_loss_cutback_recovery_window_before = utp_congestion_get_recovery_window(control->congestion);
        observation->last_loss_cutback_pacing_rate_before     = utp_congestion_get_pacing_rate(control->congestion, 0);
        utp_congestion_on_loss(control->congestion);
        if (control->pacing_enabled) {
            utp_pacer_on_loss(&control->pacer);
        }
        observation->last_loss_cutback_cwnd_after            = utp_congestion_get_cwnd(control->congestion);
        observation->last_loss_cutback_recovery_window_after = utp_congestion_get_recovery_window(control->congestion);
        observation->last_loss_cutback_pacing_rate_after     = utp_congestion_get_pacing_rate(control->congestion, 0);
        utp_send_control_add_saturating(&observation->loss_cutback_count, 1u);
        control->largest_sent_at_cutback = utp_send_history_largest(&control->send_history);
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_control_detect_losses(utp_send_control_t* control)
{
    return utp_send_control_detect_losses_at(control, 0u);
}

utp_packet_out_t* utp_send_control_next_lost(utp_send_control_t* control)
{
    utp_packet_out_t* packet;

    assert(control != NULL);
    if ((packet = TAILQ_FIRST(&control->lost_packets)) == NULL) {
        return NULL;
    }
    assert(control->lost_packet_count != 0u);
    TAILQ_REMOVE(&control->lost_packets, packet, po_next);
    packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_LOST);
    --control->lost_packet_count;
    return packet;
}

utp_internal_error_t utp_send_control_reschedule_lost(utp_send_control_t* control, utp_packet_out_t* packet)
{
    assert(control != NULL);
    assert(packet != NULL);
    if ((packet->po_flags & (UTP_PO_SCHED | UTP_PO_UNACKED | UTP_PO_LOST)) != 0u) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    TAILQ_INSERT_HEAD(&control->lost_packets, packet, po_next);
    packet->po_flags |= UTP_PO_LOST;
    ++control->lost_packet_count;
    return UTP_INTERNAL_ERROR_OK;
}

utp_packet_out_t* utp_send_control_next_discarded(utp_send_control_t* control)
{
    utp_packet_out_t* packet;

    assert(control != NULL);
    if ((packet = TAILQ_FIRST(&control->discarded_packets)) == NULL) {
        return NULL;
    }
    assert(control->discarded_packet_count != 0u);
    TAILQ_REMOVE(&control->discarded_packets, packet, po_next);
    --control->discarded_packet_count;
    return packet;
}

utp_internal_error_t utp_send_control_take_mtu_probe(utp_send_control_t* control, uint64_t packet_number,
                                                     utp_packet_out_t** out_packet)
{
    utp_packet_out_t* packet;

    if (control == NULL || out_packet == NULL || packet_number == 0u) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    *out_packet = NULL;
    TAILQ_FOREACH(packet, &control->ledger.unacked_packets, po_next)
    {
        if (packet->packet_number != packet_number || (packet->po_flags & UTP_PO_MTU_PROBE) == 0u) {
            continue;
        }
        if (utp_send_ledger_remove(&control->ledger, packet) != UTP_INTERNAL_ERROR_OK) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        *out_packet = packet;
        return UTP_INTERNAL_ERROR_OK;
    }
    return UTP_INTERNAL_ERROR_NOT_FOUND;
}

void utp_send_control_set_connected(utp_send_control_t* control, bool connected)
{
    assert(control != NULL);
    control->connected = connected;
}

void utp_send_control_set_loss_pending(utp_send_control_t* control, bool pending)
{
    assert(control != NULL);
    control->loss_pending = pending;
}

void utp_send_control_set_congestion(utp_send_control_t* control, utp_congestion_t* congestion)
{
    assert(control != NULL);
    assert(congestion != NULL);
    control->congestion = congestion;
    utp_congestion_init(congestion, &control->rtt_stats);
}

void utp_send_control_set_pacing_enabled(utp_send_control_t* control, bool enabled, uint32_t clock_granularity_us)
{
    assert(control != NULL);
    control->pacing_enabled = enabled;
    utp_pacer_init(&control->pacer,
                   clock_granularity_us == 0u ? UTP_SEND_CONTROL_PACER_GRANULARITY_US : clock_granularity_us);
}

void utp_send_control_set_app_limited(utp_send_control_t* control, bool app_limited)
{
    assert(control != NULL);
    control->app_limited = app_limited;
}

void utp_send_control_pacer_tick_in(utp_send_control_t* control, uint64_t now_us)
{
    assert(control != NULL);
    if (control->pacing_enabled) {
        utp_pacer_tick_in(&control->pacer, now_us);
    }
}

void utp_send_control_pacer_tick_out(utp_send_control_t* control)
{
    assert(control != NULL);
    if (control->pacing_enabled) {
        utp_pacer_tick_out(&control->pacer);
    }
}

bool utp_send_control_can_schedule_packet(const utp_send_control_t* control, uint64_t packet_size)
{
    uint64_t used;
    uint64_t cwnd;

    assert(control != NULL);
    assert(control->congestion != NULL);
    assert(packet_size != 0u);
    used = utp_send_ledger_bytes_in_flight(&control->ledger);
    if (used > UINT64_MAX - control->scheduled_byte_count) {
        return false;
    }
    used += control->scheduled_byte_count;
    if (used == 0u) {
        return true;
    }
    cwnd = utp_congestion_get_cwnd(control->congestion);
    return used < cwnd && packet_size <= cwnd - used;
}

bool utp_send_control_can_transmit_packet(utp_send_control_t* control, uint64_t packet_size)
{
    uint64_t inflight;
    uint64_t cwnd;

    assert(control != NULL);
    assert(control->congestion != NULL);
    assert(packet_size != 0u);
    inflight = utp_send_ledger_bytes_in_flight(&control->ledger);
    cwnd     = utp_congestion_get_cwnd(control->congestion);
    if (inflight != 0u && (inflight >= cwnd || packet_size > cwnd - inflight)) {
        return false;
    }
    return !control->pacing_enabled ||
           utp_pacer_can_schedule(&control->pacer, utp_send_ledger_packet_count(&control->ledger));
}

uint64_t utp_send_control_pacing_deadline(const utp_send_control_t* control)
{
    assert(control != NULL);
    if (!control->pacing_enabled || !utp_pacer_delayed(&control->pacer)) {
        return 0u;
    }
    return utp_pacer_next_scheduled_time(&control->pacer);
}

static bool utp_send_control_has_unacked_handshake_packet(const utp_send_control_t* control)
{
    utp_packet_out_t* packet;

    assert(control != NULL);
    if (control->connected) {
        return false;
    }
    TAILQ_FOREACH(packet, &control->ledger.unacked_packets, po_next)
    {
        if ((packet->po_flags & UTP_PO_HELLO) != 0u) {
            return true;
        }
    }
    return false;
}

utp_send_control_retransmission_mode_t utp_send_control_retransmission_mode(const utp_send_control_t* control)
{
    assert(control != NULL);
    if (TAILQ_EMPTY(&control->ledger.unacked_packets)) {
        return UTP_SEND_CONTROL_RETRANSMISSION_RTO;
    }
    if (utp_send_control_has_unacked_handshake_packet(control)) {
        return UTP_SEND_CONTROL_RETRANSMISSION_HANDSHAKE;
    }
    if (control->loss_pending) {
        return UTP_SEND_CONTROL_RETRANSMISSION_LOSS;
    }
    if (control->tlp_count < UTP_SEND_CONTROL_MAX_TLP_COUNT) {
        return UTP_SEND_CONTROL_RETRANSMISSION_TLP;
    }
    return UTP_SEND_CONTROL_RETRANSMISSION_RTO;
}

uint64_t utp_send_control_calculate_handshake_delay(utp_send_control_t* control)
{
    uint64_t delay;
    uint32_t exponent;

    assert(control != NULL);
    delay = utp_rtt_stats_srtt(&control->rtt_stats);
    if (delay == 0u) {
        delay = 150000u;
    } else {
        delay += delay / 2u;
        if (delay < 10000u) {
            delay = 10000u;
        }
    }
    exponent = control->handshake_retransmission_count > 8u ? 8u : control->handshake_retransmission_count;
    if (control->handshake_retransmission_count != UINT32_MAX) {
        ++control->handshake_retransmission_count;
    }
    while (exponent-- != 0u) {
        if (delay > UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US / 2u) {
            return UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US;
        }
        delay *= 2u;
    }
    return delay > UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US ? UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US : delay;
}

uint64_t utp_send_control_calculate_tlp_delay(const utp_send_control_t* control)
{
    uint64_t srtt;
    uint64_t delay;

    assert(control != NULL);
    srtt = utp_rtt_stats_srtt(&control->rtt_stats);
    if (srtt == 0u) {
        srtt = UTP_SEND_CONTROL_INITIAL_RTT_US;
    }
    if (utp_send_ledger_packet_count(&control->ledger) > 1u) {
        delay = 10000u;
    } else if (srtt > UINT64_MAX - srtt / 2u) {
        delay = UINT64_MAX;
    } else {
        delay = srtt + srtt / 2u;
        if (delay > UINT64_MAX - control->peer_max_ack_delay_us) {
            delay = UINT64_MAX;
        } else {
            delay += control->peer_max_ack_delay_us;
        }
    }
    if (srtt <= UINT64_MAX / 2u && delay < srtt * 2u) {
        delay = srtt * 2u;
    }
    return delay > UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US ? UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US : delay;
}

uint64_t utp_send_control_calculate_rto(const utp_send_control_t* control)
{
    uint64_t base_delay;
    uint64_t srtt;
    uint64_t variance;
    uint64_t factor;
    uint32_t exponent;

    assert(control != NULL);
    srtt     = utp_rtt_stats_srtt(&control->rtt_stats);
    variance = utp_rtt_stats_variance(&control->rtt_stats);
    if (srtt == 0u) {
        base_delay = UTP_SEND_CONTROL_DEFAULT_RTO_US;
    } else if (variance > (UINT64_MAX - srtt) / 4u) {
        base_delay = UINT64_MAX;
    } else {
        base_delay = srtt + 4u * variance;
        if (base_delay < UTP_SEND_CONTROL_MIN_RTO_US) {
            base_delay = UTP_SEND_CONTROL_MIN_RTO_US;
        }
    }
    exponent = control->consecutive_rto_count > UTP_SEND_CONTROL_MAX_RTO_BACKOFFS ? UTP_SEND_CONTROL_MAX_RTO_BACKOFFS
                                                                                  : control->consecutive_rto_count;
    factor   = UINT64_C(1) << exponent;
    if (base_delay > UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US / factor) {
        return UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US;
    }
    base_delay *= factor;
    return base_delay > UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US ? UTP_SEND_CONTROL_MAX_RETRANSMISSION_DELAY_US
                                                                     : base_delay;
}

typedef enum utp_send_control_expire_filter {
    UTP_SEND_CONTROL_EXPIRE_ALL,
    UTP_SEND_CONTROL_EXPIRE_HANDSHAKE_ONLY,
    UTP_SEND_CONTROL_EXPIRE_LAST_RETRANSMITTABLE
} utp_send_control_expire_filter_t;

static utp_internal_error_t utp_send_control_expire_unacked(utp_send_control_t*              control,
                                                            utp_send_control_expire_filter_t filter)
{
    utp_packet_out_t*    packet;
    utp_packet_out_t*    next;
    utp_internal_error_t error;

    assert(control != NULL);
    if (filter == UTP_SEND_CONTROL_EXPIRE_LAST_RETRANSMITTABLE) {
        TAILQ_FOREACH_REVERSE(packet, &control->ledger.unacked_packets, utp_packet_out_tailq, po_next)
        {
            if (utp_send_control_packet_is_retransmittable(control, packet) &&
                (packet->po_flags & UTP_PO_LOSS_RECORDED) == 0u) {
                return utp_send_control_mark_packet_lost(control, packet, UTP_PACKET_LOSS_REASON_NONE, 0u);
            }
        }
        return UTP_INTERNAL_ERROR_OK;
    }

    for (packet = TAILQ_FIRST(&control->ledger.unacked_packets); packet != NULL; packet = next) {
        next = TAILQ_NEXT(packet, po_next);
        if ((packet->po_flags & UTP_PO_LOSS_RECORDED) != 0u ||
            (filter == UTP_SEND_CONTROL_EXPIRE_HANDSHAKE_ONLY && (packet->po_flags & UTP_PO_HELLO) == 0u) ||
            ((packet->po_flags & UTP_PO_MTU_PROBE) == 0u &&
             !utp_send_control_packet_is_retransmittable(control, packet))) {
            continue;
        }
        error = utp_send_control_mark_packet_lost(control, packet, UTP_PACKET_LOSS_REASON_NONE, 0u);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    return UTP_INTERNAL_ERROR_OK;
}

// 每个 TLP/RTO 最多放行一个重传包。它仍会在实际发送后重新计入 in-flight，
// 仅用于打破“遗留 in-flight 已超过回退后的 cwnd，因而无法发送任何恢复包”的死锁。
static void utp_send_control_arm_recovery_probe(utp_send_control_t* control)
{
    utp_packet_out_t* packet;

    assert(control != NULL);
    packet = TAILQ_FIRST(&control->lost_packets);
    if (packet != NULL) {
        packet->local_flags |= UTP_POL_RECOVERY_PROBE;
    }
}

utp_internal_error_t utp_send_control_on_retransmission_timeout(utp_send_control_t* control)
{
    assert(control != NULL);
    if (TAILQ_EMPTY(&control->ledger.unacked_packets)) {
        control->loss_pending = false;
        return UTP_INTERNAL_ERROR_OK;
    }

    switch (utp_send_control_retransmission_mode(control)) {
    case UTP_SEND_CONTROL_RETRANSMISSION_HANDSHAKE:
        return utp_send_control_expire_unacked(control, UTP_SEND_CONTROL_EXPIRE_HANDSHAKE_ONLY);
    case UTP_SEND_CONTROL_RETRANSMISSION_LOSS:
        control->loss_pending = false;
        return utp_send_control_detect_losses(control);
    case UTP_SEND_CONTROL_RETRANSMISSION_TLP:
        if (control->tlp_count != UINT32_MAX) {
            ++control->tlp_count;
        }
        {
            const utp_internal_error_t error =
                utp_send_control_expire_unacked(control, UTP_SEND_CONTROL_EXPIRE_LAST_RETRANSMITTABLE);

            if (error == UTP_INTERNAL_ERROR_OK) {
                utp_send_control_arm_recovery_probe(control);
            }
            return error;
        }
    case UTP_SEND_CONTROL_RETRANSMISSION_RTO:
        if (control->consecutive_rto_count != UINT32_MAX) {
            ++control->consecutive_rto_count;
        }
        utp_congestion_on_timeout(control->congestion);
        {
            const utp_internal_error_t error = utp_send_control_expire_unacked(control, UTP_SEND_CONTROL_EXPIRE_ALL);

            if (error == UTP_INTERNAL_ERROR_OK) {
                utp_send_control_arm_recovery_probe(control);
            }
            return error;
        }
    }
    return UTP_INTERNAL_ERROR_STATE;
}

static utp_internal_error_t utp_send_control_on_ack_internal(utp_send_control_t* control, const utp_ack_info_t* ack,
                                                             uint64_t now_us, bool exact_handshake_delay,
                                                             uint64_t                       handshake_delay_us,
                                                             struct utp_packet_out_tailq*   acknowledged_packets,
                                                             utp_send_control_ack_result_t* result)
{
    utp_internal_error_t error;

    assert(control != NULL);
    assert(ack != NULL);
    assert(acknowledged_packets != NULL);
    assert(result != NULL);
    assert(now_us != 0u);
    result->ledger.largest_acknowledged_packet_number = 0u;
    result->ledger.largest_acknowledged_sent_time_us  = 0u;
    result->ledger.acknowledged_bytes                 = 0u;
    result->ledger.acknowledged_packet_count          = 0u;
    result->rtt_acknowledged_packet_number            = 0u;
    result->rtt_acknowledged_sent_time_us             = 0u;
    result->rtt_sample_us                             = 0u;
    result->rtt_acknowledged_current_attempt          = false;
    result->rtt_sample_valid                          = false;
    {
        const uint64_t inflight_before_ack = utp_send_ledger_bytes_in_flight(&control->ledger);

        error = utp_send_ledger_validate_ack(ack, utp_send_history_largest(&control->send_history));
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
        if (control->was_quiet) {
            control->was_quiet = false;
            utp_congestion_was_quiet(control->congestion, now_us, inflight_before_ack);
        }
        utp_congestion_on_begin_ack(control->congestion, now_us, inflight_before_ack);
        error = utp_send_control_acknowledge_attempts(control, ack, acknowledged_packets, result, now_us);
        if (error != UTP_INTERNAL_ERROR_OK) {
            utp_congestion_on_end_ack(control->congestion, utp_send_ledger_bytes_in_flight(&control->ledger));
            return error;
        }
    }
    utp_congestion_on_end_ack(control->congestion, utp_send_ledger_bytes_in_flight(&control->ledger));
    if (ack->largest_acked > control->largest_acked_packet_number) {
        control->largest_acked_packet_number = ack->largest_acked;
    }
    if (result->rtt_acknowledged_current_attempt) {
        uint64_t acknowledged_sent_time_us = result->rtt_acknowledged_sent_time_us;

        control->largest_acked_sent_time_us = acknowledged_sent_time_us;
        if (now_us > acknowledged_sent_time_us) {
            if (exact_handshake_delay) {
                const uint64_t elapsed_us = now_us - acknowledged_sent_time_us;

                error = elapsed_us <= handshake_delay_us
                            ? UTP_INTERNAL_ERROR_INVALID_ARGUMENT
                            : utp_rtt_stats_update(&control->rtt_stats, elapsed_us - handshake_delay_us);
                if (error == UTP_INTERNAL_ERROR_OK) {
                    result->rtt_sample_us = elapsed_us - handshake_delay_us;
                }
            } else {
                error = utp_rtt_stats_update_from_ack(&control->rtt_stats, now_us, acknowledged_sent_time_us,
                                                      ack->ack_delay, control->peer_max_ack_delay_us,
                                                      &result->rtt_sample_us);
            }
            result->rtt_sample_valid = error == UTP_INTERNAL_ERROR_OK;
            if (error == UTP_INTERNAL_ERROR_INVALID_ARGUMENT) {
                error = UTP_INTERNAL_ERROR_OK;
            }
        }
    }
    if (result->ledger.acknowledged_packet_count != 0u) {
        control->consecutive_rto_count          = 0u;
        control->handshake_retransmission_count = 0u;
        control->tlp_count                      = 0u;
        control->loss_pending                   = false;
    }
    if (utp_send_ledger_retransmittable_packet_count(&control->ledger) == 0u) {
        control->was_quiet = true;
    }
    return utp_send_control_detect_losses_at(control, now_us);
}

utp_internal_error_t utp_send_control_on_ack(utp_send_control_t* control, const utp_ack_info_t* ack, uint64_t now_us,
                                             struct utp_packet_out_tailq*   acknowledged_packets,
                                             utp_send_control_ack_result_t* result)
{
    return utp_send_control_on_ack_internal(control, ack, now_us, false, 0u, acknowledged_packets, result);
}

utp_internal_error_t utp_send_control_on_handshake_ack(utp_send_control_t* control, const utp_ack_info_t* ack,
                                                       uint64_t now_us, uint64_t handshake_delay_us,
                                                       struct utp_packet_out_tailq*   acknowledged_packets,
                                                       utp_send_control_ack_result_t* result)
{
    return utp_send_control_on_ack_internal(control, ack, now_us, true, handshake_delay_us, acknowledged_packets,
                                            result);
}

utp_internal_error_t utp_send_control_retire_handshake_packets(utp_send_control_t* control, uint64_t now_us,
                                                               struct utp_packet_out_tailq* retired_packets)
{
    utp_packet_out_t* packet;
    utp_packet_out_t* next;

    assert(control != NULL);
    assert(retired_packets != NULL);
    assert(now_us != 0u);
    (void)now_us;
    for (packet = TAILQ_FIRST(&control->scheduled_packets); packet != NULL; packet = next) {
        uint64_t packet_size;

        next = TAILQ_NEXT(packet, po_next);
        if ((packet->po_flags & UTP_PO_HELLO) == 0u) {
            continue;
        }
        packet_size = utp_send_control_packet_size(packet);
        if (control->scheduled_packet_count == 0u || packet_size > control->scheduled_byte_count) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        TAILQ_REMOVE(&control->scheduled_packets, packet, po_next);
        packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_SCHED);
        --control->scheduled_packet_count;
        control->scheduled_byte_count -= packet_size;
        TAILQ_INSERT_TAIL(retired_packets, packet, po_next);
    }
    for (packet = TAILQ_FIRST(&control->ledger.unacked_packets); packet != NULL; packet = next) {
        utp_internal_error_t error;

        next = TAILQ_NEXT(packet, po_next);
        if ((packet->po_flags & UTP_PO_HELLO) == 0u) {
            continue;
        }
        error = utp_send_ledger_remove(&control->ledger, packet);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
        TAILQ_INSERT_TAIL(retired_packets, packet, po_next);
    }
    for (packet = TAILQ_FIRST(&control->lost_packets); packet != NULL; packet = next) {
        next = TAILQ_NEXT(packet, po_next);
        if ((packet->po_flags & UTP_PO_HELLO) == 0u) {
            continue;
        }
        if (control->lost_packet_count == 0u) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        TAILQ_REMOVE(&control->lost_packets, packet, po_next);
        packet->po_flags &= (uint16_t)(UINT16_MAX ^ UTP_PO_LOST);
        --control->lost_packet_count;
        TAILQ_INSERT_TAIL(retired_packets, packet, po_next);
    }
    for (packet = TAILQ_FIRST(&control->discarded_packets); packet != NULL; packet = next) {
        next = TAILQ_NEXT(packet, po_next);
        if ((packet->po_flags & UTP_PO_HELLO) == 0u) {
            continue;
        }
        if (control->discarded_packet_count == 0u) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        TAILQ_REMOVE(&control->discarded_packets, packet, po_next);
        --control->discarded_packet_count;
        TAILQ_INSERT_TAIL(retired_packets, packet, po_next);
    }
    if (utp_send_ledger_retransmittable_packet_count(&control->ledger) == 0u) {
        control->was_quiet = true;
    }
    return UTP_INTERNAL_ERROR_OK;
}

uint64_t utp_send_control_largest_sent(const utp_send_control_t* control)
{
    assert(control != NULL);
    return utp_send_history_largest(&control->send_history);
}

uint64_t utp_send_control_largest_acked(const utp_send_control_t* control)
{
    assert(control != NULL);
    return control->largest_acked_packet_number;
}

size_t utp_send_control_unacked_packet_count(const utp_send_control_t* control)
{
    assert(control != NULL);
    return utp_send_ledger_packet_count(&control->ledger);
}

size_t utp_send_control_scheduled_packet_count(const utp_send_control_t* control)
{
    assert(control != NULL);
    return control->scheduled_packet_count;
}

uint64_t utp_send_control_scheduled_bytes(const utp_send_control_t* control)
{
    assert(control != NULL);
    return control->scheduled_byte_count;
}

size_t utp_send_control_lost_packet_count(const utp_send_control_t* control)
{
    assert(control != NULL);
    return control->lost_packet_count;
}

size_t utp_send_control_discarded_packet_count(const utp_send_control_t* control)
{
    assert(control != NULL);
    return control->discarded_packet_count;
}

uint64_t utp_send_control_srtt(const utp_send_control_t* control)
{
    assert(control != NULL);
    return utp_rtt_stats_srtt(&control->rtt_stats);
}

uint64_t utp_send_control_bandwidth_estimate(const utp_send_control_t* control)
{
    assert(control != NULL);
    assert(control->congestion != NULL);
    return utp_congestion_get_pacing_rate(control->congestion, 0);
}

uint64_t utp_send_control_reorder_depth_percentile(const utp_send_control_t* control, uint32_t per_mille)
{
    assert(control != NULL);
    return utp_send_control_histogram_percentile(control->observation.reorder_depth_histogram,
                                                 UTP_SEND_CONTROL_REORDER_HISTOGRAM_BUCKETS, per_mille, false);
}

uint64_t utp_send_control_late_ack_delay_percentile(const utp_send_control_t* control, uint32_t per_mille)
{
    assert(control != NULL);
    return utp_send_control_histogram_percentile(control->observation.late_ack_delay_histogram,
                                                 UTP_SEND_CONTROL_DELAY_HISTOGRAM_BUCKETS, per_mille, true);
}
