#include "connection/stream.h"

#include <assert.h>
#include <string.h>

#include "connection/connection.h"
#include "context/context.h"
#include "util/allocator.h"

static bool utp_stream_send_side_is_closed(const utp_stream_t* stream)
{
    assert(stream != NULL);
    return stream->connection != NULL && (stream->connection->state == UTP_CONNECTION_STATE_CLOSING ||
                                          stream->connection->state == UTP_CONNECTION_STATE_DRAINING ||
                                          stream->connection->state == UTP_CONNECTION_STATE_CLOSED);
}

static bool utp_stream_is_local_initiated(const utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->connection == NULL) {
        return true;
    }
    uint32_t local_initiator = stream->connection->role == UTP_CONNECTION_ROLE_ACTIVE ? UTP_STREAM_CLIENT_INITIATED
                                                                                      : UTP_STREAM_SERVER_INITIATED;
    return (stream->stream_id & UINT32_C(1)) == local_initiator;
}

bool utp_stream_local_can_send(const utp_stream_t* stream)
{
    // 双向流两端均可发送；单向流只有发起方拥有写方向。
    return stream != NULL && stream->used &&
           ((stream->stream_id & UTP_STREAM_UNIDIRECTIONAL) == 0u || utp_stream_is_local_initiated(stream));
}

bool utp_stream_local_can_receive(const utp_stream_t* stream)
{
    // 单向流的非发起方只拥有读方向。
    return stream != NULL && stream->used &&
           ((stream->stream_id & UTP_STREAM_UNIDIRECTIONAL) == 0u || !utp_stream_is_local_initiated(stream));
}

static uint64_t utp_stream_fragment_end(const utp_stream_recv_fragment_t* fragment)
{
    return fragment->offset + (uint64_t)fragment->length;
}

static uint64_t utp_stream_fragment_read_offset(const utp_stream_recv_fragment_t* fragment)
{
    return fragment->offset + (uint64_t)fragment->consumed;
}

static utp_stream_recv_fragment_t* utp_stream_recv_fragment_at(utp_stream_t* stream, size_t index)
{
    assert(stream != NULL);
    assert(index < stream->recv_fragment_count);
    return &stream->recv_fragments[stream->recv_fragment_begin + index];
}

static const utp_stream_recv_fragment_t* utp_stream_recv_fragment_at_const(const utp_stream_t* stream, size_t index)
{
    assert(stream != NULL);
    assert(index < stream->recv_fragment_count);
    return &stream->recv_fragments[stream->recv_fragment_begin + index];
}

static bool utp_stream_has_readable_event(const utp_stream_t* stream)
{
    assert(stream != NULL);
    if (!utp_stream_local_can_receive(stream) || stream->local_read_shutdown || stream->peer_reset) {
        return false;
    }
    if (utp_stream_readable_bytes(stream) != 0u) {
        return true;
    }
    return stream->recv_fragment_count != 0u &&
           utp_stream_fragment_read_offset(utp_stream_recv_fragment_at_const(stream, 0u)) == stream->recv_offset &&
           utp_stream_recv_fragment_at_const(stream, 0u)->length ==
               utp_stream_recv_fragment_at_const(stream, 0u)->consumed &&
           utp_stream_recv_fragment_at_const(stream, 0u)->fin;
}

static bool utp_stream_is_writable(const utp_stream_t* stream)
{
    uint16_t space_rate;
    size_t   required_space;

    assert(stream != NULL);
    space_rate     = stream->connection == NULL ? 100u : stream->connection->stream_writable_space_rate;
    required_space = (stream->send_buffer_capacity / 1000u) * space_rate +
                     ((stream->send_buffer_capacity % 1000u) * space_rate) / 1000u;
    return stream->used && utp_stream_local_can_send(stream) && !utp_stream_send_side_is_closed(stream) &&
           !stream->local_write_reset && !stream->local_fin_queued &&
           stream->send_buffer_capacity - stream->send_buffer_length >= required_space;
}

static void utp_stream_enter_user_callback(utp_stream_t* stream)
{
    if (stream->connection != NULL && stream->connection->context != NULL) {
        utp_connection_enter_user_callback(stream->connection);
    }
}

static void utp_stream_leave_user_callback(utp_stream_t* stream)
{
    utp_connection_t* const connection = stream->connection;

    if (connection == NULL || connection->context == NULL) {
        return;
    }
    if (utp_connection_leave_user_callback(connection)) {
        (void)utp_context_flush_public_connection(connection->context, connection);
    }
}

static void utp_stream_notify_readable(utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->defer_user_notifications || stream->read_cb == NULL || !utp_stream_has_readable_event(stream) ||
        stream->connection == NULL || stream->connection->context == NULL) {
        return;
    }
    utp_context_schedule_stream_readable(stream->connection->context, stream);
}

static void utp_stream_notify_writable(utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->defer_user_notifications || stream->write_cb == NULL || !utp_stream_is_writable(stream) ||
        stream->connection == NULL || stream->connection->context == NULL) {
        return;
    }
    utp_context_schedule_stream_writable(stream->connection->context, stream);
}

static void utp_stream_notify_closed(utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->defer_user_notifications || stream->closed_notified || !utp_stream_is_closed(stream) ||
        stream->recv_buffered_bytes != 0u || utp_stream_has_readable_event(stream) ||
        (stream->peer_fin && (!stream->peer_final_size_known || stream->recv_offset != stream->peer_final_size))) {
        return;
    }
    stream->closed_notified = true;
    if (stream->close_cb != NULL) {
        utp_stream_enter_user_callback(stream);
        stream->close_cb(stream, stream->close_cb_data);
        utp_stream_leave_user_callback(stream);
    }
}

void utp_stream_notify_state_internal(utp_stream_t* stream)
{
    utp_stream_notify_readable(stream);
    utp_stream_notify_writable(stream);
    utp_stream_notify_closed(stream);
}

void utp_stream_dispatch_readable_notification(utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->defer_user_notifications || stream->read_cb == NULL || !utp_stream_has_readable_event(stream)) {
        return;
    }
    utp_stream_enter_user_callback(stream);
    stream->read_cb(stream, stream->read_cb_data);
    utp_stream_leave_user_callback(stream);
    utp_stream_notify_readable(stream);
}

void utp_stream_dispatch_writable_notification(utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->defer_user_notifications || stream->write_cb == NULL || !utp_stream_is_writable(stream)) {
        return;
    }
    utp_stream_enter_user_callback(stream);
    stream->write_cb(stream, stream->write_cb_data);
    utp_stream_leave_user_callback(stream);
    utp_stream_notify_writable(stream);
}

static utp_send_block_t* utp_stream_last_send_block(const utp_stream_t* stream)
{
    assert(stream != NULL);
    return TAILQ_LAST(&stream->send_blocks, utp_send_block_tailq);
}

static uint16_t utp_stream_send_block_capacity(const utp_stream_t* stream)
{
    const utp_send_block_pool_t* pool;
    uint16_t                     packet_capacity;
    size_t                       overhead;

    assert(stream != NULL);
    pool = stream->send_block_pool;
    if (pool == NULL || pool->payload_capacity == 0u) {
        return 0u;
    }
    if (stream->connection == NULL) {
        return pool->payload_capacity;
    }
    packet_capacity = utp_mtu_discovery_current_max_packet_size(&stream->connection->mtu_discovery);
    overhead        = UTP_PACKET_HEADER_SIZE + UTP_FRAME_STREAM_HEADER_SIZE;
    if (stream->connection->crypto_ready) {
        overhead += UTP_CRYPTO_AEAD_TAG_SIZE;
    }
    if ((size_t)packet_capacity <= overhead) {
        return 0u;
    }
    packet_capacity = (uint16_t)((size_t)packet_capacity - overhead);
    return packet_capacity < pool->payload_capacity ? packet_capacity : pool->payload_capacity;
}

static void utp_stream_release_send_block_list(struct utp_send_block_tailq* blocks)
{
    utp_send_block_t* block;

    assert(blocks != NULL);
    while ((block = TAILQ_FIRST(blocks)) != NULL) {
        TAILQ_REMOVE(blocks, block, stream_next);
        utp_send_block_release(block);
    }
}

static void utp_stream_release_all_send_blocks(utp_stream_t* stream)
{
    assert(stream != NULL);
    utp_stream_release_send_block_list(&stream->send_blocks);
}

static const uint8_t* utp_stream_unsent_data(const utp_stream_t* stream, size_t* contiguous_length)
{
    const uint64_t    unsent_offset = stream->send_buffer_offset + (uint64_t)stream->send_in_flight_bytes;
    const size_t      unsent_length = stream->send_buffer_length - stream->send_in_flight_bytes;
    utp_send_block_t* block;

    assert(stream != NULL);
    assert(contiguous_length != NULL);
    assert(stream->send_buffer_length >= stream->send_in_flight_bytes);
    if (unsent_length == 0u) {
        *contiguous_length = 0u;
        return NULL;
    }
    TAILQ_FOREACH(block, &stream->send_blocks, stream_next)
    {
        const uint64_t block_end = block->stream_offset + (uint64_t)block->data_length;

        if (unsent_offset < block->stream_offset || unsent_offset >= block_end) {
            continue;
        }
        {
            const size_t block_offset = (size_t)(unsent_offset - block->stream_offset);
            size_t       length       = (size_t)block->data_length - block_offset;

            if (length > unsent_length) {
                length = unsent_length;
            }
            *contiguous_length = length;
            return block->data + block_offset;
        }
    }
    *contiguous_length = 0u;
    return NULL;
}

static void utp_stream_pop_send_prefix(utp_stream_t* stream, size_t length)
{
    assert(stream != NULL);
    assert(length <= stream->send_buffer_length);
    assert(length <= stream->send_in_flight_bytes);
    stream->send_buffer_offset   += (uint64_t)length;
    stream->send_buffer_length   -= length;
    stream->send_in_flight_bytes -= length;
    while (TAILQ_FIRST(&stream->send_blocks) != NULL) {
        utp_send_block_t* block     = TAILQ_FIRST(&stream->send_blocks);
        const uint64_t    block_end = block->stream_offset + (uint64_t)block->data_length;

        if (block->data_length != 0u && block_end > stream->send_buffer_offset) {
            break;
        }
        TAILQ_REMOVE(&stream->send_blocks, block, stream_next);
        utp_send_block_release(block);
    }
}

static size_t utp_stream_recv_fragment_memory_cost(const utp_stream_recv_fragment_t* fragment)
{
    assert(fragment != NULL);
    return fragment->packet != NULL && fragment->length != 0u ? (size_t)fragment->packet->capacity : 0u;
}

static bool utp_stream_account_recv_fragment(utp_stream_t* stream, utp_stream_recv_fragment_t* fragment,
                                             const utp_stream_recv_account_t* account)
{
    assert(stream != NULL);
    assert(fragment != NULL);
    const size_t stream_memory_limit = UTP_STREAM_RECV_REASSEMBLY_MEMORY_LIMIT;
    if (fragment->accounted) {
        return true;
    }
    // PacketIn 被 fragment 持有期间不能回池，容量而非有效载荷才是真实内存成本。
    size_t new_cost = utp_stream_recv_fragment_memory_cost(fragment);
    if (stream->recv_pinned_memory_bytes > stream_memory_limit ||
        new_cost > stream_memory_limit - stream->recv_pinned_memory_bytes) {
        return false;
    }
    if (account != NULL && account->connection_memory_bytes != NULL) {
        size_t connection_memory_limit = account->connection_memory_limit == 0u ? 1u : account->connection_memory_limit;
        if (*account->connection_memory_bytes > connection_memory_limit ||
            new_cost > connection_memory_limit - *account->connection_memory_bytes) {
            return false;
        }
        *account->connection_memory_bytes += new_cost;
        fragment->connection_memory_bytes  = account->connection_memory_bytes;
    }
    stream->recv_pinned_memory_bytes += new_cost;
    fragment->memory_cost             = new_cost;
    fragment->accounted               = true;
    return true;
}

static void utp_stream_unaccount_recv_fragment(utp_stream_t* stream, utp_stream_recv_fragment_t* fragment)
{
    assert(stream != NULL);
    assert(fragment != NULL);
    if (!fragment->accounted) {
        return;
    }
    size_t cost = fragment->memory_cost;
    stream->recv_pinned_memory_bytes =
        stream->recv_pinned_memory_bytes >= cost ? stream->recv_pinned_memory_bytes - cost : 0u;
    if (fragment->connection_memory_bytes != NULL) {
        *fragment->connection_memory_bytes =
            *fragment->connection_memory_bytes >= cost ? *fragment->connection_memory_bytes - cost : 0u;
    }
    fragment->connection_memory_bytes = NULL;
    fragment->memory_cost             = 0u;
    fragment->accounted               = false;
}

static void utp_stream_release_recv_fragment_storage(utp_stream_t* stream)
{
    assert(stream != NULL);
    if (stream->recv_fragments == NULL) {
        return;
    }
    utp_allocator_free(NULL, stream->recv_fragments);
    stream->recv_fragments           = NULL;
    stream->recv_fragment_capacity   = 0u;
    stream->recv_fragment_begin      = 0u;
    stream->recv_pinned_memory_bytes = stream->recv_pinned_memory_bytes >= stream->recv_fragment_storage_bytes
                                           ? stream->recv_pinned_memory_bytes - stream->recv_fragment_storage_bytes
                                           : 0u;
    if (stream->recv_fragment_storage_connection_memory_bytes != NULL) {
        size_t* bytes = stream->recv_fragment_storage_connection_memory_bytes;

        *bytes = *bytes >= stream->recv_fragment_storage_bytes ? *bytes - stream->recv_fragment_storage_bytes : 0u;
    }
    stream->recv_fragment_storage_connection_memory_bytes = NULL;
    stream->recv_fragment_storage_bytes                   = 0u;
}

static void utp_stream_release_acked_prefix(utp_stream_t* stream)
{
    const utp_range_t* range;

    while ((range = utp_range_set_at(&stream->send_ack_ranges, 0u)) != NULL &&
           range->start <= stream->send_buffer_offset && range->end > stream->send_buffer_offset) {
        size_t length = (size_t)(range->end - stream->send_buffer_offset);

        if (length > stream->send_in_flight_bytes) {
            length = stream->send_in_flight_bytes;
        }
        if (length > stream->send_buffer_length) {
            length = stream->send_buffer_length;
        }
        if (length == 0u) {
            return;
        }
        utp_stream_pop_send_prefix(stream, length);
        utp_range_set_remove_first(&stream->send_ack_ranges);
    }
}

static void utp_stream_remove_fragment(utp_stream_t* stream, size_t index)
{
    utp_stream_recv_fragment_t* fragment;

    assert(stream != NULL);
    assert(index < stream->recv_fragment_count);
    fragment = utp_stream_recv_fragment_at(stream, index);
    utp_stream_unaccount_recv_fragment(stream, fragment);
    if (fragment->packet != NULL) {
        utp_packet_in_release(fragment->packet);
        fragment->packet    = NULL;
        fragment->data_view = NULL;
    }
    if (index == 0u) {
        ++stream->recv_fragment_begin;
    } else if (index + 1u < stream->recv_fragment_count) {
        memmove(&stream->recv_fragments[stream->recv_fragment_begin + index],
                &stream->recv_fragments[stream->recv_fragment_begin + index + 1u],
                (stream->recv_fragment_count - index - 1u) * sizeof(stream->recv_fragments[0]));
    }
    --stream->recv_fragment_count;
    if (stream->recv_fragment_count == 0u) {
        utp_stream_release_recv_fragment_storage(stream);
    }
}

static void utp_stream_clear_recv_fragments(utp_stream_t* stream)
{
    while (stream->recv_fragment_count != 0u) {
        utp_stream_remove_fragment(stream, stream->recv_fragment_count - 1u);
    }
}

static utp_internal_error_t utp_stream_recv_fragment_storage_cost(const utp_stream_t* stream, size_t additional,
                                                                  size_t* out_cost, size_t* out_capacity)
{
    size_t required;
    size_t capacity;

    assert(stream != NULL);
    assert(out_cost != NULL);
    if (additional > SIZE_MAX - stream->recv_fragment_count) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    required = stream->recv_fragment_count + additional;
    if (required == 0u || required <= stream->recv_fragment_capacity - stream->recv_fragment_begin) {
        *out_cost = 0u;
        if (out_capacity != NULL) {
            *out_capacity = stream->recv_fragment_capacity;
        }
        return UTP_INTERNAL_ERROR_OK;
    }
    if (required <= stream->recv_fragment_capacity) {
        *out_cost = 0u;
        if (out_capacity != NULL) {
            *out_capacity = stream->recv_fragment_capacity;
        }
        return UTP_INTERNAL_ERROR_OK;
    }
    if (required > SIZE_MAX - (UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY - 1u)) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    capacity = ((required + UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY - 1u) / UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY) *
               UTP_STREAM_RECV_FRAGMENT_GROW_CAPACITY;
    if (capacity > SIZE_MAX / sizeof(utp_stream_recv_fragment_t) || capacity < stream->recv_fragment_capacity) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    *out_cost = (capacity - stream->recv_fragment_capacity) * sizeof(utp_stream_recv_fragment_t);
    if (out_capacity != NULL) {
        *out_capacity = capacity;
    }
    return UTP_INTERNAL_ERROR_OK;
}

static bool utp_stream_can_account_recv_fragments(const utp_stream_t* stream, const utp_stream_recv_account_t* account,
                                                  const utp_packet_in_t* packet, size_t data_count, size_t storage_cost)
{
    const size_t data_cost = packet == NULL ? 0u : (size_t)packet->capacity;
    size_t       total_cost;

    assert(stream != NULL);
    assert(packet != NULL || data_count == 0u);
    if (data_cost != 0u && data_count > SIZE_MAX / data_cost) {
        return false;
    }
    total_cost = data_count * data_cost;
    if (storage_cost > SIZE_MAX - total_cost) {
        return false;
    }
    total_cost += storage_cost;
    if (stream->recv_pinned_memory_bytes > UTP_STREAM_RECV_REASSEMBLY_MEMORY_LIMIT ||
        total_cost > UTP_STREAM_RECV_REASSEMBLY_MEMORY_LIMIT - stream->recv_pinned_memory_bytes) {
        return false;
    }
    if (account != NULL && account->connection_memory_bytes != NULL &&
        (*account->connection_memory_bytes > account->connection_memory_limit ||
         total_cost > account->connection_memory_limit - *account->connection_memory_bytes)) {
        return false;
    }
    return data_count == 0u || (data_count <= UINT16_MAX && packet->ref_count <= UINT16_MAX - data_count);
}

static utp_internal_error_t utp_stream_reserve_recv_fragments(utp_stream_t* stream, size_t additional,
                                                              const utp_stream_recv_account_t* account)
{
    size_t                      storage_cost;
    size_t                      capacity;
    utp_stream_recv_fragment_t* fragments;

    assert(stream != NULL);
    if (stream->recv_fragment_count == 0u) {
        stream->recv_fragment_begin = 0u;
    }
    if (utp_stream_recv_fragment_storage_cost(stream, additional, &storage_cost, &capacity) != UTP_INTERNAL_ERROR_OK) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    if (storage_cost == 0u) {
        if (stream->recv_fragment_count + additional <= stream->recv_fragment_capacity) {
            if (stream->recv_fragment_begin != 0u) {
                memmove(stream->recv_fragments, stream->recv_fragments + stream->recv_fragment_begin,
                        stream->recv_fragment_count * sizeof(stream->recv_fragments[0]));
                stream->recv_fragment_begin = 0u;
            }
            return UTP_INTERNAL_ERROR_OK;
        }
        memmove(stream->recv_fragments, stream->recv_fragments + stream->recv_fragment_begin,
                stream->recv_fragment_count * sizeof(stream->recv_fragments[0]));
        stream->recv_fragment_begin = 0u;
        return UTP_INTERNAL_ERROR_OK;
    }
    if (stream->recv_pinned_memory_bytes > UTP_STREAM_RECV_REASSEMBLY_MEMORY_LIMIT ||
        storage_cost > UTP_STREAM_RECV_REASSEMBLY_MEMORY_LIMIT - stream->recv_pinned_memory_bytes) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    if (account != NULL && account->connection_memory_bytes != NULL) {
        const size_t connection_memory_limit =
            account->connection_memory_limit == 0u ? 1u : account->connection_memory_limit;

        if (*account->connection_memory_bytes > connection_memory_limit ||
            storage_cost > connection_memory_limit - *account->connection_memory_bytes) {
            return UTP_INTERNAL_ERROR_WOULD_BLOCK;
        }
    }
    fragments = utp_allocator_realloc(NULL, stream->recv_fragments, capacity * sizeof(*fragments));
    if (fragments == NULL) {
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    if (stream->recv_fragment_begin != 0u) {
        memmove(fragments, fragments + stream->recv_fragment_begin, stream->recv_fragment_count * sizeof(fragments[0]));
    }
    stream->recv_fragments               = fragments;
    stream->recv_fragment_capacity       = capacity;
    stream->recv_fragment_begin          = 0u;
    stream->recv_pinned_memory_bytes    += storage_cost;
    stream->recv_fragment_storage_bytes += storage_cost;
    if (account != NULL && account->connection_memory_bytes != NULL) {
        *account->connection_memory_bytes                     += storage_cost;
        stream->recv_fragment_storage_connection_memory_bytes  = account->connection_memory_bytes;
    }
    return UTP_INTERNAL_ERROR_OK;
}

static utp_internal_error_t utp_stream_insert_fragment(utp_stream_t* stream, uint64_t offset, const uint8_t* data,
                                                       size_t length, bool fin, utp_packet_in_t* packet,
                                                       const utp_stream_recv_account_t* account)
{
    size_t                     index    = 0u;
    utp_stream_recv_fragment_t fragment = {NULL, NULL, NULL, 0u, 0u, 0u, 0u, false, false};

    if ((length != 0u && (data == NULL || packet == NULL)) ||
        stream->recv_fragment_count == stream->recv_fragment_capacity) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    fragment.offset    = offset;
    fragment.length    = length;
    fragment.consumed  = 0u;
    fragment.fin       = fin;
    fragment.packet    = length != 0u ? packet : NULL;
    fragment.data_view = length != 0u ? data : NULL;
    if (length != 0u) {
        if (!utp_packet_in_ref(packet)) {
            return UTP_INTERNAL_ERROR_WOULD_BLOCK;
        }
    }
    if (!utp_stream_account_recv_fragment(stream, &fragment, account)) {
        if (length != 0u) {
            utp_packet_in_release(packet);
        }
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    while (index < stream->recv_fragment_count && utp_stream_recv_fragment_at(stream, index)->offset < offset) {
        ++index;
    }
    if (index < stream->recv_fragment_count) {
        memmove(&stream->recv_fragments[stream->recv_fragment_begin + index + 1u],
                &stream->recv_fragments[stream->recv_fragment_begin + index],
                (stream->recv_fragment_count - index) * sizeof(stream->recv_fragments[0]));
    }
    stream->recv_fragments[stream->recv_fragment_begin + index] = fragment;
    if (length != 0u) {
        stream->recv_buffered_bytes += length;
    }
    ++stream->recv_fragment_count;
    return UTP_INTERNAL_ERROR_OK;
}

static utp_internal_error_t utp_stream_mark_fin(utp_stream_t* stream, uint64_t fin_offset,
                                                const utp_stream_recv_account_t* account)
{
    for (size_t index = 0u; index < stream->recv_fragment_count; ++index) {
        if (utp_stream_fragment_end(utp_stream_recv_fragment_at(stream, index)) == fin_offset) {
            utp_stream_recv_fragment_at(stream, index)->fin = true;
            stream->peer_fin                                = true;
            return UTP_INTERNAL_ERROR_OK;
        }
    }
    const utp_internal_error_t error = utp_stream_insert_fragment(stream, fin_offset, NULL, 0u, true, NULL, account);

    if (error == UTP_INTERNAL_ERROR_OK) {
        stream->peer_fin = true;
    }
    return error;
}

/** @brief 将先到的零长度 FIN 合并到后续补齐的末段数据，确保一次 read view 同时交付。 */
static void utp_stream_merge_terminal_fin_fragment(utp_stream_t* stream)
{
    assert(stream != NULL);
    for (size_t index = 1u; index < stream->recv_fragment_count; ++index) {
        utp_stream_recv_fragment_t* const fin      = utp_stream_recv_fragment_at(stream, index);
        utp_stream_recv_fragment_t* const previous = utp_stream_recv_fragment_at(stream, index - 1u);

        if (fin->length == 0u && fin->fin && utp_stream_fragment_end(previous) == fin->offset) {
            previous->fin = true;
            utp_stream_remove_fragment(stream, index);
        }
    }
}

void utp_stream_init(utp_stream_t* stream, uint32_t stream_id)
{
    utp_internal_error_t error;

    assert(stream != NULL);
    stream->connection                       = NULL;
    stream->connection_consumed_total        = NULL;
    stream->send_buffer_offset               = 0u;
    stream->next_send_offset                 = 0u;
    stream->recv_offset                      = 0u;
    stream->local_max_stream_offset_received = 0u;
    stream->local_stream_offset_consumed     = 0u;
    stream->local_max_stream_offset_sent     = 0u;
    stream->peer_final_size                  = 0u;
    stream->stream_id                        = stream_id;
    stream->peer_max_stream_data             = UTP_STREAM_DEFAULT_FLOW_WINDOW;
    stream->local_max_stream_data_advertised = UTP_STREAM_DEFAULT_FLOW_WINDOW;
    stream->last_max_stream_data_sent_us     = 0u;
    stream->last_stream_data_blocked_sent_us = 0u;
    stream->drr_deficit                      = 0u;
    stream->send_buffer_length               = 0u;
    stream->send_in_flight_bytes             = 0u;
    stream->send_buffer_capacity             = UTP_STREAM_DEFAULT_SEND_BUFFER_CAPACITY;
    TAILQ_INIT(&stream->send_blocks);
    stream->send_block_pool                               = NULL;
    stream->active_write_block                            = NULL;
    stream->active_write_capacity                         = 0u;
    stream->recv_buffered_bytes                           = 0u;
    stream->recv_pinned_memory_bytes                      = 0u;
    stream->recv_fragment_capacity                        = 0u;
    stream->recv_fragment_begin                           = 0u;
    stream->recv_fragment_count                           = 0u;
    stream->recv_fragment_storage_bytes                   = 0u;
    stream->recv_fragments                                = NULL;
    stream->recv_fragment_storage_connection_memory_bytes = NULL;
    error = utp_range_set_init(&stream->send_ack_ranges, NULL, SIZE_MAX);
    assert(error == UTP_INTERNAL_ERROR_OK);
    (void)error;
    stream->priority                         = UTP_STREAM_PRIORITY_DEFAULT;
    stream->strict_wait_rounds               = 0u;
    stream->read_cb                          = NULL;
    stream->write_cb                         = NULL;
    stream->close_cb                         = NULL;
    stream->read_notification_next.tqe_next  = NULL;
    stream->read_notification_next.tqe_prev  = NULL;
    stream->write_notification_next.tqe_next = NULL;
    stream->write_notification_next.tqe_prev = NULL;
    stream->read_cb_data                     = NULL;
    stream->write_cb_data                    = NULL;
    stream->close_cb_data                    = NULL;
    stream->used                             = true;
    stream->local_fin_queued                 = false;
    stream->local_fin_sent                   = false;
    stream->local_fin_transmitted            = false;
    stream->peer_fin                         = false;
    stream->local_read_shutdown              = false;
    stream->local_write_reset                = false;
    stream->peer_reset                       = false;
    stream->peer_stop_sending_received       = false;
    stream->peer_final_size_known            = false;
    stream->stream_limit_released            = false;
    stream->closed_notified                  = false;
    stream->defer_user_notifications         = false;
    stream->incoming_reported                = false;
    stream->write_view_active                = false;
}

utp_internal_error_t utp_stream_retire_receive_offset(utp_stream_t* stream, uint64_t offset)
{
    uint64_t delta;

    if (stream == NULL || !stream->used || offset < stream->local_stream_offset_consumed ||
        offset > stream->local_max_stream_offset_received) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    delta = offset - stream->local_stream_offset_consumed;
    if (stream->connection_consumed_total != NULL && delta > UINT64_MAX - *stream->connection_consumed_total) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    stream->local_stream_offset_consumed = offset;
    if (stream->connection_consumed_total != NULL) {
        *stream->connection_consumed_total += delta;
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_on_peer_reset(utp_stream_t* stream, uint64_t final_size)
{
    uint64_t             retired_delta;
    utp_internal_error_t error;

    if (stream == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_receive(stream)) {
        return UTP_INTERNAL_ERROR_PROTOCOL;
    }
    if (final_size < stream->local_max_stream_offset_received ||
        (stream->peer_final_size_known && final_size != stream->peer_final_size)) {
        return UTP_INTERNAL_ERROR_PROTOCOL;
    }
    if (final_size > stream->local_max_stream_data_advertised) {
        return UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL;
    }
    retired_delta = final_size - stream->local_stream_offset_consumed;
    if (stream->connection_consumed_total != NULL && retired_delta > UINT64_MAX - *stream->connection_consumed_total) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    // 校验全部完成后再提交最终偏移，失败路径不得留下半更新状态。
    stream->local_max_stream_offset_received = final_size;
    stream->peer_final_size                  = final_size;
    stream->peer_final_size_known            = true;
    error                                    = utp_stream_retire_receive_offset(stream, final_size);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    if (stream->peer_reset) {
        return UTP_INTERNAL_ERROR_OK;
    }
    utp_stream_clear_recv_fragments(stream);
    stream->recv_buffered_bytes      = 0u;
    stream->recv_pinned_memory_bytes = 0u;
    stream->peer_reset               = true;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_shutdown_read_internal(utp_stream_t* stream)
{
    if (stream == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_receive(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->peer_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (stream->local_read_shutdown) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    if (stream->peer_fin) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    if (utp_stream_retire_receive_offset(stream, stream->local_max_stream_offset_received) != UTP_INTERNAL_ERROR_OK) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    utp_stream_clear_recv_fragments(stream);
    stream->recv_buffered_bytes      = 0u;
    stream->recv_pinned_memory_bytes = 0u;
    stream->local_read_shutdown      = true;
    utp_stream_notify_closed(stream);
    return UTP_INTERNAL_ERROR_OK;
}

void utp_stream_cleanup(utp_stream_t* stream)
{
    if (stream != NULL && stream->used) {
        if (stream->connection != NULL && stream->connection->context != NULL) {
            utp_context_cancel_stream_notifications(stream->connection->context, stream);
        }
        stream->read_cb       = NULL;
        stream->write_cb      = NULL;
        stream->close_cb      = NULL;
        stream->read_cb_data  = NULL;
        stream->write_cb_data = NULL;
        stream->close_cb_data = NULL;
        utp_stream_clear_recv_fragments(stream);
        utp_stream_release_recv_fragment_storage(stream);
        utp_range_set_cleanup(&stream->send_ack_ranges);
        if (stream->active_write_block != NULL) {
            utp_send_block_release(stream->active_write_block);
        }
        stream->active_write_block    = NULL;
        stream->active_write_capacity = 0u;
        stream->write_view_active     = false;
        utp_stream_release_all_send_blocks(stream);
        stream->send_buffer_capacity      = 0u;
        stream->send_block_pool           = NULL;
        stream->connection                = NULL;
        stream->connection_consumed_total = NULL;
    }
}

void utp_stream_set_read_callback(utp_stream_t* stream, utp_stream_read_cb_t callback, void* user_data)
{
    assert(stream != NULL);
    if (stream->used) {
        stream->read_cb      = callback;
        stream->read_cb_data = user_data;
        utp_stream_notify_readable(stream);
    }
}

void utp_stream_set_write_callback(utp_stream_t* stream, utp_stream_write_cb_t callback, void* user_data)
{
    assert(stream != NULL);
    if (stream->used) {
        stream->write_cb      = callback;
        stream->write_cb_data = user_data;
        utp_stream_notify_writable(stream);
    }
}

void utp_stream_set_close_callback(utp_stream_t* stream, utp_stream_close_cb_t callback, void* user_data)
{
    assert(stream != NULL);
    if (stream->used) {
        stream->close_cb      = callback;
        stream->close_cb_data = user_data;
    }
}

utp_internal_error_t utp_stream_send_buffered_end_offset(const utp_stream_t* stream, uint64_t* out_offset)
{
    if (stream == NULL || out_offset == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if ((uint64_t)stream->send_buffer_length > UINT64_MAX - stream->send_buffer_offset) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    *out_offset = stream->send_buffer_offset + (uint64_t)stream->send_buffer_length;
    return UTP_INTERNAL_ERROR_OK;
}

static utp_internal_error_t utp_stream_stage_send_blocks(utp_stream_t* stream, size_t length,
                                                         struct utp_send_block_tailq* staged)
{
    const utp_send_block_t* tail;
    size_t                  tail_free;
    size_t                  remaining;
    uint16_t                block_capacity;

    assert(stream != NULL);
    assert(staged != NULL);
    TAILQ_INIT(staged);
    if (length == 0u) {
        return UTP_INTERNAL_ERROR_OK;
    }
    block_capacity = utp_stream_send_block_capacity(stream);
    if (block_capacity == 0u) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    tail      = utp_stream_last_send_block(stream);
    tail_free = tail == NULL ? 0u : (size_t)tail->capacity - (size_t)tail->data_length;
    remaining = length > tail_free ? length - tail_free : 0u;
    while (remaining != 0u) {
        utp_send_block_t*    block;
        utp_internal_error_t error = utp_send_block_pool_acquire(stream->send_block_pool, block_capacity, &block);

        if (error != UTP_INTERNAL_ERROR_OK) {
            utp_stream_release_send_block_list(staged);
            return error;
        }
        TAILQ_INSERT_TAIL(staged, block, stream_next);
        if (remaining > block_capacity) {
            remaining -= block_capacity;
        } else {
            remaining = 0u;
        }
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_write_internal(utp_stream_t* stream, const uint8_t* data, size_t length)
{
    struct utp_send_block_tailq staged;
    utp_send_block_t*           block;
    uint64_t                    write_offset;
    size_t                      remaining;
    utp_internal_error_t        error;

    if (stream == NULL || !stream->used || (data == NULL && length != 0u)) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_send(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->local_write_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (utp_stream_send_side_is_closed(stream) || stream->local_fin_queued) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    if (stream->write_view_active) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->send_buffer_length > stream->send_buffer_capacity ||
        length > stream->send_buffer_capacity - stream->send_buffer_length) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    if (length == 0u) {
        return UTP_INTERNAL_ERROR_OK;
    }
    error = utp_stream_send_buffered_end_offset(stream, &write_offset);
    if (error != UTP_INTERNAL_ERROR_OK || (uint64_t)length > UINT64_MAX - write_offset) {
        return error == UTP_INTERNAL_ERROR_OK ? UTP_INTERNAL_ERROR_OVERFLOW : error;
    }
    error = utp_stream_stage_send_blocks(stream, length, &staged);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    remaining = length;
    block     = utp_stream_last_send_block(stream);
    if (block != NULL && block->data_length < block->capacity) {
        size_t to_copy = (size_t)block->capacity - (size_t)block->data_length;

        if (to_copy > remaining) {
            to_copy = remaining;
        }
        memcpy(block->data + block->data_length, data, to_copy);
        block->data_length  = (uint16_t)((size_t)block->data_length + to_copy);
        data               += to_copy;
        remaining          -= to_copy;
        write_offset       += (uint64_t)to_copy;
    }
    while ((block = TAILQ_FIRST(&staged)) != NULL) {
        size_t to_copy = remaining > block->capacity ? block->capacity : remaining;

        TAILQ_REMOVE(&staged, block, stream_next);
        block->stream_offset = write_offset;
        memcpy(block->data, data, to_copy);
        block->data_length = (uint16_t)to_copy;
        TAILQ_INSERT_TAIL(&stream->send_blocks, block, stream_next);
        data         += to_copy;
        remaining    -= to_copy;
        write_offset += (uint64_t)to_copy;
    }
    assert(remaining == 0u);
    stream->send_buffer_length += length;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_close_internal(utp_stream_t* stream)
{
    if (stream == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_send(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->local_write_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (utp_stream_send_side_is_closed(stream) || stream->local_fin_queued) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    stream->local_fin_queued = true;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_abort_write_internal(utp_stream_t* stream)
{
    if (stream == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_send(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->local_write_reset) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    // PacketOut 仍可能借用旧 block 的数据 slice；第一阶段保持 block 至 Stream 清理，
    // 避免已排队的 UDP 发送访问已归还给池的内存。后续 segment 引用会精确接管此生命周期。
    if (stream->active_write_block != NULL) {
        utp_send_block_release(stream->active_write_block);
    }
    stream->active_write_block    = NULL;
    stream->active_write_capacity = 0u;
    stream->write_view_active     = false;
    stream->send_buffer_length    = 0u;
    stream->send_in_flight_bytes  = 0u;
    utp_range_set_clear(&stream->send_ack_ranges);
    stream->local_fin_queued      = false;
    stream->local_fin_sent        = false;
    stream->local_fin_transmitted = false;
    stream->local_write_reset     = true;
    utp_stream_notify_closed(stream);
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_acquire_write_views_internal(utp_stream_t* stream, utp_stream_write_view_t* views,
                                                             size_t view_capacity, size_t* out_view_count,
                                                             size_t* out_capacity)
{
    utp_send_block_t*    block;
    bool                 inserted = false;
    uint64_t             write_offset;
    size_t               free_capacity;
    size_t               writable;
    utp_internal_error_t error;

    if (out_view_count != NULL) {
        *out_view_count = 0u;
    }
    if (out_capacity != NULL) {
        *out_capacity = 0u;
    }
    if (stream == NULL || views == NULL || out_view_count == NULL || out_capacity == NULL || view_capacity == 0u ||
        !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_send(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->local_write_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (utp_stream_send_side_is_closed(stream) || stream->local_fin_queued) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    if (stream->write_view_active) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->send_buffer_length > stream->send_buffer_capacity) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    free_capacity = stream->send_buffer_capacity - stream->send_buffer_length;
    if (free_capacity == 0u) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    block = utp_stream_last_send_block(stream);
    if (block == NULL || block->data_length == block->capacity) {
        uint16_t block_capacity = utp_stream_send_block_capacity(stream);

        if (block_capacity == 0u) {
            return UTP_INTERNAL_ERROR_STATE;
        }
        error = utp_stream_send_buffered_end_offset(stream, &write_offset);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
        error = utp_send_block_pool_acquire(stream->send_block_pool, block_capacity, &block);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
        block->stream_offset = write_offset;
        TAILQ_INSERT_TAIL(&stream->send_blocks, block, stream_next);
        inserted = true;
    }
    writable = (size_t)block->capacity - (size_t)block->data_length;
    if (writable > free_capacity) {
        writable = free_capacity;
    }
    assert(writable != 0u);
    if (!utp_send_block_ref(block)) {
        if (inserted) {
            TAILQ_REMOVE(&stream->send_blocks, block, stream_next);
            utp_send_block_release(block);
        }
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    stream->active_write_block    = block;
    stream->active_write_capacity = (uint16_t)writable;
    stream->write_view_active     = true;
    views[0].data                 = block->data + block->data_length;
    views[0].length               = writable;
    *out_view_count               = 1u;
    *out_capacity                 = writable;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_commit_write_views_internal(utp_stream_t* stream, size_t length)
{
    if (stream == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_send(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->local_write_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (utp_stream_send_side_is_closed(stream) || stream->local_fin_queued) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    if (!stream->write_view_active || stream->active_write_block == NULL || length > stream->active_write_capacity ||
        stream->send_buffer_length > stream->send_buffer_capacity ||
        length > stream->send_buffer_capacity - stream->send_buffer_length) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    stream->active_write_block->data_length  = (uint16_t)((size_t)stream->active_write_block->data_length + length);
    stream->send_buffer_length              += length;
    {
        utp_send_block_t* block = stream->active_write_block;

        stream->active_write_block    = NULL;
        stream->active_write_capacity = 0u;
        stream->write_view_active     = false;
        utp_send_block_release(block);
        if (length == 0u && block->data_length == 0u && utp_stream_last_send_block(stream) == block) {
            TAILQ_REMOVE(&stream->send_blocks, block, stream_next);
            utp_send_block_release(block);
        }
    }
    return UTP_INTERNAL_ERROR_OK;
}

bool utp_stream_has_send_work(const utp_stream_t* stream)
{
    return stream != NULL && stream->used && !stream->local_write_reset &&
           (stream->send_buffer_length != stream->send_in_flight_bytes ||
            (stream->local_fin_queued && !stream->local_fin_sent));
}

utp_internal_error_t utp_stream_build_frame(utp_stream_t* stream, uint8_t* payload, size_t capacity,
                                            size_t* out_payload_length, uint32_t* out_stream_data_size,
                                            uint64_t* out_stream_offset, bool* out_fin)
{
    if (stream == NULL || payload == NULL || out_payload_length == NULL || out_stream_data_size == NULL ||
        out_stream_offset == NULL || out_fin == NULL || !utp_stream_has_send_work(stream)) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (capacity < UTP_FRAME_STREAM_HEADER_SIZE) {
        return UTP_INTERNAL_ERROR_LIMIT;
    }
    size_t         contiguous_length = 0u;
    const uint8_t* data              = utp_stream_unsent_data(stream, &contiguous_length);
    size_t         data_length       = contiguous_length;
    if (data_length > capacity - UTP_FRAME_STREAM_HEADER_SIZE) {
        data_length = capacity - UTP_FRAME_STREAM_HEADER_SIZE;
    }
    if (data_length > UINT16_MAX) {
        data_length = UINT16_MAX;
    }
    if (stream->next_send_offset > stream->peer_max_stream_data) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    if ((uint64_t)data_length > stream->peer_max_stream_data - stream->next_send_offset) {
        data_length = (size_t)(stream->peer_max_stream_data - stream->next_send_offset);
    }
    if (data_length == 0u && stream->send_buffer_length != stream->send_in_flight_bytes) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    utp_frame_stream_t frame;
    frame.flags       = UTP_STREAM_FLAG_NONE;
    frame.stream_id   = stream->stream_id;
    frame.offset      = stream->next_send_offset;
    frame.data        = data;
    frame.data_length = (uint16_t)data_length;
    if (data_length == stream->send_buffer_length - stream->send_in_flight_bytes && stream->local_fin_queued &&
        !stream->local_fin_sent) {
        frame.flags |= UTP_STREAM_FLAG_FIN;
    }
    utp_internal_error_t error = utp_frame_stream_encode(payload, capacity, &frame);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    *out_payload_length   = UTP_FRAME_STREAM_HEADER_SIZE + data_length;
    *out_stream_data_size = (uint32_t)data_length;
    *out_stream_offset    = frame.offset;
    *out_fin              = (frame.flags & UTP_STREAM_FLAG_FIN) != 0u;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_build_frame_view(utp_stream_t* stream, uint8_t* header, size_t capacity,
                                                 size_t* out_header_length, const uint8_t** out_data,
                                                 uint32_t* out_stream_data_size, uint64_t* out_stream_offset,
                                                 bool* out_fin)
{
    return utp_stream_build_frame_view_limited(stream, header, capacity, SIZE_MAX, out_header_length, out_data,
                                               out_stream_data_size, out_stream_offset, out_fin);
}

utp_internal_error_t utp_stream_build_frame_view_limited(utp_stream_t* stream, uint8_t* header, size_t capacity,
                                                         size_t max_data_length, size_t* out_header_length,
                                                         const uint8_t** out_data, uint32_t* out_stream_data_size,
                                                         uint64_t* out_stream_offset, bool* out_fin)
{
    uint8_t flags = UTP_STREAM_FLAG_NONE;
    if (stream == NULL || header == NULL || out_header_length == NULL || out_data == NULL ||
        out_stream_data_size == NULL || out_stream_offset == NULL || out_fin == NULL ||
        !utp_stream_has_send_work(stream)) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (capacity < UTP_FRAME_STREAM_HEADER_SIZE) {
        return UTP_INTERNAL_ERROR_LIMIT;
    }
    // 只编码 STREAM header，payload 直接引用环形发送缓冲，交给 PacketOut 的 slice 发送。
    size_t         contiguous_length = 0u;
    const uint8_t* data              = utp_stream_unsent_data(stream, &contiguous_length);
    size_t         data_length       = contiguous_length;
    size_t         unsent_length     = stream->send_buffer_length - stream->send_in_flight_bytes;
    if (data_length > max_data_length) {
        data_length = max_data_length;
    }
    if (data_length > UINT16_MAX) {
        data_length = UINT16_MAX;
    }
    if (stream->next_send_offset > stream->peer_max_stream_data) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    if ((uint64_t)data_length > stream->peer_max_stream_data - stream->next_send_offset) {
        data_length = (size_t)(stream->peer_max_stream_data - stream->next_send_offset);
    }
    if (data_length == 0u && stream->send_buffer_length != stream->send_in_flight_bytes) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    if (data_length == unsent_length && stream->local_fin_queued && !stream->local_fin_sent) {
        flags |= UTP_STREAM_FLAG_FIN;
    }
    utp_internal_error_t error = utp_frame_stream_header_encode(header, capacity, flags, stream->stream_id,
                                                                stream->next_send_offset, (uint16_t)data_length);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    *out_header_length    = UTP_FRAME_STREAM_HEADER_SIZE;
    *out_data             = data;
    *out_stream_data_size = (uint32_t)data_length;
    *out_stream_offset    = stream->next_send_offset;
    *out_fin              = (flags & UTP_STREAM_FLAG_FIN) != 0u;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_commit_built_frame(utp_stream_t* stream, uint32_t stream_data_size, bool fin)
{
    size_t data_size = (size_t)stream_data_size;

    if (stream == NULL || !stream->used || stream->local_write_reset ||
        data_size > stream->send_buffer_length - stream->send_in_flight_bytes ||
        (uint64_t)data_size > UINT64_MAX - stream->next_send_offset || (fin && !stream->local_fin_queued)) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    stream->next_send_offset     += data_size;
    stream->send_in_flight_bytes += data_size;
    if (fin) {
        stream->local_fin_sent = true;
        utp_stream_notify_closed(stream);
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_abandon_built_frame(utp_stream_t* stream, uint64_t stream_offset,
                                                    uint32_t stream_data_size, bool fin)
{
    const size_t data_size = (size_t)stream_data_size;

    if (stream == NULL || !stream->used || stream->local_write_reset || data_size > stream->send_in_flight_bytes ||
        (uint64_t)data_size > UINT64_MAX - stream_offset || stream->next_send_offset != stream_offset + data_size ||
        (fin && !stream->local_fin_sent)) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    stream->next_send_offset     -= data_size;
    stream->send_in_flight_bytes -= data_size;
    if (fin) {
        stream->local_fin_sent = false;
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_on_packet_acked(utp_stream_t* stream, uint32_t stream_data_size)
{
    return stream == NULL ? UTP_INTERNAL_ERROR_INVALID_ARGUMENT
                          : utp_stream_on_packet_acked_range(stream, stream->send_buffer_offset, stream_data_size);
}

utp_internal_error_t utp_stream_on_packet_acked_range(utp_stream_t* stream, uint64_t stream_offset,
                                                      uint32_t stream_data_size)
{
    size_t data_size = (size_t)stream_data_size;
    if (stream == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (stream->local_write_reset) {
        return UTP_INTERNAL_ERROR_OK;
    }
    if (data_size > stream->send_in_flight_bytes || (uint64_t)data_size > UINT64_MAX - stream_offset) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    uint64_t end = stream_offset + (uint64_t)data_size;
    if (stream_offset < stream->send_buffer_offset ||
        end > stream->send_buffer_offset + (uint64_t)stream->send_buffer_length) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (data_size == 0u) {
        return UTP_INTERNAL_ERROR_OK;
    }
    // ACK 可能乱序到达，先合并区间，仅释放从 send_buffer_offset 开始的连续前缀。
    utp_internal_error_t error = utp_range_set_insert(&stream->send_ack_ranges, stream_offset, end);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    {
        const size_t previous_length = stream->send_buffer_length;

        utp_stream_release_acked_prefix(stream);
        if (stream->send_buffer_length < previous_length) {
            utp_stream_notify_writable(stream);
        }
    }
    return UTP_INTERNAL_ERROR_OK;
}

void utp_stream_update_peer_max_stream_data(utp_stream_t* stream, uint64_t maximum_stream_data)
{
    if (stream != NULL && stream->used && maximum_stream_data > stream->peer_max_stream_data) {
        stream->peer_max_stream_data = maximum_stream_data;
    }
}

utp_internal_error_t utp_stream_on_frame_packet_accounted(utp_stream_t* stream, const utp_frame_stream_t* frame,
                                                          utp_packet_in_t*                 packet,
                                                          const utp_stream_recv_account_t* account)
{
    uint64_t             original_end;
    uint64_t             start;
    uint64_t             end;
    size_t               data_index;
    size_t               index;
    size_t               data_fragment_count = 0u;
    size_t               fin_fragment_count  = 0u;
    size_t               storage_cost;
    bool                 data_ends_at_final_offset = false;
    utp_internal_error_t error;

    if (stream == NULL || frame == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (frame->stream_id != stream->stream_id || (frame->flags & (uint8_t)(UINT8_MAX ^ UTP_STREAM_FLAG_FIN)) != 0u ||
        (frame->data_length == 0u && (frame->flags & UTP_STREAM_FLAG_FIN) == 0u) ||
        (frame->data == NULL && frame->data_length != 0u) || (frame->data_length != 0u && packet == NULL)) {
        return UTP_INTERNAL_ERROR_PROTOCOL;
    }
    if (!utp_stream_local_can_receive(stream)) {
        return UTP_INTERNAL_ERROR_PROTOCOL;
    }
    if ((uint64_t)frame->data_length > UINT64_MAX - frame->offset) {
        return UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL;
    }
    original_end = frame->offset + (uint64_t)frame->data_length;
    if (original_end > stream->local_max_stream_data_advertised) {
        return UTP_INTERNAL_ERROR_STREAM_FLOW_CONTROL;
    }
    if (stream->local_read_shutdown || stream->peer_reset) {
        if (stream->peer_final_size_known && original_end > stream->peer_final_size) {
            return UTP_INTERNAL_ERROR_PROTOCOL;
        }
        if ((frame->flags & UTP_STREAM_FLAG_FIN) != 0u && stream->peer_final_size_known &&
            original_end != stream->peer_final_size) {
            return UTP_INTERNAL_ERROR_PROTOCOL;
        }
        if (original_end > stream->local_max_stream_offset_received) {
            stream->local_max_stream_offset_received = original_end;
        }
        if ((frame->flags & UTP_STREAM_FLAG_FIN) != 0u) {
            stream->peer_final_size       = original_end;
            stream->peer_final_size_known = true;
        }
        return utp_stream_retire_receive_offset(stream, stream->local_max_stream_offset_received);
    }
    if (stream->peer_final_size_known && original_end > stream->peer_final_size) {
        return UTP_INTERNAL_ERROR_PROTOCOL;
    }
    if ((frame->flags & UTP_STREAM_FLAG_FIN) != 0u &&
        ((stream->peer_final_size_known && original_end != stream->peer_final_size) ||
         original_end < stream->local_max_stream_offset_received)) {
        return UTP_INTERNAL_ERROR_PROTOCOL;
    }
    if (frame->offset > stream->recv_offset && frame->offset - stream->recv_offset > UTP_STREAM_RECV_MAX_GAP) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    if (original_end < stream->recv_offset) {
        return UTP_INTERNAL_ERROR_OK;
    }
    // 仅为尚未接收的空洞创建 fragment，重复和重叠字节继续引用原 PacketIn，不复制数据。
    start      = frame->offset;
    data_index = 0u;
    if (start < stream->recv_offset) {
        data_index = (size_t)(stream->recv_offset - start);
        start      = stream->recv_offset;
    }
    end = original_end;
    {
        uint64_t scan_start = start;

        for (index = 0u; index < stream->recv_fragment_count && scan_start < end; ++index) {
            const uint64_t fragment_start = utp_stream_recv_fragment_at_const(stream, index)->offset;
            const uint64_t fragment_end   = utp_stream_fragment_end(utp_stream_recv_fragment_at_const(stream, index));

            if (fragment_end <= scan_start) {
                continue;
            }
            if (fragment_start > scan_start) {
                ++data_fragment_count;
                scan_start = fragment_start < end ? fragment_start : end;
            }
            if (fragment_end > scan_start) {
                scan_start = fragment_end;
            }
        }
        if (scan_start < end) {
            ++data_fragment_count;
            data_ends_at_final_offset = true;
        }
    }
    if ((frame->flags & UTP_STREAM_FLAG_FIN) != 0u) {
        fin_fragment_count = 1u;
        for (index = 0u; index < stream->recv_fragment_count; ++index) {
            if (utp_stream_fragment_end(utp_stream_recv_fragment_at_const(stream, index)) == original_end) {
                fin_fragment_count = 0u;
                break;
            }
        }
        // 最后一个新数据分片的末尾可直接承载 FIN，无需额外的零长度描述符。
        if (data_ends_at_final_offset) {
            fin_fragment_count = 0u;
        }
    }
    error =
        utp_stream_recv_fragment_storage_cost(stream, data_fragment_count + fin_fragment_count, &storage_cost, NULL);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    if (!utp_stream_can_account_recv_fragments(stream, account, packet, data_fragment_count, storage_cost)) {
        return UTP_INTERNAL_ERROR_WOULD_BLOCK;
    }
    error = utp_stream_reserve_recv_fragments(stream, data_fragment_count + fin_fragment_count, account);
    if (error != UTP_INTERNAL_ERROR_OK) {
        return error;
    }
    for (index = 0u; index < stream->recv_fragment_count && start < end; ++index) {
        uint64_t fragment_start = utp_stream_recv_fragment_at(stream, index)->offset;
        uint64_t fragment_end   = utp_stream_fragment_end(utp_stream_recv_fragment_at(stream, index));

        if (fragment_end <= start) {
            continue;
        }
        if (fragment_start > start) {
            uint64_t gap_end = fragment_start < end ? fragment_start : end;
            size_t   gap_len = (size_t)(gap_end - start);

            error =
                utp_stream_insert_fragment(stream, start, frame->data + data_index, gap_len, false, packet, account);
            if (error != UTP_INTERNAL_ERROR_OK) {
                return error;
            }
            data_index += gap_len;
            start       = gap_end;
            ++index;
        }
        if (fragment_end > start) {
            data_index += (size_t)(fragment_end - start);
            start       = fragment_end;
        }
    }
    if (start < end) {
        error = utp_stream_insert_fragment(stream, start, frame->data + data_index, (size_t)(end - start), false,
                                           packet, account);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    if ((frame->flags & UTP_STREAM_FLAG_FIN) != 0u) {
        error = utp_stream_mark_fin(stream, original_end, account);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
        stream->peer_final_size       = original_end;
        stream->peer_final_size_known = true;
    }
    utp_stream_merge_terminal_fin_fragment(stream);
    if (original_end > stream->local_max_stream_offset_received) {
        stream->local_max_stream_offset_received = original_end;
    }
    utp_stream_notify_readable(stream);
    utp_stream_notify_closed(stream);
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_on_frame_packet(utp_stream_t* stream, const utp_frame_stream_t* frame,
                                                utp_packet_in_t* packet)
{
    return utp_stream_on_frame_packet_accounted(stream, frame, packet, NULL);
}

utp_internal_error_t utp_stream_on_frame(utp_stream_t* stream, const utp_frame_stream_t* frame)
{
    return utp_stream_on_frame_packet(stream, frame, NULL);
}

utp_internal_error_t utp_stream_acquire_read_view_internal(utp_stream_t* stream, utp_stream_read_view_t* out_view)
{
    if (stream == NULL || out_view == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_receive(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->peer_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (stream->local_read_shutdown) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    utp_stream_read_view_t view = {NULL, 0u, 0u, false};
    // read view 只暴露当前连续前缀，commit 前 PacketIn 会一直保持引用。
    view.offset = stream->recv_offset;
    if (stream->recv_fragment_count != 0u &&
        utp_stream_fragment_read_offset(utp_stream_recv_fragment_at_const(stream, 0u)) == stream->recv_offset) {
        const utp_stream_recv_fragment_t* fragment  = utp_stream_recv_fragment_at_const(stream, 0u);
        size_t                            remaining = fragment->length - fragment->consumed;

        if (remaining == 0u) {
            if (fragment->fin) {
                view.fin  = true;
                *out_view = view;
                return UTP_INTERNAL_ERROR_OK;
            }
            return UTP_INTERNAL_ERROR_PROTOCOL;
        }
        view.data   = fragment->data_view + fragment->consumed;
        view.length = remaining;
        view.fin    = fragment->fin;
        *out_view   = view;
        return UTP_INTERNAL_ERROR_OK;
    }
    if (stream->peer_fin && stream->peer_final_size_known && stream->recv_offset == stream->peer_final_size) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    *out_view = view;
    return UTP_INTERNAL_ERROR_WOULD_BLOCK;
}

utp_internal_error_t utp_stream_commit_read_view_internal(utp_stream_t* stream, uint64_t offset, size_t length)
{
    if (stream == NULL || !stream->used || offset != stream->recv_offset) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_receive(stream)) {
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->peer_reset) {
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (stream->local_read_shutdown) {
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    if (length == 0u) {
        if (stream->recv_fragment_count != 0u &&
            utp_stream_fragment_read_offset(utp_stream_recv_fragment_at_const(stream, 0u)) == stream->recv_offset &&
            utp_stream_recv_fragment_at_const(stream, 0u)->length ==
                utp_stream_recv_fragment_at_const(stream, 0u)->consumed &&
            utp_stream_recv_fragment_at_const(stream, 0u)->fin) {
            stream->peer_fin = true;
            utp_stream_remove_fragment(stream, 0u);
            utp_stream_notify_closed(stream);
            return UTP_INTERNAL_ERROR_OK;
        }
        return stream->peer_fin && stream->peer_final_size_known && stream->recv_offset == stream->peer_final_size
                   ? UTP_INTERNAL_ERROR_CLOSED
                   : UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (stream->recv_fragment_count == 0u ||
        utp_stream_fragment_read_offset(utp_stream_recv_fragment_at_const(stream, 0u)) != stream->recv_offset) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    utp_stream_recv_fragment_t* fragment  = utp_stream_recv_fragment_at(stream, 0u);
    size_t                      available = fragment->length - fragment->consumed;
    if (available == 0u || length > available) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (stream->connection_consumed_total != NULL &&
        (uint64_t)length > UINT64_MAX - *stream->connection_consumed_total) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    fragment->consumed          += length;
    stream->recv_offset         += length;
    stream->recv_buffered_bytes -= length;
    if (stream->connection_consumed_total != NULL) {
        *stream->connection_consumed_total += (uint64_t)length;
    }
    stream->local_stream_offset_consumed += (uint64_t)length;
    if (fragment->consumed == fragment->length) {
        if (fragment->fin) {
            stream->peer_fin = true;
        }
        utp_stream_remove_fragment(stream, 0u);
    }
    utp_stream_notify_closed(stream);
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_stream_read_internal(utp_stream_t* stream, uint8_t* buffer, size_t capacity,
                                              size_t* out_length, bool* out_fin)
{
    size_t copied = 0u;

    if (stream == NULL || buffer == NULL || out_length == NULL || out_fin == NULL || !stream->used) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (!utp_stream_local_can_receive(stream)) {
        *out_length = 0u;
        *out_fin    = false;
        return UTP_INTERNAL_ERROR_STATE;
    }
    if (stream->peer_reset) {
        *out_length = 0u;
        *out_fin    = false;
        return UTP_INTERNAL_ERROR_CANCELLED;
    }
    if (stream->local_read_shutdown) {
        *out_length = 0u;
        *out_fin    = false;
        return UTP_INTERNAL_ERROR_CLOSED;
    }
    while (copied < capacity && stream->recv_fragment_count != 0u &&
           utp_stream_fragment_read_offset(utp_stream_recv_fragment_at(stream, 0u)) == stream->recv_offset) {
        utp_stream_recv_fragment_t* fragment = utp_stream_recv_fragment_at(stream, 0u);
        size_t                      remaining;
        size_t                      to_copy;

        remaining = fragment->length - fragment->consumed;
        if (remaining == 0u) {
            if (fragment->fin) {
                stream->peer_fin = true;
            }
            utp_stream_remove_fragment(stream, 0u);
            continue;
        }
        to_copy = remaining < capacity - copied ? remaining : capacity - copied;
        memcpy(buffer + copied, fragment->data_view + fragment->consumed, to_copy);
        fragment->consumed          += to_copy;
        stream->recv_offset         += to_copy;
        stream->recv_buffered_bytes -= to_copy;
        copied                      += to_copy;
        if (fragment->consumed == fragment->length) {
            if (fragment->fin) {
                stream->peer_fin = true;
            }
            utp_stream_remove_fragment(stream, 0u);
        }
    }
    if (copied != 0u && stream->connection_consumed_total != NULL) {
        if ((uint64_t)copied > UINT64_MAX - *stream->connection_consumed_total) {
            return UTP_INTERNAL_ERROR_OVERFLOW;
        }
        *stream->connection_consumed_total += (uint64_t)copied;
    }
    stream->local_stream_offset_consumed += (uint64_t)copied;
    *out_length                           = copied;
    *out_fin                              = copied == 0u && stream->peer_fin && stream->peer_final_size_known &&
                                            stream->recv_offset == stream->peer_final_size;
    utp_stream_notify_closed(stream);
    if (copied != 0u) {
        return UTP_INTERNAL_ERROR_OK;
    }
    return *out_fin ? UTP_INTERNAL_ERROR_CLOSED : UTP_INTERNAL_ERROR_WOULD_BLOCK;
}

size_t utp_stream_readable_bytes(const utp_stream_t* stream)
{
    if (stream == NULL || !utp_stream_local_can_receive(stream) || stream->local_read_shutdown || stream->peer_reset) {
        return 0u;
    }
    size_t   readable = 0u;
    uint64_t offset   = stream->recv_offset;
    for (size_t index = 0u; index < stream->recv_fragment_count; ++index) {
        const utp_stream_recv_fragment_t* fragment = utp_stream_recv_fragment_at_const(stream, index);
        size_t                            remaining;

        if (utp_stream_fragment_read_offset(fragment) != offset) {
            break;
        }
        remaining  = fragment->length - fragment->consumed;
        readable  += remaining;
        offset    += remaining;
        if (fragment->fin) {
            break;
        }
    }
    return readable;
}

size_t utp_stream_send_in_flight_bytes(const utp_stream_t* stream)
{
    return stream == NULL || !stream->used ? 0u : stream->send_in_flight_bytes;
}

bool utp_stream_is_closed(const utp_stream_t* stream)
{
    if (stream == NULL || !stream->used) {
        return false;
    }
    if ((stream->stream_id & UTP_STREAM_UNIDIRECTIONAL) != 0u) {
        return utp_stream_is_local_initiated(stream)
                   ? (stream->local_fin_sent || stream->local_write_reset)
                   : (stream->peer_fin || stream->peer_reset || stream->local_read_shutdown);
    }
    return (stream->local_fin_sent || stream->local_write_reset) &&
           (stream->peer_fin || stream->peer_reset || stream->local_read_shutdown);
}
