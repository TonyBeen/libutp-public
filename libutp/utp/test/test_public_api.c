#include <assert.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <event2/event.h>
#include <utp/context.h>

#include "connection/connection.h"
#include "context/context.h"
#include "proto/frame.h"
#include "proto/obfuscation.h"
#include "proto/proto.h"
#include "rendezvous/rendezvous.h"
#include "socket/address.h"
#include "socket/udp.h"

#if defined(__APPLE__)
#include <net/if.h>
#endif

typedef struct public_api_probe {
    int32_t               new_connection_count;
    int32_t               connected_count;
    int32_t               connect_error_count;
    int32_t               connection_error_count;
    uint32_t              last_local_cid;
    uint32_t              last_peer_cid;
    uint32_t              last_connect_timeout_ms;
    int8_t                last_connect_retries;
    utp_status_t          last_connect_status;
    utp_status_t          last_connection_status;
    uint16_t              last_peer_error_code;
    size_t                last_reason_length;
    bool                  last_peer_initiated;
    bool                  connection_was_connected_on_error;
    utp_encryption_mode_t expected_encryption;
    utp_context_t*        context;
    utp_connection_t*     connected_connection;
    utp_connection_t*     incoming_stream_connection;
    utp_stream_t*         incoming_stream;
    uint32_t              incoming_stream_id;
    int32_t               incoming_stream_count;
    bool                  register_session_token_callback;
    int32_t               session_token_ready_count;
    utp_connection_t*     session_token_connection;
    uint8_t               session_token[256u];
    size_t                session_token_length;
} public_api_probe_t;

typedef struct ntrs_registration_probe {
    int32_t        result_count;
    int32_t        registered_count;
    int32_t        unregistered_count;
    utp_status_t   last_status;
    uint16_t       last_reason_code;
    utp_context_t* context;
    char           peer_id[UTP_PEER_ID_MAX_LENGTH + 1u];
    utp_endpoint_t endpoint;
} ntrs_registration_probe_t;

static int32_t         test_log_count;
static utp_log_level_t test_log_level;
static char            test_log_message[UTP_LOG_MESSAGE_MAX_LENGTH + 1u];

static bool            test_decode_wire_packet(uint8_t* packet, size_t packet_length)
{
#if UTP_ENABLE_WIRE_OBFUSCATION
    static bool                     initialized = false;
    static utp_obfuscation_keyset_t keyset;

    if (!initialized) {
        utp_obfuscation_default_keyset(&keyset);
        initialized = true;
    }
    return utp_obfuscation_decode(packet, packet_length, &keyset);
#else
    (void)packet;
    (void)packet_length;
    return true;
#endif
}

static utp_internal_error_t test_send_wire_packet(utp_udp_socket_t* socket, const uint8_t* packet, size_t packet_length,
                                                  const utp_address_t* peer, size_t* sent_length)
{
#if UTP_ENABLE_WIRE_OBFUSCATION
    uint8_t                  wire[UTP_PACKET_MTU_FLOOR];
    utp_packet_header_t      header;
    utp_obfuscation_keyset_t keyset;
    uint8_t                  selector;

    if (packet_length > sizeof(wire) ||
        utp_proto_decode_header(&header, packet, packet_length) != UTP_INTERNAL_ERROR_OK) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    memcpy(wire, packet, packet_length);
    if (header.type != UTP_PACKET_TYPE_NAT_PROBE) {
        utp_obfuscation_default_keyset(&keyset);
        selector = utp_obfuscation_select(peer, header.packet_number);
        if (selector == 0u ||
            utp_obfuscation_apply(wire, packet_length, &keyset, selector, selector) != UTP_INTERNAL_ERROR_OK) {
            return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
        }
    }
    return utp_udp_socket_send_to(socket, wire, packet_length, peer, sent_length);
#else
    return utp_udp_socket_send_to(socket, packet, packet_length, peer, sent_length);
#endif
}

static void test_log_sink(utp_log_level_t level, const char* message)
{
    assert(message != NULL);
    ++test_log_count;
    test_log_level = level;
    (void)snprintf(test_log_message, sizeof(test_log_message), "%s", message);
}

static bool test_on_new_connection(const utp_new_connection_info_t* info, void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(info != NULL);
    assert(info->remote.family == 4u);
    assert(info->remote.port != 0u);
    assert(info->local_cid != 0u);
    assert(info->peer_cid != 0u);
    assert(info->encryption == probe->expected_encryption);
    ++probe->new_connection_count;
    probe->last_local_cid = info->local_cid;
    probe->last_peer_cid  = info->peer_cid;
    assert(probe->context != NULL);
    return utp_context_accept(probe->context) == UTP_STATUS_OK;
}

static bool test_on_new_connection_without_accept(const utp_new_connection_info_t* info, void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(info != NULL);
    ++probe->new_connection_count;
    return true;
}

static void test_on_session_token_ready(utp_connection_t* connection, void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(connection != NULL);
    ++probe->session_token_ready_count;
    probe->session_token_connection = connection;
    assert(utp_connection_export_session_token(connection, probe->session_token, sizeof(probe->session_token),
                                               &probe->session_token_length) == UTP_STATUS_OK);
}

static void test_on_connected(utp_connection_t* connection, void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(connection != NULL);
    ++probe->connected_count;
    probe->connected_connection = connection;
    if (probe->register_session_token_callback) {
        utp_connection_set_on_session_token_ready(connection, test_on_session_token_ready, probe);
    }
}

static void test_on_incoming_stream(utp_connection_t* connection, utp_stream_t* stream, void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(connection != NULL);
    assert(stream != NULL);
    assert(utp_connection_get_stream(connection, utp_stream_id(stream)) == stream);
    ++probe->incoming_stream_count;
    probe->incoming_stream_connection = connection;
    probe->incoming_stream            = stream;
    probe->incoming_stream_id         = utp_stream_id(stream);
}

static void test_on_connection_error(utp_connection_t* connection, const utp_connection_error_info_t* info,
                                     void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(connection != NULL);
    assert(info != NULL);
    assert(info->reason != NULL || info->reason_length == 0u);
    ++probe->connection_error_count;
    probe->last_connection_status            = info->status;
    probe->last_peer_error_code              = info->peer_error_code;
    probe->last_reason_length                = info->reason_length;
    probe->last_peer_initiated               = info->peer_initiated;
    probe->connection_was_connected_on_error = utp_connection_is_connected(connection);
}

static void test_on_connect_error(utp_status_t status, const char* message, const utp_connect_attempt_info_t* attempt,
                                  void* user_data)
{
    public_api_probe_t* probe = user_data;

    assert(message != NULL);
    assert(attempt != NULL);
    ++probe->connect_error_count;
    probe->last_connect_status     = status;
    probe->last_connect_timeout_ms = attempt->timeout_ms;
    probe->last_connect_retries    = attempt->retries;
}

static void test_on_ntrs_registered(utp_context_t* context, utp_status_t status,
                                    const utp_ntrs_register_result_t* result, void* user_data)
{
    ntrs_registration_probe_t* probe = user_data;

    assert(context != NULL);
    assert(result != NULL);
    assert(result->peer_id != NULL);
    ++probe->result_count;
    if (status == UTP_STATUS_OK) ++probe->registered_count;
    probe->last_status      = status;
    probe->last_reason_code = result->reason_code;
    probe->context          = context;
    probe->endpoint         = result->ntrs_endpoint;
    (void)snprintf(probe->peer_id, sizeof(probe->peer_id), "%s", result->peer_id);
}

static void test_on_ntrs_unregistered(utp_context_t* context, void* user_data)
{
    ntrs_registration_probe_t* probe = user_data;

    assert(context != NULL);
    ++probe->unregistered_count;
}

static void pump_event_loop(struct event_base* event_base, int32_t iterations)
{
    int32_t index;

    for (index = 0; index < iterations; ++index) {
        (void)event_base_loop(event_base, EVLOOP_ONCE | EVLOOP_NONBLOCK);
    }
}

static utp_context_connection_slot_t* test_find_connection_slot(utp_context_t* context, uint32_t local_cid)
{
    utp_hash_iter_t  iter;
    utp_hash_node_t* node;

    assert(context != NULL);
    utp_hash_iter_init(&iter);
    while ((node = utp_hash_iter_next(&context->connections, &iter)) != NULL) {
        utp_context_connection_slot_t* slot =
            (utp_context_connection_slot_t*)((uint8_t*)node - offsetof(utp_context_connection_slot_t, node));

        if (slot->connection.local_cid == local_cid) {
            return slot;
        }
    }
    return NULL;
}

static void test_connection_option_snapshot(struct event_base* event_base)
{
    utp_context_options_t          options         = UTP_CONTEXT_OPTIONS_INIT;
    utp_connect_options_t          connect_options = UTP_CONNECT_OPTIONS_INIT;
    utp_context_t*                 context         = NULL;
    utp_context_connection_slot_t* first_slot;
    utp_context_connection_slot_t* second_slot;
    uint32_t                       first_local_cid;

    options.event_base                  = event_base;
    options.peer_id                     = "snapshot";
    options.stream_scheduler_mode       = UTP_STREAM_SCHEDULER_STRICT;
    options.stream_send_buffer_capacity = 64u * 1024u;
    options.stream_writable_space_rate  = 250u;
    options.max_idle_timeout            = 1100u;
    options.keepalive_interval          = 1000u;
    options.stream_terminal_capacity    = 32u;
    assert(utp_context_create(&options, &context) == UTP_STATUS_OK);
    assert(utp_context_bind(context, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);

    connect_options.address        = "127.0.0.1";
    connect_options.target_peer_id = "remote";
    connect_options.port           = 31001u;
    connect_options.timeout_ms     = 5000u;
    assert(utp_context_connect(context, &connect_options) == UTP_STATUS_OK);
    assert(utp_hash_table_count(&context->connections) == 1u);
    {
        utp_hash_iter_t  iter;
        utp_hash_node_t* node;

        utp_hash_iter_init(&iter);
        node = utp_hash_iter_next(&context->connections, &iter);
        assert(node != NULL);
        first_slot = (utp_context_connection_slot_t*)((uint8_t*)node - offsetof(utp_context_connection_slot_t, node));
    }
    first_local_cid = first_slot->connection.local_cid;
    assert(first_local_cid != 0u);
    assert(first_slot->connection.stream_scheduler_mode == UTP_STREAM_SCHEDULER_STRICT);
    assert(first_slot->connection.stream_send_buffer_capacity == 64u * 1024u);
    assert(first_slot->connection.stream_writable_space_rate == 250u);
    assert(first_slot->connection.local_transport_params.max_idle_timeout_ms == 1100u);
    assert(first_slot->connection.keepalive_interval_ms == 1000u);
    assert(first_slot->connection.stream_terminal_capacity == 32u);

    options.stream_scheduler_mode       = UTP_STREAM_SCHEDULER_DRR;
    options.stream_send_buffer_capacity = 128u * 1024u;
    options.stream_writable_space_rate  = 750u;
    options.max_idle_timeout            = 2200u;
    options.keepalive_interval          = 2000u;
    options.stream_terminal_capacity    = 64u;
    connect_options.port                = 31002u;
    assert(utp_context_connect(context, &connect_options) == UTP_STATUS_OK);
    assert(utp_hash_table_count(&context->connections) == 2u);
    second_slot = test_find_connection_slot(context, first_local_cid);
    assert(second_slot == first_slot);
    assert(second_slot->connection.stream_scheduler_mode == UTP_STREAM_SCHEDULER_STRICT);
    assert(second_slot->connection.stream_send_buffer_capacity == 64u * 1024u);
    assert(second_slot->connection.stream_writable_space_rate == 250u);
    assert(second_slot->connection.local_transport_params.max_idle_timeout_ms == 1100u);
    assert(second_slot->connection.keepalive_interval_ms == 1000u);
    assert(second_slot->connection.stream_terminal_capacity == 32u);

    second_slot = NULL;
    {
        utp_hash_iter_t  iter;
        utp_hash_node_t* node;

        utp_hash_iter_init(&iter);
        while ((node = utp_hash_iter_next(&context->connections, &iter)) != NULL) {
            utp_context_connection_slot_t* slot =
                (utp_context_connection_slot_t*)((uint8_t*)node - offsetof(utp_context_connection_slot_t, node));

            if (slot->connection.local_cid != first_local_cid) {
                second_slot = slot;
                break;
            }
        }
    }
    assert(second_slot != NULL);
    assert(second_slot->connection.stream_scheduler_mode == UTP_STREAM_SCHEDULER_DRR);
    assert(second_slot->connection.stream_send_buffer_capacity == 128u * 1024u);
    assert(second_slot->connection.stream_writable_space_rate == 750u);
    assert(second_slot->connection.local_transport_params.max_idle_timeout_ms == 2200u);
    assert(second_slot->connection.keepalive_interval_ms == 2000u);
    assert(second_slot->connection.stream_terminal_capacity == 64u);
    utp_context_destroy(context);
}

static void test_encrypted_connection(struct event_base* event_base, utp_encryption_mode_t encryption,
                                      uint64_t client_context_id, uint64_t server_context_id)
{
    utp_context_options_t client_options         = UTP_CONTEXT_OPTIONS_INIT;
    client_options.peer_id                       = "test";
    utp_context_options_t server_options         = UTP_CONTEXT_OPTIONS_INIT;
    server_options.peer_id                       = "test";
    utp_context_t*        client                 = NULL;
    utp_context_t*        server                 = NULL;
    uint16_t              client_port            = 0u;
    uint16_t              server_port            = 0u;
    public_api_probe_t    client_probe           = {0};
    public_api_probe_t    server_probe           = {0};
    utp_connect_options_t connect_options        = UTP_CONNECT_OPTIONS_INIT;
    const uint8_t         data[]                 = "encrypted stream";
    uint8_t               resumption_state[166u] = {0u};
    uint8_t               received[32]           = {0u};
    uint32_t              stream_id              = UINT32_MAX;
    uint32_t              reset_stream_id        = UINT32_MAX;
    utp_stream_t*         stream;
    size_t                received_length = 0u;

    client_options.event_base                          = event_base;
    client_options.context_id                          = client_context_id;
    client_options.enable_keepalive                    = false;
    client_options.keepalive_interval                  = 120u;
    client_options.keepalive_timeout                   = 0u;
    client_options.keepalive_probes                    = 0u;
    client_options.max_idle_timeout                    = 12000u;
    client_options.ack_every_n_packets                 = 5u;
    client_options.ack_delay_exponent                  = 5u;
    client_options.ack_delay                           = 40u;
    client_options.initial_max_streams_bidi            = 40u;
    client_options.initial_max_streams_uni             = 20u;
    client_options.initial_max_data                    = UINT64_C(1024) * 1024u;
    client_options.initial_max_stream_data_bidi_local  = UINT64_C(192) * 1024u;
    client_options.initial_max_stream_data_bidi_remote = UINT64_C(128) * 1024u;
    client_options.initial_max_stream_data_uni         = UINT64_C(96) * 1024u;
    server_options.event_base                          = event_base;
    server_options.context_id                          = server_context_id;
    server_probe.expected_encryption                   = encryption;
    client_probe.register_session_token_callback       = true;
    assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
    assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
    server_probe.context = server;
    assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, &client_port) == UTP_STATUS_OK);
    assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &server_port) == UTP_STATUS_OK);
    utp_context_set_on_connected(client, test_on_connected, &client_probe);
    utp_context_set_on_connected(server, test_on_connected, &server_probe);
    utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
    utp_context_set_on_connect_error(client, test_on_connect_error, &client_probe);
    utp_context_set_on_connection_error(client, test_on_connection_error, &client_probe);
    utp_context_set_on_connection_error(server, test_on_connection_error, &server_probe);

    connect_options.address        = "127.0.0.1";
    connect_options.target_peer_id = "test";
    connect_options.port           = server_port;
    connect_options.encryption     = encryption;
    assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
    pump_event_loop(event_base, 8);
    assert(server_probe.new_connection_count == 1);
    pump_event_loop(event_base, 16);
    assert(client_probe.connect_error_count == 0);
    assert(client_probe.connected_count == 1);
    assert(server_probe.connected_count == 1);
    assert(client_probe.connected_connection->crypto_ready);
    assert(server_probe.connected_connection->crypto_ready);
    assert(server_probe.connected_connection->send_control.current_packet_number >= 2u);
    assert(client_probe.connected_connection->local_transport_params.max_idle_timeout_ms == 12000u);
    assert(client_probe.connected_connection->local_transport_params.ack_delay_exponent == 5u);
    assert(client_probe.connected_connection->local_transport_params.initial_max_data == UINT64_C(1024) * 1024u);
    assert(client_probe.connected_connection->local_ack_frequency.ack_eliciting_threshold == 5u);
    assert(!client_probe.connected_connection->keepalive_enabled);
    assert(client_probe.connected_connection->keepalive_interval_ms == 120u);
    assert(client_probe.connected_connection->keepalive_timeout_ms == 0u);
    assert(client_probe.connected_connection->keepalive_probes == 0u);
    assert(server_probe.connected_connection->peer_transport_params.max_idle_timeout_ms == 12000u);
    assert(server_probe.connected_connection->peer_transport_params.initial_max_streams_bidi == 40u);
    assert(server_probe.connected_connection->peer_transport_params.initial_max_streams_uni == 20u);
    assert(server_probe.connected_connection->peer_transport_params.initial_max_stream_data_bidi_local ==
           UINT64_C(192) * 1024u);
    assert(server_probe.connected_connection->peer_transport_params.initial_max_stream_data_bidi_remote ==
           UINT64_C(128) * 1024u);
    assert(server_probe.connected_connection->peer_transport_params.initial_max_stream_data_uni ==
           UINT64_C(96) * 1024u);
    assert(server_probe.connected_connection->peer_ack_frequency.ack_eliciting_threshold == 5u);
    assert(server_probe.connected_connection->peer_ack_frequency.max_ack_delay_ms == 40u);
    assert(utp_connection_export_session_token(client_probe.connected_connection, resumption_state,
                                               sizeof(resumption_state), &received_length) == UTP_STATUS_OK);
    assert(received_length == sizeof(resumption_state));
    assert(client_probe.session_token_ready_count == 1);
    assert(client_probe.session_token_connection == client_probe.connected_connection);
    assert(client_probe.session_token_length == received_length);
    assert(memcmp(client_probe.session_token, resumption_state, received_length) == 0);
    utp_connection_set_on_session_token_ready(client_probe.connected_connection, NULL, NULL);
    utp_connection_set_on_session_token_ready(client_probe.connected_connection, test_on_session_token_ready,
                                              &client_probe);
    assert(client_probe.session_token_ready_count == 2);
    utp_connection_set_on_incoming_stream(server_probe.connected_connection, test_on_incoming_stream, &server_probe);
    assert(utp_connection_create_stream(client_probe.connected_connection, UTP_STREAM_TYPE_BIDIRECTIONAL, &stream_id) ==
           UTP_STATUS_OK);
    stream = utp_connection_get_stream(client_probe.connected_connection, stream_id);
    assert(stream != NULL);
    assert(utp_stream_write(stream, data, sizeof(data) - 1u) == UTP_STATUS_OK);
    assert(utp_stream_shutdown(stream, UTP_STREAM_SHUTDOWN_WRITE) == UTP_STATUS_OK);
    pump_event_loop(event_base, 12);
    assert(server_probe.incoming_stream_count == 1);
    assert(server_probe.incoming_stream_connection == server_probe.connected_connection);
    assert(server_probe.incoming_stream_id == stream_id);
    stream = utp_connection_get_stream(server_probe.connected_connection, stream_id);
    assert(stream != NULL);
    assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_OK);
    assert(received_length == sizeof(data) - 1u);
    assert(memcmp(received, data, received_length) == 0);
    assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_CLOSED);
    assert(utp_connection_create_stream(client_probe.connected_connection, UTP_STREAM_TYPE_UNIDIRECTIONAL,
                                        &reset_stream_id) == UTP_STATUS_OK);
    stream = utp_connection_get_stream(client_probe.connected_connection, reset_stream_id);
    assert(stream != NULL);
    assert(utp_stream_reset(stream, 1u) == UTP_STATUS_OK);
    pump_event_loop(event_base, 12);
    assert(server_probe.incoming_stream_count == 2);
    assert(server_probe.incoming_stream_connection == server_probe.connected_connection);
    assert(server_probe.incoming_stream_id == reset_stream_id);
    assert(server_probe.incoming_stream ==
           utp_connection_get_stream(server_probe.connected_connection, reset_stream_id));
    assert(utp_stream_read(server_probe.incoming_stream, received, sizeof(received), &received_length) ==
           UTP_STATUS_CANCELLED);
    utp_context_destroy(client);
    pump_event_loop(event_base, 16);
    assert(server_probe.connection_error_count == 1);
    assert(server_probe.last_connection_status == UTP_STATUS_OK);
    assert(server_probe.last_peer_initiated);
    utp_context_destroy(server);
}

static void test_plaintext_zero_rtt(struct event_base* event_base)
{
    utp_context_options_t server_options       = UTP_CONTEXT_OPTIONS_INIT;
    server_options.peer_id                     = "test";
    utp_context_options_t first_options        = UTP_CONTEXT_OPTIONS_INIT;
    first_options.peer_id                      = "test";
    utp_context_options_t early_options        = UTP_CONTEXT_OPTIONS_INIT;
    early_options.peer_id                      = "test";
    utp_connect_options_t      connect         = UTP_CONNECT_OPTIONS_INIT;
    utp_connect_0rtt_options_t early           = UTP_CONNECT_0RTT_OPTIONS_INIT;
    utp_context_t*             server          = NULL;
    utp_context_t*             first_client    = NULL;
    utp_context_t*             early_client    = NULL;
    utp_context_t*             replay_client   = NULL;
    public_api_probe_t         server_probe    = {0};
    public_api_probe_t         first_probe     = {0};
    public_api_probe_t         early_probe     = {0};
    uint8_t                    token[166u]     = {0u};
    uint8_t                    received[16u]   = {0u};
    const uint8_t              early_data[]    = "early";
    uint16_t                   port            = 0u;
    size_t                     token_length    = 0u;
    size_t                     received_length = 0u;
    utp_stream_t*              stream;

    server_options.event_base                     = event_base;
    server_options.context_id                     = 201u;
    server_options.zero_rtt_replay_cache_capacity = 1u;
    server_options.mtu_min                        = 1400u;
    server_options.mtu_base                       = 1400u;
    server_options.clock_granularity_us           = 23u;
    server_options.bbr_init_cwnd_mss              = 18u;
    first_options.event_base                      = event_base;
    first_options.context_id                      = 202u;
    early_options.event_base                      = event_base;
    early_options.context_id                      = 203u;
    early_options.mtu_min                         = 1400u;
    early_options.mtu_base                        = 1400u;
    early_options.cc_algorithm                    = UTP_CONGESTION_CUBIC;
    early_options.clock_granularity_us            = 29u;
    early_options.cubic_init_cwnd_mss             = 28u;
    server_probe.expected_encryption              = UTP_ENCRYPTION_NONE;
    assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
    assert(utp_context_create(&first_options, &first_client) == UTP_STATUS_OK);
    server_probe.context = server;
    assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &port) == UTP_STATUS_OK);
    assert(utp_context_bind(first_client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
    utp_context_set_on_connected(server, test_on_connected, &server_probe);
    utp_context_set_on_connected(first_client, test_on_connected, &first_probe);
    connect.address        = "127.0.0.1";
    connect.target_peer_id = "test";
    connect.port           = port;
    assert(utp_context_connect(first_client, &connect) == UTP_STATUS_OK);
    pump_event_loop(event_base, 8);
    pump_event_loop(event_base, 20);
    assert(first_probe.connected_connection != NULL);
    assert(utp_connection_export_session_token(first_probe.connected_connection, token, sizeof(token), &token_length) ==
           UTP_STATUS_OK);
    assert(token_length == sizeof(token));

    {
        utp_connect_0rtt_options_t boundary = UTP_CONNECT_0RTT_OPTIONS_INIT;
        utp_context_t*             boundary_client;
        uint8_t*                   boundary_data;
        size_t                     boundary_size;

        assert(utp_context_create(&early_options, &boundary_client) == UTP_STATUS_OK);
        assert(utp_context_bind(boundary_client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
        assert(!boundary_client->nat_result_valid);
        boundary_size = boundary_client->stream_send_buffer_capacity;
        boundary_data = malloc(boundary_size + 1u);
        assert(boundary_data != NULL);
        memset(boundary_data, 0x5a, boundary_size + 1u);
        boundary.address            = "127.0.0.1";
        boundary.target_peer_id     = "test";
        boundary.port               = 9u;
        boundary.session_token      = token;
        boundary.session_token_size = token_length;
        boundary.early_data         = boundary_data;
        boundary.early_data_size    = boundary_size + 1u;
        assert(utp_context_connect_0rtt(boundary_client, &boundary) == UTP_STATUS_OVERFLOW);
        boundary.early_data_size = boundary_size;
        assert(utp_context_connect_0rtt(boundary_client, &boundary) == UTP_STATUS_OK);
        utp_context_destroy(boundary_client);
        free(boundary_data);
    }

    assert(utp_context_create(&early_options, &early_client) == UTP_STATUS_OK);
    assert(utp_context_bind(early_client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    utp_context_set_on_connected(early_client, test_on_connected, &early_probe);
    early.address            = "127.0.0.1";
    early.target_peer_id     = "test";
    early.port               = port;
    early.session_token      = token;
    early.session_token_size = token_length;
    early.early_data         = early_data;
    early.early_data_size    = sizeof(early_data) - 1u;
    early.early_fin          = true;
    assert(utp_context_connect_0rtt(early_client, &early) == UTP_STATUS_OK);
    pump_event_loop(event_base, 24);
    assert(early_probe.connected_connection != NULL);
    stream = utp_connection_get_stream(early_probe.connected_connection, 0u);
    assert(stream != NULL);
    assert(stream->send_buffer_length == 0u);
    assert(early_probe.connected_connection->congestion_algorithm == UTP_CONGESTION_CUBIC);
    assert(early_probe.connected_connection->send_control.pacer.clock_granularity_us == 29u);
    assert(early_probe.connected_connection->cubic_congestion.initial_cwnd == UINT64_C(28) * 1460u);
    assert(server_probe.new_connection_count == 2);
    assert(server_probe.connected_connection->congestion_algorithm == UTP_CONGESTION_BBR);
    assert(server_probe.connected_connection->send_control.pacer.clock_granularity_us == 23u);
    assert(server_probe.connected_connection->bbr_congestion.initial_cwnd == UINT64_C(18) * 1460u);
    stream = utp_connection_get_stream(server_probe.connected_connection, 0u);
    assert(stream != NULL);
    assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_OK);
    assert(received_length == sizeof(early_data) - 1u);
    assert(memcmp(received, early_data, received_length) == 0);
    assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_CLOSED);
    assert(utp_context_create(&early_options, &replay_client) == UTP_STATUS_OK);
    assert(utp_context_bind(replay_client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    assert(utp_context_connect_0rtt(replay_client, &early) == UTP_STATUS_OK);
    pump_event_loop(event_base, 8);
    assert(server_probe.new_connection_count == 2);
    {
        uint8_t replacement_root[32u] = {1u};

        utp_context_set_resumption_key(first_client, replacement_root);
        assert(utp_connection_export_session_token(first_probe.connected_connection, token, sizeof(token),
                                                   &token_length) == UTP_STATUS_CONNECTION_SESSION_TOKEN_UNAVAILABLE);
    }
    utp_context_destroy(replay_client);
    utp_context_destroy(early_client);
    utp_context_destroy(first_client);
    utp_context_destroy(server);
}

static void test_encrypted_zero_rtt(struct event_base* event_base)
{
    utp_context_options_t server_options       = UTP_CONTEXT_OPTIONS_INIT;
    server_options.peer_id                     = "test";
    utp_context_options_t first_options        = UTP_CONTEXT_OPTIONS_INIT;
    first_options.peer_id                      = "test";
    utp_context_options_t early_options        = UTP_CONTEXT_OPTIONS_INIT;
    early_options.peer_id                      = "test";
    utp_connect_options_t      connect         = UTP_CONNECT_OPTIONS_INIT;
    utp_connect_0rtt_options_t early           = UTP_CONNECT_0RTT_OPTIONS_INIT;
    utp_context_t*             server          = NULL;
    utp_context_t*             first_client    = NULL;
    utp_context_t*             early_client    = NULL;
    public_api_probe_t         server_probe    = {0};
    public_api_probe_t         first_probe     = {0};
    public_api_probe_t         early_probe     = {0};
    uint8_t                    token[166u]     = {0u};
    uint8_t                    received[16u]   = {0u};
    const uint8_t              early_data[]    = "early-aead";
    uint16_t                   port            = 0u;
    size_t                     token_length    = 0u;
    size_t                     received_length = 0u;
    utp_stream_t*              stream;

    server_options.event_base        = event_base;
    server_options.context_id        = 211u;
    server_options.mtu_min           = 1500u;
    server_options.mtu_base          = 1500u;
    first_options.event_base         = event_base;
    first_options.context_id         = 212u;
    early_options.event_base         = event_base;
    early_options.context_id         = 213u;
    early_options.mtu_min            = 1500u;
    early_options.mtu_base           = 1500u;
    server_probe.context             = server;
    server_probe.expected_encryption = UTP_ENCRYPTION_AES_GCM_128;
    assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
    assert(utp_context_create(&first_options, &first_client) == UTP_STATUS_OK);
    server_probe.context = server;
    assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &port) == UTP_STATUS_OK);
    assert(utp_context_bind(first_client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
    utp_context_set_on_connected(server, test_on_connected, &server_probe);
    utp_context_set_on_connected(first_client, test_on_connected, &first_probe);
    connect.address        = "127.0.0.1";
    connect.target_peer_id = "test";
    connect.port           = port;
    connect.encryption     = UTP_ENCRYPTION_AES_GCM_128;
    assert(utp_context_connect(first_client, &connect) == UTP_STATUS_OK);
    pump_event_loop(event_base, 32);
    assert(first_probe.connected_connection != NULL);
    assert(utp_connection_export_session_token(first_probe.connected_connection, token, sizeof(token), &token_length) ==
           UTP_STATUS_OK);

    assert(utp_context_create(&early_options, &early_client) == UTP_STATUS_OK);
    assert(utp_context_bind(early_client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    utp_context_set_on_connected(early_client, test_on_connected, &early_probe);
    early.address            = "127.0.0.1";
    early.target_peer_id     = "test";
    early.port               = port;
    early.session_token      = token;
    early.session_token_size = token_length;
    early.early_data         = early_data;
    early.early_data_size    = sizeof(early_data) - 1u;
    early.early_fin          = true;
    assert(utp_context_connect_0rtt(early_client, &early) == UTP_STATUS_OK);
    pump_event_loop(event_base, 32);
    assert(early_probe.connected_connection != NULL);
    assert(early_probe.connected_connection->crypto_ready);
    assert(server_probe.new_connection_count == 2);
    stream = utp_connection_get_stream(server_probe.connected_connection, 0u);
    assert(stream != NULL);
    assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_OK);
    assert(received_length == sizeof(early_data) - 1u);
    assert(memcmp(received, early_data, received_length) == 0);
    utp_context_destroy(early_client);
    utp_context_destroy(first_client);
    utp_context_destroy(server);
}

static void test_congestion_algorithm_selection(struct event_base* event_base)
{
    utp_context_options_t client_options  = UTP_CONTEXT_OPTIONS_INIT;
    client_options.peer_id                = "test";
    utp_context_options_t server_options  = UTP_CONTEXT_OPTIONS_INIT;
    server_options.peer_id                = "test";
    utp_connect_options_t connect_options = UTP_CONNECT_OPTIONS_INIT;
    utp_context_t*        client          = NULL;
    utp_context_t*        server          = NULL;
    uint16_t              server_port     = 0u;
    public_api_probe_t    client_probe    = {0};
    public_api_probe_t    server_probe    = {0};

    client_options.event_base                 = event_base;
    client_options.context_id                 = 601u;
    client_options.cc_algorithm               = UTP_CONGESTION_CUBIC;
    client_options.clock_granularity_us       = 17u;
    client_options.cubic_beta                 = 0.65;
    client_options.cubic_c                    = 0.8;
    client_options.cubic_init_cwnd_mss        = 24u;
    client_options.cubic_min_cwnd_mss         = 6u;
    server_options.event_base                 = event_base;
    server_options.context_id                 = 602u;
    server_options.cc_algorithm               = UTP_CONGESTION_DEFAULT;
    server_options.clock_granularity_us       = 19u;
    server_options.bbr_init_cwnd_mss          = 20u;
    server_options.bbr_min_cwnd_mss           = 7u;
    server_options.bbr_startup_high_gain      = 2.5;
    server_options.bbr_cwnd_gain              = 2.5;
    server_options.bbr_startup_growth_target  = 1.5;
    server_options.bbr_startup_full_bw_rounds = 5u;
    server_options.bbr_probe_rtt_ms           = 75u;
    server_options.bbr_min_rtt_expiry_ms      = 1250u;
    server_options.bbr_pacing_gains[2u]       = 1.5;
    assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
    assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
    server_probe.context = server;
    assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &server_port) == UTP_STATUS_OK);
    utp_context_set_on_connected(client, test_on_connected, &client_probe);
    utp_context_set_on_connected(server, test_on_connected, &server_probe);
    utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
    connect_options.address        = "127.0.0.1";
    connect_options.target_peer_id = "test";
    connect_options.port           = server_port;
    assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
    pump_event_loop(event_base, 16);
    assert(client_probe.connected_connection != NULL);
    assert(server_probe.connected_connection != NULL);
    assert(client_probe.connected_connection->congestion_algorithm == UTP_CONGESTION_CUBIC);
    assert(client_probe.connected_connection->send_control.congestion ==
           utp_cubic_as_congestion(&client_probe.connected_connection->cubic_congestion));
    assert(client_probe.connected_connection->send_control.pacer.clock_granularity_us == 17u);
    assert(client_probe.connected_connection->cubic_congestion.beta == 0.65);
    assert(client_probe.connected_connection->cubic_congestion.cubic_c == 0.8);
    assert(client_probe.connected_connection->cubic_congestion.initial_cwnd == UINT64_C(24) * 1460u);
    assert(client_probe.connected_connection->cubic_congestion.minimum_cwnd == UINT64_C(6) * 1460u);
    assert(server_probe.connected_connection->congestion_algorithm == UTP_CONGESTION_BBR);
    assert(server_probe.connected_connection->send_control.congestion ==
           utp_bbr_as_congestion(&server_probe.connected_connection->bbr_congestion));
    assert(server_probe.connected_connection->send_control.pacer.clock_granularity_us == 19u);
    assert(server_probe.connected_connection->bbr_congestion.initial_cwnd == UINT64_C(20) * 1460u);
    assert(server_probe.connected_connection->bbr_congestion.minimum_cwnd == UINT64_C(7) * 1460u);
    assert(server_probe.connected_connection->bbr_congestion.high_gain == 2.5);
    assert(server_probe.connected_connection->bbr_congestion.configured_cwnd_gain == 2.5);
    assert(server_probe.connected_connection->bbr_congestion.startup_growth_target == 1.5);
    assert(server_probe.connected_connection->bbr_congestion.startup_round_limit == 5u);
    assert(server_probe.connected_connection->bbr_congestion.probe_rtt_time_us == 75000u);
    assert(server_probe.connected_connection->bbr_congestion.min_rtt_expiry_us == UINT64_C(1250000));
    assert(server_probe.connected_connection->bbr_congestion.pacing_gains[2u] == 1.5);
    utp_context_destroy(client);
    utp_context_destroy(server);
}

static void test_ntrs_redirect_connect(struct event_base* event_base, bool forward_first, bool full_candidates,
                                       bool expire_early_punch)
{
    utp_context_options_t     client_options  = UTP_CONTEXT_OPTIONS_INIT;
    utp_context_options_t     server_options  = UTP_CONTEXT_OPTIONS_INIT;
    utp_connect_options_t     connect_options = UTP_CONNECT_OPTIONS_INIT;
    utp_context_t*            client          = NULL;
    utp_context_t*            server          = NULL;
    utp_udp_socket_t          ntrs_socket;
    utp_address_t             requested                                                            = {0};
    utp_address_t             ntrs_local                                                           = {0};
    utp_address_t             client_peer                                                          = {0};
    utp_address_t             public_candidates[UTP_RENDEZVOUS_MAX_CANDIDATES]                     = {{0}};
    utp_address_t             local_candidates[UTP_RENDEZVOUS_MAX_CANDIDATES / 2u]                  = {{0}};
    utp_address_t             source_public_candidates[1]                                          = {{0}};
    uint8_t                   packet[UTP_PACKET_MTU_FLOOR]                                         = {0};
    uint8_t                   response[512u]                                                       = {0};
    uint8_t                   forward_packet[512u]                                                 = {0};
    uint8_t                   response_body[256u]                                                  = {0};
    uint8_t                   ping_body[UTP_RENDEZVOUS_REGISTRATION_TOKEN_SIZE + sizeof(uint64_t)] = {0};
    uint8_t                   forward_body[256u]                                                   = {0};
    size_t                    packet_length                                                        = 0u;
    size_t                    response_length                                                      = 0u;
    size_t                    response_body_length                                                 = 0u;
    size_t                    forward_body_length                                                  = 0u;
    size_t                    forward_packet_length                                                = 0u;
    uint16_t                  server_port                                                          = 0u;
    size_t                    sent_length                                                          = 0u;
    utp_packet_view_t         packet_view;
    utp_frame_rendezvous_t    frame;
    utp_rendezvous_request_t  request;
    utp_rendezvous_redirect_t redirect = {0};
    utp_rendezvous_ping_t     ping     = {0};
    utp_rendezvous_forward_t  forward  = {0};
    utp_packet_header_t       response_header;
    public_api_probe_t        client_probe = {0};
    public_api_probe_t        server_probe = {0};
    utp_internal_error_t      receive_error;
    const struct timeval      retry_delay = {0, 1000};

    client_options.event_base = event_base;
    client_options.context_id = 601u;
    client_options.peer_id    = "node-a";
    server_options.event_base = event_base;
    server_options.context_id = 602u;
    server_options.peer_id    = "node-b";
    assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
    assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
    assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &server_port) == UTP_STATUS_OK);
    assert(server_port != 0u);
    server_probe.context             = server;
    server_probe.expected_encryption = UTP_ENCRYPTION_NONE;
    utp_context_set_on_connected(client, test_on_connected, &client_probe);
    utp_context_set_on_connected(server, test_on_connected, &server_probe);
    utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
    utp_udp_socket_init(&ntrs_socket);
    assert(utp_address_parse(&requested, "127.0.0.1", 0u) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_open(&ntrs_socket, UTP_ADDRESS_FAMILY_IPV4) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_bind(&ntrs_socket, &requested, NULL, &ntrs_local) == UTP_INTERNAL_ERROR_OK);

    server->ntrs_registration.registered = true;
    server->ntrs_registration.endpoint   = ntrs_local;
    for (size_t index = 0u; index < sizeof(ping.registration_token); ++index) {
        ping.registration_token[index] = (uint8_t)(index + 1u);
    }
    memcpy(server->ntrs_registration.registration_token, ping.registration_token,
           sizeof(server->ntrs_registration.registration_token));

    connect_options.address        = "127.0.0.1";
    connect_options.target_peer_id = "node-b";
    connect_options.port           = ntrs_local.port;
    connect_options.encryption     = UTP_ENCRYPTION_NONE;
    assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
    receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
    for (uint8_t attempt = 0u; attempt < 10u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
        receive_error = utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
        if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
            assert(event_base_loopexit(event_base, &retry_delay) == 0);
            assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
        }
    }
    assert(receive_error == UTP_INTERNAL_ERROR_OK);
    assert(test_decode_wire_packet(packet, packet_length));
    assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
    assert(packet_view.header.type == UTP_PACKET_TYPE_INITIAL);
    assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_REQUEST);
    assert(utp_rendezvous_request_decode(&request, frame.payload, frame.payload_length) == UTP_INTERNAL_ERROR_OK);

    public_candidates[0].family     = UTP_ADDRESS_FAMILY_IPV4;
    public_candidates[0].port       = server_port;
    public_candidates[0].address[0] = 127u;
    public_candidates[0].address[3] = 1u;
    if (full_candidates) {
        /* 所有预测地址均不是真实对端，必须依靠携带正确令牌的打洞反馈。 */
        for (size_t index = 0u; index < UTP_RENDEZVOUS_MAX_CANDIDATES / 2u; ++index) {
            public_candidates[index]            = public_candidates[0];
            public_candidates[index].address[3] = (uint8_t)(index + 2u);
            local_candidates[index]              = public_candidates[0];
            local_candidates[index].address[3]  = (uint8_t)(index + 6u);
        }
    }
    memcpy(redirect.attempt_id, request.attempt_id, sizeof(redirect.attempt_id));
    for (size_t index = 0u; index < sizeof(redirect.punch_token); ++index) {
        redirect.punch_token[index] = (uint8_t)(index + 1u);
    }
    redirect.target_plan.local_port             = server_port;
    redirect.target_plan.family                 = UTP_ADDRESS_FAMILY_IPV4;
    redirect.target_plan.public_candidates      = public_candidates;
    redirect.target_plan.public_candidate_count = full_candidates ? UTP_RENDEZVOUS_MAX_CANDIDATES / 2u : 1u;
    if (full_candidates) {
        redirect.target_plan.local_candidates      = local_candidates;
        redirect.target_plan.local_candidate_count = UTP_RENDEZVOUS_MAX_CANDIDATES / 2u;
    }
    assert(utp_rendezvous_redirect_encode(response_body, sizeof(response_body), &redirect, &response_body_length) ==
           UTP_INTERNAL_ERROR_OK);

    source_public_candidates[0]                = client->bound_address;
    forward.source_peer_id                     = (const uint8_t*)"node-a";
    forward.source_peer_id_length              = (uint8_t)strlen((const char*)forward.source_peer_id);
    forward.source_plan.family                 = UTP_ADDRESS_FAMILY_IPV4;
    forward.source_plan.local_port             = client->bound_address.port;
    forward.source_plan.public_candidates      = source_public_candidates;
    forward.source_plan.public_candidate_count = 1u;
    memcpy(forward.attempt_id, request.attempt_id, sizeof(forward.attempt_id));
    memcpy(forward.punch_token, redirect.punch_token, sizeof(forward.punch_token));
    assert(utp_rendezvous_ping_encode(ping_body, sizeof(ping_body), &ping) == UTP_INTERNAL_ERROR_OK);
    assert(utp_rendezvous_forward_encode(forward_body, sizeof(forward_body), &forward, &forward_body_length) ==
           UTP_INTERNAL_ERROR_OK);
    response_header = (utp_packet_header_t){0u,
                                            0u,
                                            UINT64_C(1),
                                            (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + sizeof(ping_body) +
                                                       UTP_FRAME_RENDEZVOUS_HEADER_SIZE + forward_body_length),
                                            UTP_PACKET_TYPE_RENDEZVOUS,
                                            0u};
    assert(utp_proto_encode_header(forward_packet, sizeof(forward_packet), &response_header) == UTP_INTERNAL_ERROR_OK);
    frame = (utp_frame_rendezvous_t){ping_body, (uint16_t)sizeof(ping_body), UTP_RENDEZVOUS_MESSAGE_PING};
    assert(utp_frame_rendezvous_encode(forward_packet + UTP_PACKET_HEADER_SIZE,
                                       sizeof(forward_packet) - UTP_PACKET_HEADER_SIZE,
                                       &frame) == UTP_INTERNAL_ERROR_OK);
    frame = (utp_frame_rendezvous_t){forward_body, (uint16_t)forward_body_length, UTP_RENDEZVOUS_MESSAGE_FORWARD};
    assert(utp_frame_rendezvous_encode(
               forward_packet + UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + sizeof(ping_body),
               sizeof(forward_packet) - UTP_PACKET_HEADER_SIZE - UTP_FRAME_RENDEZVOUS_HEADER_SIZE - sizeof(ping_body),
               &frame) == UTP_INTERNAL_ERROR_OK);
    forward_packet_length = UTP_PACKET_HEADER_SIZE + response_header.payload_length;

    if (forward_first) {
        if (full_candidates) {
            uint8_t noise_token[UTP_RENDEZVOUS_PUNCH_TOKEN_SIZE] = {0};
            uint8_t noise_packet[UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE +
                                 UTP_RENDEZVOUS_PUNCH_TOKEN_SIZE] = {0};
            utp_packet_header_t noise_header = {0u, 0u, UINT64_C(7),
                (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + sizeof(noise_token)), UTP_PACKET_TYPE_RENDEZVOUS, 0u};
            assert(utp_proto_encode_header(noise_packet, sizeof(noise_packet), &noise_header) == UTP_INTERNAL_ERROR_OK);
            for (size_t index = 0u; index < UTP_CONTEXT_EARLY_PUNCH_CACHE_CAPACITY; ++index) {
                noise_token[0] = (uint8_t)(index + 80u);
                frame = (utp_frame_rendezvous_t){noise_token, (uint16_t)sizeof(noise_token), UTP_RENDEZVOUS_MESSAGE_PUNCH};
                assert(utp_frame_rendezvous_encode(noise_packet + UTP_PACKET_HEADER_SIZE,
                    sizeof(noise_packet) - UTP_PACKET_HEADER_SIZE, &frame) == UTP_INTERNAL_ERROR_OK);
                assert(test_send_wire_packet(&ntrs_socket, noise_packet, sizeof(noise_packet), &client_peer,
                                             &sent_length) == UTP_INTERNAL_ERROR_OK);
            }
            pump_event_loop(event_base, 32);
        }
        /* 有效 PUNCH 先于 REDIRECT 到达，地址列表满时仍须命中正确令牌并建连。 */
        assert(test_send_wire_packet(&ntrs_socket, forward_packet, forward_packet_length, &server->bound_address,
                                     &sent_length) == UTP_INTERNAL_ERROR_OK);
        assert(sent_length == forward_packet_length);
        pump_event_loop(event_base, 16);
        if (expire_early_punch) {
            for (size_t index = 0u; index < UTP_CONTEXT_EARLY_PUNCH_CACHE_CAPACITY; ++index) {
                client->early_punch_cache[index].expires_at_us = 0u;
            }
        }
    }

    response_header = (utp_packet_header_t){0u,
                                            0u,
                                            UINT64_C(2),
                                            (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length),
                                            UTP_PACKET_TYPE_RENDEZVOUS,
                                            0u};
    assert(utp_proto_encode_header(response, sizeof(response), &response_header) == UTP_INTERNAL_ERROR_OK);
    frame = (utp_frame_rendezvous_t){response_body, (uint16_t)response_body_length, UTP_RENDEZVOUS_MESSAGE_REDIRECT};
    assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                       &frame) == UTP_INTERNAL_ERROR_OK);
    response_length = UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length;
    assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(sent_length == response_length);
    if (!forward_first) {
        pump_event_loop(event_base, 16);
        assert(test_send_wire_packet(&ntrs_socket, forward_packet, forward_packet_length, &server->bound_address,
                                     &sent_length) == UTP_INTERNAL_ERROR_OK);
        assert(sent_length == forward_packet_length);
    }
    pump_event_loop(event_base, 32);
    assert(client_probe.connected_count == (expire_early_punch ? 0 : 1));
    assert(server_probe.connected_count == (expire_early_punch ? 0 : 1));

    utp_udp_socket_close(&ntrs_socket);
    utp_context_destroy(client);
    utp_context_destroy(server);
}

static void test_ntrs_request_rejected(struct event_base* event_base)
{
    utp_context_options_t     options         = UTP_CONTEXT_OPTIONS_INIT;
    utp_connect_options_t     connect_options = UTP_CONNECT_OPTIONS_INIT;
    utp_context_t*            context         = NULL;
    utp_udp_socket_t          ntrs_socket;
    utp_address_t             requested                                          = {0};
    utp_address_t             ntrs_local                                         = {0};
    utp_address_t             client_peer                                        = {0};
    uint8_t                   packet[UTP_PACKET_MTU_FLOOR]                       = {0};
    uint8_t                   response[UTP_PACKET_MTU_FLOOR]                     = {0};
    uint8_t                   response_body[UTP_RENDEZVOUS_ATTEMPT_ID_SIZE + 4u] = {0};
    size_t                    packet_length                                      = 0u;
    size_t                    response_length                                    = 0u;
    size_t                    response_body_length                               = 0u;
    size_t                    sent_length                                        = 0u;
    utp_packet_view_t         packet_view;
    utp_frame_rendezvous_t    frame;
    utp_rendezvous_request_t  request;
    utp_rendezvous_rejected_t rejected = {0};
    utp_packet_header_t       header;
    public_api_probe_t        probe = {0};
    utp_internal_error_t      receive_error;
    const struct timeval      retry_delay = {0, 1000};

    options.event_base = event_base;
    options.context_id = 603u;
    options.peer_id    = "node-a";
    assert(utp_context_create(&options, &context) == UTP_STATUS_OK);
    assert(utp_context_bind(context, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
    utp_context_set_on_connect_error(context, test_on_connect_error, &probe);
    utp_udp_socket_init(&ntrs_socket);
    assert(utp_address_parse(&requested, "127.0.0.1", 0u) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_open(&ntrs_socket, UTP_ADDRESS_FAMILY_IPV4) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_bind(&ntrs_socket, &requested, NULL, &ntrs_local) == UTP_INTERNAL_ERROR_OK);

    connect_options.address        = "127.0.0.1";
    connect_options.target_peer_id = "node-b";
    connect_options.port           = ntrs_local.port;
    connect_options.encryption     = UTP_ENCRYPTION_NONE;
    assert(utp_context_connect(context, &connect_options) == UTP_STATUS_OK);
    receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
    for (uint8_t attempt = 0u; attempt < 10u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
        receive_error = utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
        if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
            assert(event_base_loopexit(event_base, &retry_delay) == 0);
            assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
        }
    }
    assert(receive_error == UTP_INTERNAL_ERROR_OK);
    assert(test_decode_wire_packet(packet, packet_length));
    assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
    assert(packet_view.header.type == UTP_PACKET_TYPE_INITIAL);
    assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_REQUEST);
    assert(utp_rendezvous_request_decode(&request, frame.payload, frame.payload_length) == UTP_INTERNAL_ERROR_OK);

    memcpy(rejected.reference_id, request.attempt_id, sizeof(rejected.reference_id));
    rejected.rejected_message_type = UTP_RENDEZVOUS_MESSAGE_REQUEST;
    rejected.reference_length      = UTP_RENDEZVOUS_ATTEMPT_ID_SIZE;
    rejected.reason_code           = 2u;
    assert(utp_rendezvous_rejected_encode(response_body, sizeof(response_body), &rejected, &response_body_length) ==
           UTP_INTERNAL_ERROR_OK);
    header = (utp_packet_header_t){0u,
                                   0u,
                                   UINT64_C(1),
                                   (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length),
                                   UTP_PACKET_TYPE_RENDEZVOUS,
                                   0u};
    assert(utp_proto_encode_header(response, sizeof(response), &header) == UTP_INTERNAL_ERROR_OK);
    frame = (utp_frame_rendezvous_t){response_body, (uint16_t)response_body_length, UTP_RENDEZVOUS_MESSAGE_REJECTED};
    assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                       &frame) == UTP_INTERNAL_ERROR_OK);
    response_length = UTP_PACKET_HEADER_SIZE + header.payload_length;
    assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(sent_length == response_length);
    pump_event_loop(event_base, 16);
    assert(probe.connected_count == 0);
    assert(probe.connect_error_count == 1);
    assert(probe.last_connect_status == UTP_STATUS_RENDEZVOUS_REJECTED);

    utp_udp_socket_close(&ntrs_socket);
    utp_context_destroy(context);
}

static void test_ntrs_forward_punch(struct event_base* event_base)
{
    utp_context_options_t    options = UTP_CONTEXT_OPTIONS_INIT;
    utp_context_t*           context = NULL;
    utp_udp_socket_t         ntrs_socket;
    utp_udp_socket_t         source_socket;
    utp_address_t            requested    = {0};
    utp_address_t            ntrs_local   = {0};
    utp_address_t            source_local = {0};
    utp_address_t            received_peer;
    utp_address_t            public_candidates[1] = {{0}};
    utp_rendezvous_ping_t    ping                 = {0};
    utp_rendezvous_forward_t forward              = {0};
    utp_packet_header_t      header;
    utp_packet_view_t        packet_view;
    utp_frame_rendezvous_t   frame;
    utp_rendezvous_pong_t    pong;
    uint8_t                  ping_body[UTP_RENDEZVOUS_REGISTRATION_TOKEN_SIZE + sizeof(uint64_t)];
    uint8_t                  forward_body[256u];
    uint8_t                  packet[512u];
    uint8_t                  received[512u];
    size_t                   ping_length;
    size_t                   forward_length;
    size_t                   packet_length;
    size_t                   received_length;
    size_t                   sent_length;

    options.event_base = event_base;
    options.context_id = 603u;
    options.peer_id    = "node-b";
    assert(utp_context_create(&options, &context) == UTP_STATUS_OK);
    assert(utp_context_bind(context, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);

    assert(utp_address_parse(&requested, "127.0.0.1", 0u) == UTP_INTERNAL_ERROR_OK);
    utp_udp_socket_init(&ntrs_socket);
    utp_udp_socket_init(&source_socket);
    assert(utp_udp_socket_open(&ntrs_socket, UTP_ADDRESS_FAMILY_IPV4) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_open(&source_socket, UTP_ADDRESS_FAMILY_IPV4) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_bind(&ntrs_socket, &requested, NULL, &ntrs_local) == UTP_INTERNAL_ERROR_OK);
    assert(utp_udp_socket_bind(&source_socket, &requested, NULL, &source_local) == UTP_INTERNAL_ERROR_OK);

    context->ntrs_registration.registered = true;
    context->ntrs_registration.endpoint   = ntrs_local;
    for (size_t index = 0u; index < sizeof(ping.registration_token); ++index) {
        ping.registration_token[index] = (uint8_t)(index + 1u);
    }
    memcpy(context->ntrs_registration.registration_token, ping.registration_token,
           sizeof(context->ntrs_registration.registration_token));
    assert(utp_rendezvous_ping_encode(ping_body, sizeof(ping_body), &ping) == UTP_INTERNAL_ERROR_OK);
    ping_length = sizeof(ping_body);

    public_candidates[0]                       = source_local;
    forward.source_peer_id                     = (const uint8_t*)"node-a";
    forward.source_peer_id_length              = (uint8_t)strlen((const char*)forward.source_peer_id);
    forward.source_plan.family                 = UTP_ADDRESS_FAMILY_IPV4;
    forward.source_plan.local_port             = source_local.port;
    forward.source_plan.local_candidates       = &source_local;
    forward.source_plan.local_candidate_count  = 1u;
    forward.source_plan.public_candidates      = public_candidates;
    forward.source_plan.public_candidate_count = 1u;
    for (size_t index = 0u; index < sizeof(forward.attempt_id); ++index) {
        forward.attempt_id[index] = (uint8_t)(index + 1u);
    }
    for (size_t index = 0u; index < sizeof(forward.punch_token); ++index) {
        forward.punch_token[index] = (uint8_t)(index + 17u);
    }
    assert(utp_rendezvous_forward_encode(forward_body, sizeof(forward_body), &forward, &forward_length) ==
           UTP_INTERNAL_ERROR_OK);

    header = (utp_packet_header_t){
        0u,
        0u,
        UINT64_C(17),
        (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + ping_length + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + forward_length),
        UTP_PACKET_TYPE_RENDEZVOUS,
        0u};
    assert(utp_proto_encode_header(packet, sizeof(packet), &header) == UTP_INTERNAL_ERROR_OK);
    frame = (utp_frame_rendezvous_t){ping_body, (uint16_t)ping_length, UTP_RENDEZVOUS_MESSAGE_PING};
    assert(utp_frame_rendezvous_encode(packet + UTP_PACKET_HEADER_SIZE, sizeof(packet) - UTP_PACKET_HEADER_SIZE,
                                       &frame) == UTP_INTERNAL_ERROR_OK);
    frame = (utp_frame_rendezvous_t){forward_body, (uint16_t)forward_length, UTP_RENDEZVOUS_MESSAGE_FORWARD};
    assert(utp_frame_rendezvous_encode(
               packet + UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + ping_length,
               sizeof(packet) - UTP_PACKET_HEADER_SIZE - UTP_FRAME_RENDEZVOUS_HEADER_SIZE - ping_length,
               &frame) == UTP_INTERNAL_ERROR_OK);
    packet_length = UTP_PACKET_HEADER_SIZE + header.payload_length;

    assert(test_send_wire_packet(&ntrs_socket, packet, packet_length, &context->bound_address, &sent_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(sent_length == packet_length);
    pump_event_loop(event_base, 16);
    assert(utp_udp_socket_recv_from(&source_socket, received, sizeof(received), &received_length, &received_peer) ==
           UTP_INTERNAL_ERROR_OK);
    assert(test_decode_wire_packet(received, received_length));
    assert(utp_packet_view_decode(&packet_view, received, received_length) == UTP_INTERNAL_ERROR_OK);
    assert(packet_view.header.type == UTP_PACKET_TYPE_RENDEZVOUS);
    assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_PUNCH);
    assert(frame.payload_length == sizeof(forward.punch_token));
    assert(memcmp(frame.payload, forward.punch_token, sizeof(forward.punch_token)) == 0);
    assert(utp_udp_socket_recv_from(&source_socket, received, sizeof(received), &received_length, &received_peer) ==
           UTP_INTERNAL_ERROR_WOULD_BLOCK);
    assert(utp_udp_socket_recv_from(&ntrs_socket, received, sizeof(received), &received_length, &received_peer) ==
           UTP_INTERNAL_ERROR_OK);
    assert(test_decode_wire_packet(received, received_length));
    assert(utp_packet_view_decode(&packet_view, received, received_length) == UTP_INTERNAL_ERROR_OK);
    assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_PONG);
    assert(utp_rendezvous_pong_decode(&pong, frame.payload, frame.payload_length) == UTP_INTERNAL_ERROR_OK);
    assert(pong.acknowledged_packet_number == header.packet_number);

    assert(test_send_wire_packet(&ntrs_socket, packet, packet_length, &context->bound_address, &sent_length) ==
           UTP_INTERNAL_ERROR_OK);
    pump_event_loop(event_base, 16);
    assert(utp_udp_socket_recv_from(&source_socket, received, sizeof(received), &received_length, &received_peer) ==
           UTP_INTERNAL_ERROR_WOULD_BLOCK);
    assert(utp_udp_socket_recv_from(&ntrs_socket, received, sizeof(received), &received_length, &received_peer) ==
           UTP_INTERNAL_ERROR_OK);
    assert(test_decode_wire_packet(received, received_length));
    assert(utp_packet_view_decode(&packet_view, received, received_length) == UTP_INTERNAL_ERROR_OK);
    assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
           UTP_INTERNAL_ERROR_OK);
    assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_PONG);

    utp_udp_socket_close(&source_socket);
    utp_udp_socket_close(&ntrs_socket);
    utp_context_destroy(context);
}

static void test_wildcard_ipv4_upnp_mapping(struct event_base* event_base)
{
    utp_context_options_t options = UTP_CONTEXT_OPTIONS_INIT;
    utp_context_t* context = NULL;
    utp_ntrs_upnp_mapping_t mapping = {0};

    options.event_base = event_base;
    options.peer_id = "wildcard-upnp-test";
    assert(utp_context_create(&options, &context) == UTP_STATUS_OK);
    assert(utp_context_bind(context, "0.0.0.0", 0u, NULL, NULL) == UTP_STATUS_OK);
    for (uint8_t index = 0u; index < context->local_candidate_count; ++index) {
        const utp_address_t* candidate = &context->local_candidates[index];
        assert(candidate->family == UTP_ADDRESS_FAMILY_IPV4);
        assert(candidate->scope_id == 0u);
        mapping.local_endpoint.family = 4u;
        mapping.local_endpoint.port = candidate->port;
        memcpy(mapping.local_endpoint.address.ipv4, candidate->address, 4u);
        mapping.public_endpoint.family = 4u;
        mapping.public_endpoint.port = 12345u;
        mapping.public_endpoint.address.ipv4[0] = 1u;
        mapping.public_endpoint.address.ipv4[1] = 1u;
        mapping.public_endpoint.address.ipv4[2] = 1u;
        mapping.public_endpoint.address.ipv4[3] = 1u;
        assert(utp_context_set_ntrs_upnp_mappings(context, &mapping, 1u) == UTP_STATUS_OK);
    }
    utp_context_destroy(context);
}

int main(void)
{
    struct event_base*    event_base = event_base_new();
    utp_context_options_t options    = UTP_CONTEXT_OPTIONS_INIT;
    utp_context_t*        context    = NULL;
    char                  oversized_peer_id[UTP_PEER_ID_MAX_LENGTH + 2u];

    assert(event_base != NULL);
    test_wildcard_ipv4_upnp_mapping(event_base);
    assert(options.mtu_probe_retries == 1u);
    assert(options.cc_algorithm == UTP_CONGESTION_DEFAULT);
    assert(options.stream_terminal_capacity == 4096u);
    options.event_base = event_base;
    options.context_id = 7u;
    options.log_sink   = test_log_sink;
    options.log_level  = UTP_LOG_LEVEL_INFO;
    test_log_count     = 0;
    assert(utp_context_create(&options, &context) == UTP_STATUS_INVALID_ARGUMENT);
    options.peer_id = "";
    assert(utp_context_create(&options, &context) == UTP_STATUS_INVALID_ARGUMENT);
    memset(oversized_peer_id, 'x', sizeof(oversized_peer_id) - 1u);
    oversized_peer_id[sizeof(oversized_peer_id) - 1u] = '\0';
    options.peer_id                                   = oversized_peer_id;
    assert(utp_context_create(&options, &context) == UTP_STATUS_INVALID_ARGUMENT);
    options.peer_id                            = "test";
    options.initial_max_stream_data_bidi_local = 0u;
    assert(utp_context_create(&options, &context) == UTP_STATUS_INVALID_ARGUMENT);
    options.initial_max_stream_data_bidi_local  = UINT64_C(512) * 1024u;
    options.initial_max_stream_data_bidi_remote = 0u;
    assert(utp_context_create(&options, &context) == UTP_STATUS_INVALID_ARGUMENT);
    options.initial_max_stream_data_bidi_remote = UINT64_C(512) * 1024u;
    options.initial_max_stream_data_uni         = 0u;
    assert(utp_context_create(&options, &context) == UTP_STATUS_INVALID_ARGUMENT);
    options.initial_max_stream_data_uni = 1u;
    assert(utp_context_create(&options, &context) == UTP_STATUS_OK);
    utp_context_destroy(context);
    context                             = NULL;
    options.initial_max_stream_data_uni = UINT64_C(512) * 1024u;
    test_log_count                      = 0;
    assert(utp_context_create(&options, &context) == UTP_STATUS_OK);
    assert(context != NULL);
    assert(strcmp(context->peer_id, "test") == 0);
    assert(test_log_count == 1);
    assert(test_log_level == UTP_LOG_LEVEL_INFO);
    assert(strstr(test_log_message, "context created") != NULL);
    {
        uint16_t local_port = 0u;

        assert(utp_context_bind(context, "127.0.0.1", 0u, NULL, &local_port) == UTP_STATUS_OK);
        assert(local_port != 0u);
        assert(test_log_count == 2);
        assert(strstr(test_log_message, "udp socket bound") != NULL);
        assert(utp_context_bind(context, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_SOCKET_OPEN);
    }
    utp_context_set_logger(context, NULL, UTP_LOG_LEVEL_SILENCE);
    utp_context_destroy(context);
    assert(test_log_count == 2);
    {
        utp_context_options_t quiet_options = UTP_CONTEXT_OPTIONS_INIT;
        quiet_options.peer_id               = "test";
        utp_context_t* quiet_context        = NULL;

        quiet_options.event_base                     = event_base;
        quiet_options.context_id                     = 71u;
        quiet_options.log_sink                       = test_log_sink;
        quiet_options.log_level                      = UTP_LOG_LEVEL_WARNING;
        quiet_options.zero_rtt_replay_cache_capacity = 8192u;
        test_log_count                               = 0;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_OK);
        assert(quiet_context->zero_rtt_replay_cache_capacity == 8192u);
        assert(quiet_context->zero_rtt_replay.max_entries == 8192u);
        utp_context_destroy(quiet_context);
        assert(test_log_count == 0);
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_OK);
        utp_context_set_logger(quiet_context, test_log_sink, UTP_LOG_LEVEL_INFO);
        utp_context_destroy(quiet_context);
        assert(test_log_count == 1);
        assert(strstr(test_log_message, "context destroy started") != NULL);
        quiet_options.log_level = UTP_LOG_LEVEL_SILENCE;
        test_log_count          = 0;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_OK);
        assert(test_log_count == 0);
        utp_context_destroy(quiet_context);
        assert(test_log_count == 0);
        quiet_options.log_level = (utp_log_level_t)99;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_INVALID_ARGUMENT);
        quiet_options.log_level    = UTP_LOG_LEVEL_INFO;
        quiet_options.cc_algorithm = (utp_congestion_algorithm_t)99;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_INVALID_ARGUMENT);
        quiet_options.cc_algorithm = (utp_congestion_algorithm_t)-1;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_INVALID_ARGUMENT);
        quiet_options.cc_algorithm = UTP_CONGESTION_DEFAULT;
        quiet_options.cubic_beta   = NAN;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_INVALID_ARGUMENT);
        quiet_options.cubic_beta           = 0.7;
        quiet_options.bbr_pacing_gains[0u] = INFINITY;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_INVALID_ARGUMENT);
        quiet_options.bbr_pacing_gains[0u] = 1.25;
        assert(utp_context_create(&quiet_options, &quiet_context) == UTP_STATUS_OK);
        assert(quiet_context->cc_algorithm == UTP_CONGESTION_DEFAULT);
        utp_context_destroy(quiet_context);
    }
    {
        utp_context_options_t many_options     = UTP_CONTEXT_OPTIONS_INIT;
        many_options.peer_id                   = "test";
        utp_connect_options_t connect          = UTP_CONNECT_OPTIONS_INIT;
        utp_context_t*        many_context     = NULL;
        static const uint32_t connection_count = 33u;

        many_options.event_base                     = event_base;
        many_options.context_id                     = 72u;
        many_options.mtu_max                        = 1450u;
        many_options.pending_incoming_limit         = 0u;
        many_options.zero_rtt_replay_cache_capacity = 0u;
        assert(utp_context_create(&many_options, &many_context) == UTP_STATUS_OK);
        assert(many_context->pending_incoming.max_entries == 0u);
        assert(many_context->pending_incoming_by_attempt.max_entries == 0u);
        assert(many_context->zero_rtt_replay.max_entries == 0u);
        assert(many_context->packet_in_pool.buffer_capacity == many_options.mtu_max);
        assert(many_context->packet_in_pool.max_free_capacity == UTP_CONTEXT_PACKET_IN_DEFAULT_MAX_FREE);
        utp_context_destroy(many_context);

        many_options.pending_incoming_limit = 2048u;
        many_options.packet_in_max_free     = 512u;
        assert(utp_context_create(&many_options, &many_context) == UTP_STATUS_OK);
        assert(utp_context_bind(many_context, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
        assert(many_context->connections.max_entries == SIZE_MAX);
        assert(many_context->pending_incoming.max_entries == many_options.pending_incoming_limit);
        assert(many_context->pending_incoming_by_attempt.max_entries == many_options.pending_incoming_limit);
        assert(many_context->packet_in_pool.max_free_capacity == many_options.packet_in_max_free);
        connect.address        = "127.0.0.1";
        connect.target_peer_id = "test";
        for (uint32_t index = 0u; index < connection_count; ++index) {
            connect.port = (uint16_t)(10000u + index);
            assert(utp_context_connect(many_context, &connect) == UTP_STATUS_OK);
        }
        assert(utp_hash_table_count(&many_context->connections) == connection_count);
        utp_context_destroy(many_context);
    }
    {
        utp_context_options_t zero_credit_options = UTP_CONTEXT_OPTIONS_INIT;
        utp_context_t*        zero_credit_context = NULL;

        zero_credit_options.event_base               = event_base;
        zero_credit_options.peer_id                  = "zero-credit";
        zero_credit_options.initial_max_streams_bidi = 0u;
        zero_credit_options.initial_max_streams_uni  = 0u;
        zero_credit_options.initial_max_data         = 0u;
        assert(utp_context_create(&zero_credit_options, &zero_credit_context) == UTP_STATUS_OK);
        assert(zero_credit_context->local_transport_params.initial_max_streams_bidi == 0u);
        assert(zero_credit_context->local_transport_params.initial_max_streams_uni == 0u);
        assert(zero_credit_context->local_transport_params.initial_max_data == 0u);
        utp_context_destroy(zero_credit_context);
    }
#if defined(__APPLE__)
    if (if_nametoindex("lo0") != 0u) {
        utp_context_options_t interface_options = UTP_CONTEXT_OPTIONS_INIT;
        interface_options.peer_id               = "test";
        utp_context_t* interface_context        = NULL;
        uint16_t       interface_port           = 0u;

        interface_options.event_base = event_base;
        interface_options.context_id = 8u;
        assert(utp_context_create(&interface_options, &interface_context) == UTP_STATUS_OK);
        assert(utp_context_bind(interface_context, "127.0.0.1", 0u, "lo0", &interface_port) == UTP_STATUS_OK);
        assert(interface_port != 0u);
        utp_context_destroy(interface_context);
    }
#endif
    {
        utp_context_options_t client_options  = UTP_CONTEXT_OPTIONS_INIT;
        client_options.peer_id                = "direct-client";
        utp_context_options_t server_options  = UTP_CONTEXT_OPTIONS_INIT;
        server_options.peer_id                = "direct-server";
        utp_context_t*        client          = NULL;
        utp_context_t*        server          = NULL;
        uint16_t              client_port     = 0u;
        uint16_t              server_port     = 0u;
        public_api_probe_t    client_probe    = {0};
        public_api_probe_t    server_probe    = {0};
        utp_connect_options_t connect_options = UTP_CONNECT_OPTIONS_INIT;

        client_options.event_base = event_base;
        client_options.context_id = 11u;
        server_options.event_base = event_base;
        server_options.context_id = 22u;
        assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
        assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
        server_probe.context = server;
        assert(utp_context_accept(server) == UTP_STATUS_SOCKET_NOT_BOUND);
        assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, &client_port) == UTP_STATUS_OK);
        assert(utp_context_bind(server, "127.0.0.1", 0u, "", &server_port) == UTP_STATUS_OK);
        assert(client_port != 0u);
        assert(server_port != 0u);
        assert(utp_context_accept(server) == UTP_STATUS_WOULD_BLOCK);
        utp_context_set_on_connected(client, test_on_connected, &client_probe);
        utp_context_set_on_connected(server, test_on_connected, &server_probe);
        utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
        utp_context_set_on_connection_error(client, test_on_connection_error, &client_probe);
        utp_context_set_on_connection_error(server, test_on_connection_error, &server_probe);

        connect_options.address        = "127.0.0.1";
        connect_options.target_peer_id = "";
        connect_options.port           = server_port;
        assert(utp_context_connect(client, &connect_options) == UTP_STATUS_INVALID_ARGUMENT);
        connect_options.target_peer_id = NULL;
        connect_options.port           = server_port;
        connect_options.timeout_ms     = 3000u;
        connect_options.encryption     = UTP_ENCRYPTION_NONE;
        assert(utp_context_connect(client, &connect_options) == UTP_STATUS_INVALID_ARGUMENT);
        connect_options.target_peer_id = "direct-server";
        assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
        assert(utp_hash_table_count(&client->connect_attempts_by_id) == 1u);
        pump_event_loop(event_base, 8);
        assert(server_probe.new_connection_count == 1);
        assert(server_probe.last_local_cid != 0u);
        assert(server_probe.last_peer_cid != 0u);
        pump_event_loop(event_base, 16);
        assert(client_probe.connected_count == 1);
        assert(server_probe.connected_count == 1);
        assert(client_probe.connected_connection != NULL);
        assert(server_probe.connected_connection != NULL);

        {
            const uint8_t data[]      = "api";
            uint8_t       received[8] = {0u};
            uint32_t      stream_id   = UINT32_MAX;
            utp_stream_t* stream;
            size_t        received_length = 0u;

            assert(utp_connection_create_stream(client_probe.connected_connection, UTP_STREAM_TYPE_BIDIRECTIONAL,
                                                &stream_id) == UTP_STATUS_OK);
            stream = utp_connection_get_stream(client_probe.connected_connection, stream_id);
            assert(stream != NULL);
            assert(utp_stream_id(stream) == stream_id);
            assert(utp_stream_write(stream, data, sizeof(data) - 1u) == UTP_STATUS_OK);
            assert(utp_stream_set_priority(stream, UTP_STREAM_PRIORITY_HIGHEST) == UTP_STATUS_OK);
            assert(utp_stream_priority(stream) == UTP_STREAM_PRIORITY_HIGHEST);
            assert(utp_stream_shutdown(stream, UTP_STREAM_SHUTDOWN_WRITE) == UTP_STATUS_OK);
            pump_event_loop(event_base, 8);
            stream = utp_connection_get_stream(server_probe.connected_connection, stream_id);
            assert(stream != NULL);
            assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_OK);
            assert(received_length == sizeof(data) - 1u);
            assert(memcmp(received, data, received_length) == 0);
            assert(utp_stream_read(stream, received, sizeof(received), &received_length) == UTP_STATUS_CLOSED);
            assert(received_length == 0u);
        }
        utp_context_destroy(client);
        client = NULL;
        pump_event_loop(event_base, 16);
        assert(server_probe.connection_error_count == 1);
        assert(server_probe.last_connection_status == UTP_STATUS_OK);
        assert(server_probe.last_peer_error_code == 0u);
        assert(server_probe.last_reason_length == 0u);
        assert(server_probe.last_peer_initiated);
        utp_context_destroy(server);
    }
    test_encrypted_connection(event_base, UTP_ENCRYPTION_AES_GCM_128, 101u, 102u);
    test_encrypted_connection(event_base, UTP_ENCRYPTION_AES_GCM_256, 103u, 104u);
    test_ntrs_redirect_connect(event_base, true, false, false);
    test_ntrs_redirect_connect(event_base, false, false, false);
    test_ntrs_redirect_connect(event_base, false, true, false);
    test_ntrs_redirect_connect(event_base, true, true, false);
    test_ntrs_redirect_connect(event_base, true, true, true);
    test_ntrs_request_rejected(event_base);
    test_ntrs_forward_punch(event_base);
    test_plaintext_zero_rtt(event_base);
    test_encrypted_zero_rtt(event_base);
    test_congestion_algorithm_selection(event_base);
    test_connection_option_snapshot(event_base);
    {
        utp_context_options_t client_options  = UTP_CONTEXT_OPTIONS_INIT;
        client_options.peer_id                = "test";
        utp_context_options_t server_options  = UTP_CONTEXT_OPTIONS_INIT;
        server_options.peer_id                = "test";
        utp_connect_options_t connect_options = UTP_CONNECT_OPTIONS_INIT;
        utp_context_t*        client          = NULL;
        utp_context_t*        server          = NULL;
        public_api_probe_t    server_probe    = {0};
        uint16_t              server_port     = 0u;

        client_options.event_base = event_base;
        client_options.context_id = 301u;
        server_options.event_base = event_base;
        server_options.context_id = 302u;
        assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
        assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
        assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
        assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &server_port) == UTP_STATUS_OK);
        utp_context_set_on_new_connection(server, test_on_new_connection_without_accept, &server_probe);
        connect_options.address        = "127.0.0.1";
        connect_options.target_peer_id = "test";
        connect_options.port           = server_port;
        assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
        pump_event_loop(event_base, 8);
        assert(server_probe.new_connection_count == 1);
        assert(utp_context_accept(server) == UTP_STATUS_WOULD_BLOCK);
        utp_context_destroy(client);
        utp_context_destroy(server);
    }
    {
        utp_context_options_t client_options  = UTP_CONTEXT_OPTIONS_INIT;
        client_options.peer_id                = "test";
        utp_context_options_t server_options  = UTP_CONTEXT_OPTIONS_INIT;
        server_options.peer_id                = "test";
        utp_context_t*        client          = NULL;
        utp_context_t*        server          = NULL;
        uint16_t              client_port     = 0u;
        uint16_t              server_port     = 0u;
        public_api_probe_t    client_probe    = {0};
        public_api_probe_t    server_probe    = {0};
        utp_connect_options_t connect_options = UTP_CONNECT_OPTIONS_INIT;

        client_options.event_base = event_base;
        client_options.context_id = 23u;
        server_options.event_base = event_base;
        server_options.context_id = 24u;
        assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
        assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
        server_probe.context = server;
        assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, &client_port) == UTP_STATUS_OK);
        assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &server_port) == UTP_STATUS_OK);
        utp_context_set_on_connected(client, test_on_connected, &client_probe);
        utp_context_set_on_connected(server, test_on_connected, &server_probe);
        utp_context_set_on_new_connection(server, test_on_new_connection, &server_probe);
        utp_context_set_on_connection_error(server, test_on_connection_error, &server_probe);

        connect_options.address        = "127.0.0.1";
        connect_options.target_peer_id = "test";
        connect_options.port           = server_port;
        assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
        pump_event_loop(event_base, 8);
        pump_event_loop(event_base, 16);
        assert(client_probe.connected_connection != NULL);
        assert(server_probe.connected_connection != NULL);

        {
            const uint8_t      data[]                                               = {'x'};
            uint8_t            payload[UTP_FRAME_STREAM_HEADER_SIZE + sizeof(data)] = {0u};
            uint32_t           stream_id                                            = UINT32_MAX;
            utp_stream_t*      stream;
            utp_frame_stream_t invalid;

            assert(utp_connection_create_stream(server_probe.connected_connection, UTP_STREAM_TYPE_UNIDIRECTIONAL,
                                                &stream_id) == UTP_STATUS_OK);
            stream = utp_connection_get_stream(server_probe.connected_connection, stream_id);
            assert(stream != NULL);
            assert(utp_stream_write(stream, data, sizeof(data)) == UTP_STATUS_OK);
            assert(utp_stream_shutdown(stream, UTP_STREAM_SHUTDOWN_WRITE) == UTP_STATUS_OK);
            pump_event_loop(event_base, 8);
            assert(utp_connection_get_stream(client_probe.connected_connection, stream_id) != NULL);

            invalid.flags       = UTP_STREAM_FLAG_NONE;
            invalid.stream_id   = stream_id;
            invalid.offset      = 0u;
            invalid.data        = data;
            invalid.data_length = (uint16_t)sizeof(data);
            assert(utp_frame_stream_encode(payload, sizeof(payload), &invalid) == UTP_INTERNAL_ERROR_OK);
            assert(utp_connection_queue_packet(client_probe.connected_connection, UTP_PACKET_TYPE_CTRL, payload,
                                               sizeof(payload), false) == UTP_INTERNAL_ERROR_OK);
            assert(utp_context_flush_public_connection(client, client_probe.connected_connection) ==
                   UTP_INTERNAL_ERROR_OK);
        }
        pump_event_loop(event_base, 16);
        assert(server_probe.connection_error_count == 1);
        assert(server_probe.last_connection_status == UTP_STATUS_PROTOCOL);
        assert(server_probe.last_peer_error_code == 0u);
        assert(server_probe.last_reason_length != 0u);
        assert(!server_probe.last_peer_initiated);
        assert(!server_probe.connection_was_connected_on_error);

        utp_context_destroy(client);
        utp_context_destroy(server);
    }
    {
        utp_context_options_t client_options  = UTP_CONTEXT_OPTIONS_INIT;
        client_options.peer_id                = "test";
        utp_context_options_t server_options  = UTP_CONTEXT_OPTIONS_INIT;
        server_options.peer_id                = "test";
        utp_context_t*        client          = NULL;
        utp_context_t*        server          = NULL;
        uint16_t              client_port     = 0u;
        uint16_t              server_port     = 0u;
        public_api_probe_t    client_probe    = {0};
        utp_connect_options_t connect_options = UTP_CONNECT_OPTIONS_INIT;

        client_options.event_base = event_base;
        client_options.context_id = 31u;
        server_options.event_base = event_base;
        server_options.context_id = 32u;
        assert(utp_context_create(&client_options, &client) == UTP_STATUS_OK);
        assert(utp_context_create(&server_options, &server) == UTP_STATUS_OK);
        assert(utp_context_bind(client, "127.0.0.1", 0u, NULL, &client_port) == UTP_STATUS_OK);
        assert(utp_context_bind(server, "127.0.0.1", 0u, NULL, &server_port) == UTP_STATUS_OK);
        assert(client_port != 0u);
        assert(server_port != 0u);
        utp_context_set_on_connect_error(client, test_on_connect_error, &client_probe);

        connect_options.address        = "127.0.0.1";
        connect_options.target_peer_id = "test";
        connect_options.port           = server_port;
        connect_options.timeout_ms     = 1u;
        connect_options.retries        = 1;
        assert(utp_context_connect(client, &connect_options) == UTP_STATUS_OK);
        // 两次 1ms deadline 会与 server 的 UDP 读事件交错；不能依赖 Context 内部扫描耗时凑够轮次。
        for (int32_t retry = 0; retry < 16 && client_probe.connect_error_count == 0; ++retry) {
            assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
        }
        assert(client_probe.connect_error_count == 1);
        assert(client_probe.last_connect_status == UTP_STATUS_TIMEOUT);
        assert(client_probe.last_connect_timeout_ms == 1u);
        assert(client_probe.last_connect_retries == 1);
        utp_context_destroy(server);
        utp_context_destroy(client);
    }
    {
        utp_context_options_t            ntrs_context_options = UTP_CONTEXT_OPTIONS_INIT;
        utp_ntrs_register_options_t      register_options     = UTP_NTRS_REGISTER_OPTIONS_INIT;
        utp_context_t*                   ntrs_context         = NULL;
        ntrs_registration_probe_t        probe                = {0};
        utp_udp_socket_t                 ntrs_socket;
        utp_udp_socket_t                 calibration_socket;
        utp_address_t                    calibration_local;
        utp_address_t                    ntrs_requested;
        utp_address_t                    ntrs_local;
        utp_address_t                    client_peer;
        uint8_t                          packet[512u];
        uint8_t                          response[512u];
        uint8_t                          response_body[128u];
        size_t                           packet_length   = 0u;
        size_t                           response_length = 0u;
        size_t                           response_body_length;
        utp_packet_view_t                packet_view;
        utp_frame_rendezvous_t           frame;
        utp_rendezvous_register_t        registration;
        utp_rendezvous_registered_t      registered = {0};
        utp_address_t                    calibration_address = {0};
        utp_rendezvous_address_update_t  address_update;
        utp_rendezvous_address_updated_t address_updated;
        utp_rendezvous_rejected_t        rejected;
        utp_packet_header_t              response_header;
        utp_ntrs_upnp_mapping_t          upnp_mappings[UTP_NTRS_MAX_UPNP_MAPPINGS] = {0};
        utp_address_t                    observed_address;
        utp_address_t                    refreshed_address;
        size_t                           sent_length = 0u;
        utp_internal_error_t             receive_error;
        const struct timeval             retry_delay = {0, 1000};

        ntrs_context_options.event_base = event_base;
        ntrs_context_options.peer_id    = "ntrs-public-api-test";
        assert(utp_context_create(&ntrs_context_options, &ntrs_context) == UTP_STATUS_OK);
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, NULL, 0u) == UTP_STATUS_SOCKET_NOT_BOUND);
        assert(utp_context_bind(ntrs_context, "127.0.0.1", 0u, NULL, NULL) == UTP_STATUS_OK);
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS + 1u) ==
               UTP_STATUS_INVALID_ARGUMENT);
        for (size_t index = 0u; index < UTP_NTRS_MAX_UPNP_MAPPINGS; ++index) {
            upnp_mappings[index].local_endpoint.family      = UTP_ADDRESS_FAMILY_IPV4;
            upnp_mappings[index].local_endpoint.port        = ntrs_context->bound_address.port;
            upnp_mappings[index].local_endpoint.address.ipv4[0]  = 127u;
            upnp_mappings[index].local_endpoint.address.ipv4[3]  = 1u;
            upnp_mappings[index].public_endpoint.family     = UTP_ADDRESS_FAMILY_IPV4;
            upnp_mappings[index].public_endpoint.port       = (uint16_t)(54000u + index);
            upnp_mappings[index].public_endpoint.address.ipv4[0] = 1u;
            upnp_mappings[index].public_endpoint.address.ipv4[1] = 1u;
            upnp_mappings[index].public_endpoint.address.ipv4[2] = 1u;
            upnp_mappings[index].public_endpoint.address.ipv4[3] = (uint8_t)(10u + index);
        }
        upnp_mappings[0].public_endpoint.port = 0u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.port = UINT16_C(54000);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 10u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 0u;
        upnp_mappings[0].public_endpoint.address.ipv4[2] = 0u;
        upnp_mappings[0].public_endpoint.address.ipv4[3] = 1u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 100u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 64u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 172u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 16u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 192u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 168u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 127u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 0u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 0u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 1u;
        upnp_mappings[0].public_endpoint.address.ipv4[2] = 2u;
        upnp_mappings[0].public_endpoint.address.ipv4[3] = 3u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 169u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 254u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 198u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 18u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 192u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 88u;
        upnp_mappings[0].public_endpoint.address.ipv4[2] = 99u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 198u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 51u;
        upnp_mappings[0].public_endpoint.address.ipv4[2] = 100u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 224u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 0u;
        upnp_mappings[0].public_endpoint.address.ipv4[2] = 0u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_INVALID_ARGUMENT);
        upnp_mappings[0].public_endpoint.address.ipv4[0] = 1u;
        upnp_mappings[0].public_endpoint.address.ipv4[1] = 1u;
        upnp_mappings[0].public_endpoint.address.ipv4[2] = 1u;
        upnp_mappings[0].public_endpoint.address.ipv4[3] = 10u;
        assert(utp_context_set_ntrs_upnp_mappings(ntrs_context, upnp_mappings, UTP_NTRS_MAX_UPNP_MAPPINGS) ==
               UTP_STATUS_OK);
        assert(utp_address_parse(&ntrs_requested, "127.0.0.1", 0u) == UTP_INTERNAL_ERROR_OK);
        utp_udp_socket_init(&ntrs_socket);
        assert(utp_udp_socket_open(&ntrs_socket, UTP_ADDRESS_FAMILY_IPV4) == UTP_INTERNAL_ERROR_OK);
        assert(utp_udp_socket_bind(&ntrs_socket, &ntrs_requested, NULL, &ntrs_local) == UTP_INTERNAL_ERROR_OK);

        register_options.ntrs_address = "127.0.0.1";
        register_options.ntrs_port    = ntrs_local.port;
        register_options.timeout_ms   = 100u;
        register_options.retries      = 0u;
        assert(utp_context_register_ntrs(ntrs_context, &register_options, test_on_ntrs_registered, &probe) ==
               UTP_STATUS_OK);
        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint8_t attempt = 0u; attempt < 10u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            receive_error =
                utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
            if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
                assert(event_base_loopexit(event_base, &retry_delay) == 0);
                assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            }
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(packet_view.header.type == UTP_PACKET_TYPE_RENDEZVOUS);
        assert(packet_view.header.scid == 0u);
        assert(packet_view.header.dcid == 0u);
        assert(packet_view.payload_length != 0u);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_REGISTER);
        assert(utp_rendezvous_register_decode(&registration, frame.payload, frame.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(registration.peer_id_length == strlen(ntrs_context_options.peer_id));
        assert(memcmp(registration.peer_id, ntrs_context_options.peer_id, registration.peer_id_length) == 0);
        assert(registration.registration_token[0] == 0u);
        assert(registration.upnp_public_candidate_count == UTP_NTRS_MAX_UPNP_MAPPINGS);
        assert(registration.upnp_public_candidates[0].port == UINT16_C(54000));
        assert(registration.upnp_public_candidates[2].port == UINT16_C(54002));

        registered.registration_request_id = registration.registration_request_id;
        for (size_t index = 0u; index < sizeof(registered.registration_token); ++index) {
            registered.registration_token[index] = (uint8_t)(index + 1u);
        }
        /* A wildcard calibration address means the NTRS address with a new port. */
        utp_udp_socket_init(&calibration_socket);
        assert(utp_udp_socket_open(&calibration_socket, UTP_ADDRESS_FAMILY_IPV4) == UTP_INTERNAL_ERROR_OK);
        assert(utp_udp_socket_bind(&calibration_socket, &ntrs_requested, NULL, &calibration_local) ==
               UTP_INTERNAL_ERROR_OK);
        calibration_address.family = UTP_ADDRESS_FAMILY_IPV4;
        calibration_address.port = calibration_local.port;
        registered.calibration_id = 1u;
        registered.calibration_endpoint_count = 1u;
        registered.calibration_endpoints = &calibration_address;
        assert(utp_rendezvous_registered_encode(response_body, sizeof(response_body), &registered,
                                                &response_body_length) == UTP_INTERNAL_ERROR_OK);
        response_header = (utp_packet_header_t){0u,
                                                0u,
                                                UINT64_C(7),
                                                (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length),
                                                UTP_PACKET_TYPE_RENDEZVOUS,
                                                0u};
        assert(utp_proto_encode_header(response, sizeof(response), &response_header) == UTP_INTERNAL_ERROR_OK);
        frame =
            (utp_frame_rendezvous_t){response_body, (uint16_t)response_body_length, UTP_RENDEZVOUS_MESSAGE_REGISTERED};
        assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                           &frame) == UTP_INTERNAL_ERROR_OK);
        response_length = UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length;
        assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(sent_length == response_length);
        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint8_t attempt = 0u; attempt < 50u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            assert(event_base_loopexit(event_base, &retry_delay) == 0);
            assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            receive_error = utp_udp_socket_recv_from(&calibration_socket, packet, sizeof(packet), &packet_length,
                                                     &client_peer);
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_PING);
        assert(utp_address_equal(&ntrs_context->ntrs_registration.calibration_endpoints[0], &calibration_local));
        utp_udp_socket_close(&calibration_socket);
        while (probe.registered_count == 0) assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
        registered.calibration_id = 0u;
        registered.calibration_endpoint_count = 0u;
        registered.calibration_endpoints = NULL;
        assert(probe.registered_count == 1);
        assert(probe.context == ntrs_context);
        assert(strcmp(probe.peer_id, ntrs_context_options.peer_id) == 0);
        assert(probe.endpoint.family == 4u);
        assert(probe.endpoint.port == ntrs_local.port);
        assert(memcmp(probe.endpoint.address.ipv4, ntrs_local.address, sizeof(probe.endpoint.address.ipv4)) == 0);

        assert(utp_address_parse(&observed_address, "198.51.100.7", 41000u) == UTP_INTERNAL_ERROR_OK);
        assert(utp_address_parse(&refreshed_address, "198.51.100.8", 41001u) == UTP_INTERNAL_ERROR_OK);
        utp_context_remember_observed_address(ntrs_context, &observed_address);
        assert(utp_context_update_address(ntrs_context) == UTP_STATUS_OK);
        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint8_t attempt = 0u; attempt < 10u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            receive_error =
                utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
            if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
                assert(event_base_loopexit(event_base, &retry_delay) == 0);
                assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            }
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_ADDRESS_UPDATE);
        assert(utp_rendezvous_address_update_decode(&address_update, frame.payload, frame.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(address_update.sample_count == 1u);
        assert(memcmp(address_update.registration_token, registered.registration_token,
                      sizeof(address_update.registration_token)) == 0);
        assert(utp_address_equal(&address_update.samples[0], &observed_address));
        utp_context_remember_observed_address(ntrs_context, &refreshed_address);

        address_updated.update_id = address_update.update_id;
        assert(utp_rendezvous_address_updated_encode(response_body, sizeof(response_body), &address_updated) ==
               UTP_INTERNAL_ERROR_OK);
        response_header = (utp_packet_header_t){0u,
                                                0u,
                                                UINT64_C(8),
                                                (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + sizeof(uint64_t)),
                                                UTP_PACKET_TYPE_RENDEZVOUS,
                                                0u};
        assert(utp_proto_encode_header(response, sizeof(response), &response_header) == UTP_INTERNAL_ERROR_OK);
        frame = (utp_frame_rendezvous_t){response_body, sizeof(uint64_t), UTP_RENDEZVOUS_MESSAGE_ADDRESS_UPDATED};
        assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                           &frame) == UTP_INTERNAL_ERROR_OK);
        response_length = UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + sizeof(uint64_t);
        assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
               UTP_INTERNAL_ERROR_OK);
        pump_event_loop(event_base, 4);
        assert(!ntrs_context->ntrs_address_update.pending);
        assert(ntrs_context->observed_address_count == 1u);
        assert(utp_address_equal(&ntrs_context->observed_addresses[0].endpoint, &refreshed_address));

        utp_context_set_logger(ntrs_context, test_log_sink, UTP_LOG_LEVEL_ERROR);
        ntrs_context->ntrs_registration.keepalive_deadline_us = 1u;
        ntrs_context->ntrs_registration.keepalive_pending = false;
        test_log_count = 0;
        assert(utp_context_unregister_ntrs(ntrs_context, test_on_ntrs_unregistered, &probe) == UTP_STATUS_OK);
        pump_event_loop(event_base, 16);
        assert(test_log_count == 0);
        assert(ntrs_context->ntrs_registration.pending);
        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint8_t attempt = 0u; attempt < 10u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            receive_error =
                utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
            if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
                assert(event_base_loopexit(event_base, &retry_delay) == 0);
                assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            }
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_UNREGISTER);
        {
            utp_rendezvous_unregister_t unregister_message = {0};

            assert(utp_rendezvous_unregister_decode(&unregister_message, frame.payload, frame.payload_length) ==
                   UTP_INTERNAL_ERROR_OK);
            assert(memcmp(unregister_message.registration_token, registered.registration_token,
                          sizeof(unregister_message.registration_token)) == 0);
            assert(utp_rendezvous_unregister_encode(response_body, sizeof(response_body), &unregister_message) ==
                   UTP_INTERNAL_ERROR_OK);
        }
        response_header =
            (utp_packet_header_t){0u,
                                  0u,
                                  UINT64_C(9),
                                  (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + UTP_RENDEZVOUS_REGISTRATION_TOKEN_SIZE),
                                  UTP_PACKET_TYPE_RENDEZVOUS,
                                  0u};
        assert(utp_proto_encode_header(response, sizeof(response), &response_header) == UTP_INTERNAL_ERROR_OK);
        frame = (utp_frame_rendezvous_t){response_body, UTP_RENDEZVOUS_REGISTRATION_TOKEN_SIZE,
                                         UTP_RENDEZVOUS_MESSAGE_UNREGISTERED};
        assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                           &frame) == UTP_INTERNAL_ERROR_OK);
        response_length =
            UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + UTP_RENDEZVOUS_REGISTRATION_TOKEN_SIZE;
        assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
               UTP_INTERNAL_ERROR_OK);
        pump_event_loop(event_base, 4);
        assert(probe.unregistered_count == 1);
        assert(!ntrs_context->ntrs_registration.registered);
        assert(utp_context_update_address(ntrs_context) == UTP_STATUS_RENDEZVOUS_UNAVAILABLE);

        register_options.timeout_ms = 100u;
        register_options.retries    = 0u;
        assert(utp_context_register_ntrs(ntrs_context, &register_options, test_on_ntrs_registered, &probe) ==
               UTP_STATUS_OK);
        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint8_t attempt = 0u; attempt < 10u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            receive_error =
                utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
            if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
                assert(event_base_loopexit(event_base, &retry_delay) == 0);
                assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            }
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(utp_rendezvous_register_decode(&registration, frame.payload, frame.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        memset(&rejected, 0, sizeof(rejected));
        rejected.rejected_message_type = UTP_RENDEZVOUS_MESSAGE_REGISTER;
        rejected.reference_length      = sizeof(registration.registration_request_id);
        rejected.reason_code           = 3u;
        for (size_t index = 0u; index < sizeof(registration.registration_request_id); ++index) {
            rejected.reference_id[index] =
                (uint8_t)(registration.registration_request_id >>
                          ((sizeof(registration.registration_request_id) - index - 1u) * 8u));
        }
        assert(utp_rendezvous_rejected_encode(response_body, sizeof(response_body), &rejected, &response_body_length) ==
               UTP_INTERNAL_ERROR_OK);
        response_header = (utp_packet_header_t){0u,
                                                0u,
                                                UINT64_C(10),
                                                (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length),
                                                UTP_PACKET_TYPE_RENDEZVOUS,
                                                0u};
        assert(utp_proto_encode_header(response, sizeof(response), &response_header) == UTP_INTERNAL_ERROR_OK);
        frame =
            (utp_frame_rendezvous_t){response_body, (uint16_t)response_body_length, UTP_RENDEZVOUS_MESSAGE_REJECTED};
        assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                           &frame) == UTP_INTERNAL_ERROR_OK);
        response_length = UTP_PACKET_HEADER_SIZE + response_header.payload_length;
        assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
               UTP_INTERNAL_ERROR_OK);
        pump_event_loop(event_base, 4);
        assert(probe.result_count == 2);
        assert(probe.last_status == UTP_STATUS_RENDEZVOUS_REJECTED);
        assert(probe.last_reason_code == 3u);

        register_options.timeout_ms = 1u;
        assert(utp_context_register_ntrs(ntrs_context, &register_options, test_on_ntrs_registered, &probe) ==
               UTP_STATUS_OK);
        for (uint8_t attempt = 0u; attempt < 16u && probe.result_count != 3; ++attempt) {
            assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
        }
        assert(probe.result_count == 3);
        assert(probe.last_status == UTP_STATUS_TIMEOUT);
        assert(probe.last_reason_code == 0u);
        while (utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer) ==
               UTP_INTERNAL_ERROR_OK) {
        }

        register_options.timeout_ms            = 100u;
        register_options.keepalive_interval_ms = 20u;
        register_options.keepalive_timeout_ms  = 2u;
        assert(utp_context_register_ntrs(ntrs_context, &register_options, test_on_ntrs_registered, &probe) ==
               UTP_STATUS_OK);
        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint8_t attempt = 0u; attempt < 40u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            receive_error =
                utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
            if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
                assert(event_base_loopexit(event_base, &retry_delay) == 0);
                assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            }
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(utp_rendezvous_register_decode(&registration, frame.payload, frame.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        registered.registration_request_id = registration.registration_request_id;
        for (size_t index = 0u; index < sizeof(registered.registration_token); ++index) {
            registered.registration_token[index] = (uint8_t)(index + 1u);
        }
        assert(utp_rendezvous_registered_encode(response_body, sizeof(response_body), &registered,
                                                &response_body_length) == UTP_INTERNAL_ERROR_OK);
        response_header = (utp_packet_header_t){0u,
                                                0u,
                                                UINT64_C(11),
                                                (uint16_t)(UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length),
                                                UTP_PACKET_TYPE_RENDEZVOUS,
                                                0u};
        assert(utp_proto_encode_header(response, sizeof(response), &response_header) == UTP_INTERNAL_ERROR_OK);
        frame =
            (utp_frame_rendezvous_t){response_body, (uint16_t)response_body_length, UTP_RENDEZVOUS_MESSAGE_REGISTERED};
        assert(utp_frame_rendezvous_encode(response + UTP_PACKET_HEADER_SIZE, sizeof(response) - UTP_PACKET_HEADER_SIZE,
                                           &frame) == UTP_INTERNAL_ERROR_OK);
        response_length = UTP_PACKET_HEADER_SIZE + UTP_FRAME_RENDEZVOUS_HEADER_SIZE + response_body_length;
        assert(test_send_wire_packet(&ntrs_socket, response, response_length, &client_peer, &sent_length) ==
               UTP_INTERNAL_ERROR_OK);
        pump_event_loop(event_base, 4);
        assert(probe.result_count == 4);
        assert(probe.last_status == UTP_STATUS_OK);
        assert(ntrs_context->ntrs_registration.registered);

        receive_error = UTP_INTERNAL_ERROR_WOULD_BLOCK;
        for (uint16_t attempt = 0u; attempt < 100u && receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK; ++attempt) {
            receive_error =
                utp_udp_socket_recv_from(&ntrs_socket, packet, sizeof(packet), &packet_length, &client_peer);
            if (receive_error == UTP_INTERNAL_ERROR_WOULD_BLOCK) {
                assert(event_base_loopexit(event_base, &retry_delay) == 0);
                assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
            }
        }
        assert(receive_error == UTP_INTERNAL_ERROR_OK);
        assert(test_decode_wire_packet(packet, packet_length));
        assert(utp_packet_view_decode(&packet_view, packet, packet_length) == UTP_INTERNAL_ERROR_OK);
        assert(utp_frame_rendezvous_decode(&frame, packet_view.payload, packet_view.payload_length) ==
               UTP_INTERNAL_ERROR_OK);
        assert(frame.message_type == UTP_RENDEZVOUS_MESSAGE_PING);

        for (uint8_t attempt = 0u; attempt < 16u && probe.result_count != 5; ++attempt) {
            assert(event_base_loop(event_base, EVLOOP_ONCE) == 0);
        }
        assert(probe.result_count == 5);
        assert(probe.last_status == UTP_STATUS_TIMEOUT);
        assert(!ntrs_context->ntrs_registration.registered);

        utp_udp_socket_close(&ntrs_socket);
        utp_context_destroy(ntrs_context);
    }
    event_base_free(event_base);
    assert(utp_version() != NULL);
    assert(utp_version()[0] != '\0');
    assert(strcmp(utp_status_string(UTP_STATUS_PROTOCOL), "protocol") == 0);
    assert(strcmp(utp_context_error_string(UTP_CONTEXT_ERROR_SOCKET_ENOBUFS), "socket_enobufs") == 0);
    return 0;
}
