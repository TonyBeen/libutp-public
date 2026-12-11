#include <errno.h>
#include <inttypes.h>
#if !defined(_WIN32)
#include <netdb.h>
#endif
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#elif defined(__linux__)
#include <unistd.h>

#include <sys/syscall.h>
#else
#include <pthread.h>
#endif

#include <algorithm>
#include <map>
#include <string>
#include <utility>

#if !defined(_WIN32)
#include <arpa/inet.h>
#endif
#include <event2/event.h>
#include <event2/util.h>
#include <utp/utp.h>

#include <CLI11.hpp>

static const size_t  kPayloadSize = 16384u;

static unsigned long nat_punch_thread_id(void)
{
#if defined(_WIN32)
    return static_cast<unsigned long>(GetCurrentThreadId());
#elif defined(__linux__)
    return static_cast<unsigned long>(syscall(SYS_gettid));
#else
    return static_cast<unsigned long>(reinterpret_cast<uintptr_t>(pthread_self()));
#endif
}

static void nat_punch_log(const char* source, int line, const char* level, const char* format, ...)
{
    struct timeval timestamp;
    struct tm      local_time = {};
    time_t         seconds;
    char           time_text[32];
    const char*    source_name;
    va_list        arguments;

    seconds = 0;
    if (evutil_gettimeofday(&timestamp, NULL) != 0) {
        timestamp.tv_sec  = 0;
        timestamp.tv_usec = 0;
    }
    seconds = static_cast<time_t>(timestamp.tv_sec);
#if defined(_WIN32)
    if (localtime_s(&local_time, &seconds) != 0) {
#else
    if (localtime_r(&seconds, &local_time) == NULL) {
#endif
        (void)snprintf(time_text, sizeof(time_text), "0000-00-00 00:00:00");
        timestamp.tv_usec = 0L;
    } else if (strftime(time_text, sizeof(time_text), "%Y-%m-%d %H:%M:%S", &local_time) == 0u) {
        (void)snprintf(time_text, sizeof(time_text), "0000-00-00 00:00:00");
        timestamp.tv_usec = 0L;
    }
    source_name = strrchr(source, '/');
#if defined(_WIN32)
    {
        const char* windows_source_name = strrchr(source, '\\');
        if (windows_source_name != NULL && (source_name == NULL || windows_source_name > source_name)) {
            source_name = windows_source_name;
        }
    }
#endif
    source_name = source_name == NULL ? source : source_name + 1;
    fprintf(stdout, "%s.%03u %lu %s nat_punch: ", time_text, (unsigned int)(timestamp.tv_usec / 1000L),
            nat_punch_thread_id(), level);
    va_start(arguments, format);
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
    vfprintf(stdout, format, arguments);
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    va_end(arguments);
    fprintf(stdout, " %s:%d\n", source_name, line);
    fflush(stdout);
}

#define LOG(...) nat_punch_log(__FILE__, __LINE__, "I", __VA_ARGS__)

#if defined(_WIN32)
struct NatPunchWinsock {
    bool initialized;

    NatPunchWinsock() : initialized(false)
    {
        WSADATA data;
        initialized = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }

    ~NatPunchWinsock()
    {
        if (initialized) WSACleanup();
    }
};
#endif

struct NatPunchApp;

struct NatPunchPassiveTransfer {
    NatPunchApp*      app;
    utp_connection_t* connection;
    utp_stream_t*     stream;
    uint64_t          received_bytes;
    uint64_t          expected_bytes;
    char              response[64];
    size_t            response_length;
    char              input_header[64];
    size_t            input_header_length;
    bool              response_pending;
    bool              response_sent;
    bool              input_header_finished;
    bool              input_fin_received;
    bool              failed;
};

struct NatPunchApp {
    event_base*                                          base;
    event*                                               timeout_event;
    event*                                               statistics_event;
    event*                                               signal_int;
    event*                                               signal_term;
    event*                                               unregister_timeout_event;
    event*                                               ntrs_retry_event;
    utp_context_t*                                       context;
    utp_connection_t*                                    connection;
    utp_stream_t*                                        stream;
    utp_ntrs_register_options_t                          register_options;
    utp_connect_options_t                                connect_options;
    const char*                                          peer_id;
    const char*                                          ntrs_address;
    const char*                                          target_peer_id;
    uint16_t                                             ntrs_port;
    uint32_t                                             ntrs_retry_delay_seconds;
    uint64_t                                             send_bytes;
    uint64_t                                             sent_bytes;
    uint64_t                                             received_bytes;
    uint64_t                                             expected_bytes;
    uint64_t                                             start_ms;
    uint64_t                                             statistics_last_ms;
    uint64_t                                             statistics_last_app_bytes;
    uint64_t                                             statistics_last_tx_bytes;
    uint64_t                                             statistics_last_rtx_bytes;
    char                                                 request[64];
    size_t                                               request_length;
    char                                                 response[64];
    size_t                                               response_length;
    char                                                 input_header[64];
    size_t                                               input_header_length;
    uint8_t                                              payload[kPayloadSize];
    size_t                                               payload_offset;
    const char*                                          finish_reason;
    bool                                                 register_requested;
    bool                                                 listen_requested;
    bool                                                 rendezvous_connect;
    bool                                                 initiator;
    bool                                                 verbose;
    bool                                                 verify_pattern;
    bool                                                 random_pattern;
    bool                                                 nat_finished;
    bool                                                 register_started;
    bool                                                 ntrs_registered;
    bool                                                 connect_started;
    bool                                                 connected;
    bool                                                 request_sent;
    bool                                                 write_shutdown;
    bool                                                 response_pending;
    bool                                                 response_sent;
    bool                                                 response_received;
    bool                                                 input_header_finished;
    bool                                                 input_fin_received;
    bool                                                 writing;
    bool                                                 stopping;
    bool                                                 finish_failed;
    bool                                                 finished;
    bool                                                 failed;
    std::map<utp_connection_t*, NatPunchPassiveTransfer> passive_transfers;
};

static void nat_punch_fail(NatPunchApp* app, const char* reason);
static void nat_punch_passive_stream_writable(utp_stream_t* stream, void* user_data);
static void nat_punch_try_write(NatPunchApp* app);
static void nat_punch_passive_incoming_stream(utp_connection_t* connection, utp_stream_t* stream, void* user_data);

static void nat_punch_context_log(utp_log_level_t level, const char* message)
{
    if (level == UTP_LOG_LEVEL_DEBUG) {
        nat_punch_log(__FILE__, __LINE__, "D", "UTP %s", message);
    } else if (level == UTP_LOG_LEVEL_INFO) {
        nat_punch_log(__FILE__, __LINE__, "I", "%s", message);
    } else if (level == UTP_LOG_LEVEL_WARNING) {
        nat_punch_log(__FILE__, __LINE__, "W", "UTP %s", message);
    } else if (level == UTP_LOG_LEVEL_ERROR) {
        nat_punch_log(__FILE__, __LINE__, "E", "UTP %s", message);
    }
}

static const char* nat_punch_nat_name(utp_nat_class_t nat_class)
{
    switch (nat_class) {
    case UTP_NAT_CLASS_OPEN_PUBLIC:
        return "OPEN_PUBLIC";
    case UTP_NAT_CLASS_OPEN_PUBLIC_WITH_FIREWALL:
        return "OPEN_PUBLIC_WITH_FIREWALL";
    case UTP_NAT_CLASS_FULL_CONE:
        return "FULL_CONE";
    case UTP_NAT_CLASS_IP_RESTRICTED:
        return "IP_RESTRICTED";
    case UTP_NAT_CLASS_PORT_RESTRICTED:
        return "PORT_RESTRICTED";
    case UTP_NAT_CLASS_SYMMETRIC:
        return "SYMMETRIC";
    case UTP_NAT_CLASS_SYMMETRIC_MULTI_LINE:
        return "SYMMETRIC_MULTI_LINE";
    case UTP_NAT_CLASS_UDP_BLOCKED:
        return "UDP_BLOCKED";
    default:
        return "UNKNOWN";
    }
}

static const char* nat_punch_encryption_name(utp_encryption_mode_t encryption)
{
    switch (encryption) {
    case UTP_ENCRYPTION_NONE:
        return "none";
    case UTP_ENCRYPTION_AES_GCM_128:
        return "aes128";
    case UTP_ENCRYPTION_AES_GCM_256:
        return "aes256";
    default:
        return "unknown";
    }
}

static const char* nat_punch_endpoint_format(const utp_endpoint_t* endpoint, char output[80])
{
    char address[INET6_ADDRSTRLEN];

    if ((endpoint->family == 4u || endpoint->family == static_cast<uint8_t>(AF_INET)) &&
        inet_ntop(AF_INET, endpoint->address.ipv4, address, sizeof(address)) != NULL) {
        snprintf(output, 80u, "%s:%" PRIu16, address, endpoint->port);
        return output;
    }
    if ((endpoint->family == 6u || endpoint->family == static_cast<uint8_t>(AF_INET6)) &&
        inet_ntop(AF_INET6, endpoint->address.ipv6, address, sizeof(address)) != NULL) {
        if (endpoint->scope_id != 0u)
            snprintf(output, 80u, "[%s%%%" PRIu32 "]:%" PRIu16, address, endpoint->scope_id, endpoint->port);
        else
            snprintf(output, 80u, "[%s]:%" PRIu16, address, endpoint->port);
        return output;
    }
    snprintf(output, 80u, "<none>");
    return output;
}

static bool nat_punch_resolve(const std::string& input, int family, std::string* output)
{
    addrinfo  hints  = {};
    addrinfo* result = NULL;
    char      address[INET6_ADDRSTRLEN];

    if (family == AF_INET6) {
        const size_t scope_offset = input.find('%');

        if (scope_offset != std::string::npos && scope_offset != 0u) {
            const std::string address_part = input.substr(0u, scope_offset);
            in6_addr          numeric_address;

            if (inet_pton(AF_INET6, address_part.c_str(), &numeric_address) == 1 && scope_offset + 1u < input.size()) {
                *output = input;
                return true;
            }
        }
    }

    hints.ai_family   = family;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(input.c_str(), NULL, &hints, &result) != 0) return false;
    for (addrinfo* current = result; current != NULL; current = current->ai_next) {
        const void* source = NULL;
        if (current->ai_family == AF_INET) {
            source = &reinterpret_cast<const sockaddr_in*>(current->ai_addr)->sin_addr;
        } else if (current->ai_family == AF_INET6) {
            source = &reinterpret_cast<const sockaddr_in6*>(current->ai_addr)->sin6_addr;
        }
        if (source != NULL && inet_ntop(current->ai_family, source, address, sizeof(address)) != NULL) {
            *output = address;
            freeaddrinfo(result);
            return true;
        }
    }
    freeaddrinfo(result);
    return false;
}

static uint64_t nat_punch_now_ms()
{
    timeval value;

    if (evutil_gettimeofday(&value, NULL) != 0) return 0u;
    return static_cast<uint64_t>(value.tv_sec) * UINT64_C(1000) + static_cast<uint64_t>(value.tv_usec) / UINT64_C(1000);
}

static bool nat_punch_parse_header(const char* header, const char* prefix, uint64_t* value)
{
    const size_t       prefix_length = strlen(prefix);
    char*              end           = NULL;
    unsigned long long parsed;

    if (strncmp(header, prefix, prefix_length) != 0) return false;
    errno  = 0;
    parsed = strtoull(header + prefix_length, &end, 10);
    if (errno != 0 || end == header + prefix_length || (*end != '\0' && *end != '\n')) return false;
    *value = static_cast<uint64_t>(parsed);
    return true;
}

static void nat_punch_log_connection_statistics(const NatPunchApp* app, const utp_connection_t* connection,
                                                const char* event)
{
    utp_connection_statistic_t statistic;

    if (utp_connection_get_statistic(connection, &statistic) != UTP_STATUS_OK) return;
    const uint64_t retransmission_per_mille = statistic.tx_bytes == 0u || statistic.rtx_bytes > UINT64_MAX / 1000u
                                                  ? 0u
                                                  : statistic.rtx_bytes * 1000u / statistic.tx_bytes;

    LOG("nat_punch peer=%s [%s] pmtu=%" PRIu16 " rtt_ms=%" PRIu64 " pacing_rate_Bps=%" PRIu64 " udp_tx_bytes=%" PRIu64
        " udp_rx_bytes=%" PRIu64 " retransmitted_bytes=%" PRIu64 " retransmitted_per_mille=%" PRIu64
        " original_tx_bytes=%" PRIu64 " retransmitted_wire_bytes=%" PRIu64 " acknowledged_wire_bytes=%" PRIu64
        " inflight_bytes=%" PRIu64 " cwnd_bytes=%" PRIu64 " queued_send_bytes=%" PRIu64 " peer_send_credit=%" PRIu64
        " loss_packets=%" PRIu64 "/%" PRIu64 "/%" PRIu64 " spurious_loss_packets=%" PRIu64 "/%" PRIu64 "/%" PRIu64
        " reorder_depth=%" PRIu64 "/%" PRIu64 "/%" PRIu64 " late_ack_delay_us=%" PRIu64 "/%" PRIu64 "/%" PRIu64
        " recovery_epochs=%" PRIu64 " recovery_cwnd=%" PRIu64 "/%" PRIu64 " recovery_window=%" PRIu64 "/%" PRIu64
        " recovery_pacing_Bps=%" PRIu64 "/%" PRIu64 " limit_events=%" PRIu64 "/%" PRIu64 "/%" PRIu64 "/%" PRIu64
        " limit_reasons=0x%08" PRIx32,
        app->peer_id, event, statistic.pmtu, statistic.rtt / 1000u, statistic.bw_estimate, statistic.tx_bytes,
        statistic.rx_bytes, statistic.rtx_bytes, retransmission_per_mille, statistic.original_transmitted_bytes,
        statistic.retransmitted_wire_bytes, statistic.acknowledged_wire_bytes, statistic.bytes_in_flight,
        statistic.congestion_window, statistic.queued_send_bytes, statistic.peer_send_credit,
        statistic.packet_threshold_loss_packets, statistic.time_threshold_loss_packets,
        statistic.combined_threshold_loss_packets, statistic.spurious_packet_threshold_loss_packets,
        statistic.spurious_time_threshold_loss_packets, statistic.spurious_combined_threshold_loss_packets,
        statistic.reorder_depth_max, statistic.reorder_depth_p50, statistic.reorder_depth_p95,
        statistic.late_ack_delay_max, statistic.late_ack_delay_p50, statistic.late_ack_delay_p95,
        statistic.recovery_epoch_count, statistic.last_loss_cutback_cwnd_before, statistic.last_loss_cutback_cwnd_after,
        statistic.last_loss_cutback_recovery_window_before, statistic.last_loss_cutback_recovery_window_after,
        statistic.last_loss_cutback_pacing_rate_before, statistic.last_loss_cutback_pacing_rate_after,
        statistic.app_limited_events, statistic.flow_control_limited_events, statistic.cwnd_limited_events,
        statistic.pacer_limited_events, statistic.transmission_limit_reasons);
}

static void nat_punch_log_transfer_progress(NatPunchApp* app)
{
    utp_connection_statistic_t statistic;
    const uint64_t             now_ms = nat_punch_now_ms();
    uint64_t                   elapsed_ms;
    uint64_t                   interval_ms;
    uint64_t                   app_delta;
    uint64_t                   tx_delta;
    uint64_t                   rtx_delta;

    if (!app->initiator || !app->connected || app->connection == NULL || app->finished ||
        utp_connection_get_statistic(app->connection, &statistic) != UTP_STATUS_OK) {
        return;
    }
    if (app->statistics_last_ms == 0u) {
        app->statistics_last_ms        = now_ms;
        app->statistics_last_app_bytes = app->sent_bytes;
        app->statistics_last_tx_bytes  = statistic.tx_bytes;
        app->statistics_last_rtx_bytes = statistic.rtx_bytes;
        return;
    }
    interval_ms = now_ms > app->statistics_last_ms ? now_ms - app->statistics_last_ms : 1u;
    elapsed_ms  = now_ms > app->start_ms ? now_ms - app->start_ms : 1u;
    app_delta   = app->sent_bytes - app->statistics_last_app_bytes;
    tx_delta    = statistic.tx_bytes - app->statistics_last_tx_bytes;
    rtx_delta   = statistic.rtx_bytes - app->statistics_last_rtx_bytes;
    LOG("nat_punch peer=%s [TransferProgress] elapsed_ms=%" PRIu64 " application_accepted_bytes=%" PRIu64
        " application_accepted_Bps=%" PRIu64 " average_application_accepted_Bps=%" PRIu64 " udp_tx_Bps=%" PRIu64
        " retransmitted_Bps=%" PRIu64 " retransmitted_bytes=%" PRIu64 " pmtu=%" PRIu16 " original_tx_bytes=%" PRIu64
        " retransmitted_wire_bytes=%" PRIu64 " acknowledged_wire_bytes=%" PRIu64 " rtt_ms=%" PRIu64
        " pacing_rate_Bps=%" PRIu64 " inflight_bytes=%" PRIu64 " cwnd_bytes=%" PRIu64 " queued_send_bytes=%" PRIu64
        " peer_send_credit=%" PRIu64 " loss_packets=%" PRIu64 "/%" PRIu64 "/%" PRIu64 " spurious_loss_packets=%" PRIu64
        "/%" PRIu64 "/%" PRIu64 " recovery_epochs=%" PRIu64 " limit_events=%" PRIu64 "/%" PRIu64 "/%" PRIu64 "/%" PRIu64
        " limit_reasons=0x%08" PRIx32,
        app->peer_id, elapsed_ms, app->sent_bytes, app_delta * UINT64_C(1000) / interval_ms,
        app->sent_bytes * UINT64_C(1000) / elapsed_ms, tx_delta * UINT64_C(1000) / interval_ms,
        rtx_delta * UINT64_C(1000) / interval_ms, statistic.rtx_bytes, statistic.pmtu,
        statistic.original_transmitted_bytes, statistic.retransmitted_wire_bytes, statistic.acknowledged_wire_bytes,
        statistic.rtt / UINT64_C(1000), statistic.bw_estimate, statistic.bytes_in_flight, statistic.congestion_window,
        statistic.queued_send_bytes, statistic.peer_send_credit, statistic.packet_threshold_loss_packets,
        statistic.time_threshold_loss_packets, statistic.combined_threshold_loss_packets,
        statistic.spurious_packet_threshold_loss_packets, statistic.spurious_time_threshold_loss_packets,
        statistic.spurious_combined_threshold_loss_packets, statistic.recovery_epoch_count,
        statistic.app_limited_events, statistic.flow_control_limited_events, statistic.cwnd_limited_events,
        statistic.pacer_limited_events, statistic.transmission_limit_reasons);
    app->statistics_last_ms        = now_ms;
    app->statistics_last_app_bytes = app->sent_bytes;
    app->statistics_last_tx_bytes  = statistic.tx_bytes;
    app->statistics_last_rtx_bytes = statistic.rtx_bytes;
}

static void nat_punch_statistics_event(evutil_socket_t, short, void* user_data)
{
    nat_punch_log_transfer_progress(static_cast<NatPunchApp*>(user_data));
}

static void nat_punch_complete(NatPunchApp* app)
{
    if (app->finished) return;
    app->finished = true;
    app->failed   = app->finish_failed;
    LOG("nat_punch result=%s reason=%s sent_bytes=%" PRIu64 " received_bytes=%" PRIu64 " elapsed_ms=%" PRIu64,
        app->failed ? "FAIL" : "PASS", app->finish_reason, app->sent_bytes, app->received_bytes,
        nat_punch_now_ms() - app->start_ms);
    event_base_loopbreak(app->base);
}

static void nat_punch_unregistered(utp_context_t*, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);

    app->ntrs_registered = false;
    if (app->unregister_timeout_event != NULL) event_del(app->unregister_timeout_event);
    LOG("nat_punch peer=%s <- NTRS=%s:%" PRIu16 " [Unregistered]", app->peer_id, app->ntrs_address, app->ntrs_port);
    nat_punch_complete(app);
}

static void nat_punch_unregister_timeout(evutil_socket_t, short, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);

    LOG("nat_punch peer=%s <- NTRS=%s:%" PRIu16 " [UnregisterFailed] status=timeout reason=unregister_timeout",
        app->peer_id, app->ntrs_address, app->ntrs_port);
    nat_punch_complete(app);
}

static void nat_punch_break(NatPunchApp* app, bool failed, const char* reason)
{
    if (app->finished || app->stopping) return;
    app->stopping      = true;
    app->finish_failed = failed;
    app->finish_reason = reason;
    if (app->timeout_event != NULL) event_del(app->timeout_event);
    if (app->ntrs_retry_event != NULL) event_del(app->ntrs_retry_event);
    if (app->connection != NULL && failed) utp_connection_close(app->connection);
    if (app->ntrs_registered) {
        const timeval      timeout = {3, 0};
        const utp_status_t status  = utp_context_unregister_ntrs(app->context, nat_punch_unregistered, app);

        if (status == UTP_STATUS_OK) {
            LOG("nat_punch peer=%s -> NTRS=%s:%" PRIu16 " [Unregister]", app->peer_id, app->ntrs_address,
                app->ntrs_port);
            event_add(app->unregister_timeout_event, &timeout);
            return;
        }
        LOG("nat_punch peer=%s -> NTRS=%s:%" PRIu16 " [UnregisterFailed] status=%s", app->peer_id, app->ntrs_address,
            app->ntrs_port, utp_status_string(status));
    }
    nat_punch_complete(app);
}

static void nat_punch_fail(NatPunchApp* app, const char* reason) { nat_punch_break(app, true, reason); }

static void nat_punch_finish(NatPunchApp* app, const char* reason) { nat_punch_break(app, false, reason); }

static uint8_t nat_punch_pattern_byte(uint64_t offset, bool random_pattern)
{
    static const uint8_t alphabet[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (!random_pattern) return alphabet[offset % (sizeof(alphabet) - 1u)];
    uint64_t x = offset + UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return static_cast<uint8_t>(x ^ (x >> 31));
}

static void nat_punch_fill(uint8_t* destination, size_t length, size_t* offset, bool random_pattern)
{
    for (size_t index = 0u; index < length; ++index) {
        destination[index] = nat_punch_pattern_byte(*offset, random_pattern);
        ++*offset;
    }
}

static void nat_punch_try_write(NatPunchApp* app)
{
    const uint64_t sent_before = app->sent_bytes;

    if (app->stream == NULL || app->writing || app->finished || !app->initiator) return;
    app->writing = true;
    while (!app->finished) {
        utp_status_t status;

        if (!app->request_sent) {
            status = utp_stream_write(app->stream, app->request, app->request_length);
            if (status == UTP_STATUS_WOULD_BLOCK) break;
            if (status != UTP_STATUS_OK) {
                nat_punch_fail(app, "request_write_failed");
                break;
            }
            app->request_sent = true;
            LOG("nat_punch peer=%s -> Peer [StreamWrite] id=%" PRIu32 " header=\"DATA %" PRIu64 "\\n\"", app->peer_id,
                utp_stream_id(app->stream), app->send_bytes);
            continue;
        }
        if (app->sent_bytes == app->send_bytes) {
            if (!app->write_shutdown) {
                status = utp_stream_shutdown(app->stream, UTP_STREAM_SHUTDOWN_WRITE);
                if (status != UTP_STATUS_OK && status != UTP_STATUS_CLOSED) {
                    nat_punch_fail(app, "write_shutdown_failed");
                    break;
                }
                app->write_shutdown = true;
                LOG("nat_punch peer=%s -> Peer [StreamFin] id=%" PRIu32 " sent=%" PRIu64, app->peer_id,
                    utp_stream_id(app->stream), app->sent_bytes);
            }
            break;
        }
        utp_stream_write_view_t views[2];
        size_t                  view_count = 0u;
        size_t                  writable   = 0u;
        status = utp_stream_acquire_write_views(app->stream, views, 2u, &view_count, &writable);
        if (status == UTP_STATUS_WOULD_BLOCK) break;
        if (status != UTP_STATUS_OK || writable == 0u) {
            nat_punch_fail(app, "write_view_failed");
            break;
        }
        size_t to_write =
            static_cast<size_t>(std::min<uint64_t>(static_cast<uint64_t>(writable), app->send_bytes - app->sent_bytes));
        size_t remaining = to_write;
        for (size_t index = 0u; index < view_count && remaining != 0u; ++index) {
            const size_t part = std::min(views[index].length, remaining);
            nat_punch_fill(views[index].data, part, &app->payload_offset, app->random_pattern);
            remaining -= part;
        }
        status = utp_stream_commit_write_views(app->stream, to_write);
        if (status != UTP_STATUS_OK) {
            nat_punch_fail(app, "write_commit_failed");
            break;
        }
        app->sent_bytes += static_cast<uint64_t>(to_write);
    }
    app->writing = false;
    if (app->verbose && app->sent_bytes != sent_before)
        LOG("nat_punch peer=%s -> Peer [StreamWrite] id=%" PRIu32 " bytes=%" PRIu64 " total=%" PRIu64 "/%" PRIu64,
            app->peer_id, utp_stream_id(app->stream), app->sent_bytes - sent_before, app->sent_bytes, app->send_bytes);
}

static void nat_punch_consume_response(NatPunchApp* app, const uint8_t* data, size_t length)
{
    if (app->response_received) return;
    if (app->response_length + length >= sizeof(app->response)) {
        nat_punch_fail(app, "response_too_long");
        return;
    }
    memcpy(app->response + app->response_length, data, length);
    app->response_length                += length;
    app->response[app->response_length]  = '\0';
    if (app->response_length == 0u || app->response[app->response_length - 1u] != '\n') return;
    uint64_t done_bytes = 0u;
    if (!nat_punch_parse_header(app->response, "DONE ", &done_bytes) || done_bytes != app->send_bytes ||
        app->sent_bytes != app->send_bytes) {
        nat_punch_fail(app, "done_size_mismatch");
        return;
    }
    app->response_received = true;
    LOG("nat_punch peer=%s <- Peer [TransferComplete] id=%" PRIu32 " bytes=%" PRIu64, app->peer_id,
        utp_stream_id(app->stream), done_bytes);
    nat_punch_log_connection_statistics(app, app->connection, "TransferStatistic");
    nat_punch_finish(app, "transfer_complete");
}

static void nat_punch_stream_readable(utp_stream_t* stream, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);

    if (app->stream != stream || app->finished) return;
    for (;;) {
        utp_stream_read_view_t view;
        const utp_status_t     status = utp_stream_acquire_read_view(stream, &view);
        if (status == UTP_STATUS_WOULD_BLOCK) return;
        if (status == UTP_STATUS_CLOSED) return;
        if (status != UTP_STATUS_OK) {
            nat_punch_fail(app, "read_view_failed");
            return;
        }
        if (app->verbose)
            LOG("nat_punch peer=%s <- Peer [StreamRead] id=%" PRIu32 " bytes=%zu offset=%" PRIu64 " fin=%s",
                app->peer_id, utp_stream_id(stream), view.length, view.offset, view.fin ? "true" : "false");
        nat_punch_consume_response(app, view.data, view.length);
        if (app->finished) return;
        if (utp_stream_commit_read_view(stream, view.offset, view.length) != UTP_STATUS_OK) {
            nat_punch_fail(app, "read_commit_failed");
            return;
        }
        if (view.fin) return;
    }
}

static void nat_punch_stream_writable(utp_stream_t* stream, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);

    if (app->stream != stream || app->finished) return;
    nat_punch_try_write(app);
}

static void nat_punch_stream_closed(utp_stream_t* stream, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);

    if (app->stream != stream || app->finished) return;
    LOG("nat_punch peer=%s [StreamClosed] id=%" PRIu32, app->peer_id, utp_stream_id(stream));
    if (!app->response_received) nat_punch_fail(app, "stream_closed_before_response");
}

static void nat_punch_passive_fail(NatPunchPassiveTransfer* transfer, const char* reason)
{
    utp_connection_description_t description;

    if (transfer->failed) return;
    const uint32_t local_cid   = utp_connection_get_description(transfer->connection, &description) == UTP_STATUS_OK
                                     ? description.local_cid
                                     : 0u;
    transfer->failed           = true;
    transfer->response_pending = false;
    LOG("nat_punch peer=%s [TransferFailed] local_cid=%" PRIu32 " reason=%s", transfer->app->peer_id, local_cid,
        reason);
    utp_connection_close(transfer->connection);
}

static void nat_punch_passive_flush_response(NatPunchPassiveTransfer* transfer)
{
    const utp_status_t status = utp_stream_write(transfer->stream, transfer->response, transfer->response_length);

    if (status == UTP_STATUS_WOULD_BLOCK) {
        utp_stream_set_on_writable(transfer->stream, nat_punch_passive_stream_writable, transfer);
        return;
    }
    if (status != UTP_STATUS_OK) {
        nat_punch_passive_fail(transfer, "response_write_failed");
        return;
    }
    transfer->response_pending = false;
    transfer->response_sent    = true;
    utp_stream_set_on_writable(transfer->stream, NULL, NULL);
    LOG("nat_punch peer=%s -> Peer [StreamWrite] id=%" PRIu32 " response=\"DONE %" PRIu64 "\\n\"",
        transfer->app->peer_id, utp_stream_id(transfer->stream), transfer->received_bytes);
    const utp_status_t shutdown_status = utp_stream_shutdown(transfer->stream, UTP_STREAM_SHUTDOWN_WRITE);
    if (shutdown_status != UTP_STATUS_OK && shutdown_status != UTP_STATUS_CLOSED) {
        nat_punch_passive_fail(transfer, "response_shutdown_failed");
    }
}

static void nat_punch_passive_finish_input(NatPunchPassiveTransfer* transfer)
{
    const int count =
        snprintf(transfer->response, sizeof(transfer->response), "DONE %" PRIu64 "\n", transfer->received_bytes);

    if (!transfer->input_header_finished || !transfer->input_fin_received || transfer->response_pending ||
        transfer->response_sent) {
        return;
    }
    if (transfer->received_bytes != transfer->expected_bytes) {
        nat_punch_passive_fail(transfer, "received_size_mismatch");
        return;
    }
    if (count <= 0 || static_cast<size_t>(count) >= sizeof(transfer->response)) {
        nat_punch_passive_fail(transfer, "response_format_failed");
        return;
    }
    transfer->response_length  = static_cast<size_t>(count);
    transfer->response_pending = true;
    if (transfer->app->verify_pattern)
        LOG("nat_punch peer=%s [PayloadVerified] bytes=%" PRIu64, transfer->app->peer_id, transfer->received_bytes);
    LOG("nat_punch peer=%s [PayloadReceived] id=%" PRIu32 " bytes=%" PRIu64 "/%" PRIu64, transfer->app->peer_id,
        utp_stream_id(transfer->stream), transfer->received_bytes, transfer->expected_bytes);
    nat_punch_passive_flush_response(transfer);
}

static bool nat_punch_passive_consume_input(NatPunchPassiveTransfer* transfer, const uint8_t* data, size_t length)
{
    size_t offset = 0u;

    while (offset < length) {
        if (!transfer->input_header_finished) {
            const uint8_t byte = data[offset++];

            if (byte == static_cast<uint8_t>('\n')) {
                uint64_t expected = 0u;

                transfer->input_header[transfer->input_header_length] = '\0';
                if (transfer->input_header_length == 0u ||
                    !nat_punch_parse_header(transfer->input_header, "DATA ", &expected)) {
                    nat_punch_passive_fail(transfer, "bad_data_header");
                    return false;
                }
                transfer->expected_bytes        = expected;
                transfer->input_header_finished = true;
                LOG("nat_punch peer=%s <- Peer [DataHeader] id=%" PRIu32 " expected_bytes=%" PRIu64,
                    transfer->app->peer_id, utp_stream_id(transfer->stream), transfer->expected_bytes);
                continue;
            }
            if (transfer->input_header_length + 1u >= sizeof(transfer->input_header)) {
                nat_punch_passive_fail(transfer, "data_header_too_long");
                return false;
            }
            transfer->input_header[transfer->input_header_length++] = static_cast<char>(byte);
            continue;
        }
        if (transfer->received_bytes > transfer->expected_bytes ||
            static_cast<uint64_t>(length - offset) > transfer->expected_bytes - transfer->received_bytes) {
            nat_punch_passive_fail(transfer, "received_payload_overflow");
            return false;
        }
        if (transfer->app->verify_pattern) {
            for (size_t i = offset; i < length; ++i) {
                const uint64_t position = transfer->received_bytes + static_cast<uint64_t>(i - offset);
                const uint8_t expected = nat_punch_pattern_byte(position, transfer->app->random_pattern);
                if (data[i] != expected) {
                    LOG("nat_punch peer=%s [PayloadMismatch] offset=%" PRIu64 " actual=%02x expected=%02x",
                        transfer->app->peer_id, position, static_cast<unsigned>(data[i]), static_cast<unsigned>(expected));
                    nat_punch_passive_fail(transfer, "payload_mismatch");
                    return false;
                }
            }
        }
        transfer->received_bytes += static_cast<uint64_t>(length - offset);
        offset                    = length;
    }
    return true;
}

static void nat_punch_passive_stream_readable(utp_stream_t* stream, void* user_data)
{
    NatPunchPassiveTransfer* transfer = static_cast<NatPunchPassiveTransfer*>(user_data);

    if (transfer->stream != stream || transfer->failed) return;
    for (;;) {
        utp_stream_read_view_t view;
        const utp_status_t     status = utp_stream_acquire_read_view(stream, &view);

        if (status == UTP_STATUS_WOULD_BLOCK) return;
        if (status == UTP_STATUS_CLOSED) {
            transfer->input_fin_received = true;
            LOG("nat_punch peer=%s <- Peer [StreamFin] id=%" PRIu32, transfer->app->peer_id, utp_stream_id(stream));
            nat_punch_passive_finish_input(transfer);
            return;
        }
        if (status != UTP_STATUS_OK) {
            nat_punch_passive_fail(transfer, "read_view_failed");
            return;
        }
        if (transfer->app->verbose)
            LOG("nat_punch peer=%s <- Peer [StreamRead] id=%" PRIu32 " bytes=%zu offset=%" PRIu64 " fin=%s",
                transfer->app->peer_id, utp_stream_id(stream), view.length, view.offset, view.fin ? "true" : "false");
        if (!nat_punch_passive_consume_input(transfer, view.data, view.length)) return;
        if (utp_stream_commit_read_view(stream, view.offset, view.length) != UTP_STATUS_OK) {
            nat_punch_passive_fail(transfer, "read_commit_failed");
            return;
        }
        if (view.fin) {
            transfer->input_fin_received = true;
            LOG("nat_punch peer=%s <- Peer [StreamFin] id=%" PRIu32, transfer->app->peer_id, utp_stream_id(stream));
            nat_punch_passive_finish_input(transfer);
            return;
        }
    }
}

static void nat_punch_passive_stream_writable(utp_stream_t* stream, void* user_data)
{
    NatPunchPassiveTransfer* transfer = static_cast<NatPunchPassiveTransfer*>(user_data);

    if (transfer->stream == stream && !transfer->failed && transfer->response_pending)
        nat_punch_passive_flush_response(transfer);
}

static void nat_punch_passive_stream_closed(utp_stream_t* stream, void* user_data)
{
    NatPunchPassiveTransfer* transfer = static_cast<NatPunchPassiveTransfer*>(user_data);

    if (transfer->stream != stream) return;
    LOG("nat_punch peer=%s [StreamClosed] id=%" PRIu32, transfer->app->peer_id, utp_stream_id(stream));
    if (transfer->response_pending) nat_punch_passive_fail(transfer, "stream_closed_before_response");
}

static void nat_punch_connected(utp_connection_t* connection, void* user_data)
{
    NatPunchApp*                 app       = static_cast<NatPunchApp*>(user_data);
    uint32_t                     stream_id = 0u;
    utp_connection_description_t description;

    if (app->initiator) {
        app->connection = connection;
        app->connected  = true;
        if (app->statistics_event != NULL) {
            const timeval interval = {5, 0};

            (void)event_add(app->statistics_event, &interval);
        }
    }
    if (utp_connection_get_description(connection, &description) == UTP_STATUS_OK) {
        LOG("nat_punch peer=%s [Connected] role=%s remote=%s:%" PRIu16 " local_cid=%" PRIu32 " peer_cid=%" PRIu32,
            app->peer_id, app->initiator ? "active" : "passive", description.remote_host, description.remote_port,
            description.local_cid, description.peer_cid);
    } else {
        LOG("nat_punch peer=%s [Connected] role=%s", app->peer_id, app->initiator ? "active" : "passive");
    }
    if (!app->initiator) {
        NatPunchPassiveTransfer                                                               transfer = {};
        const std::pair<std::map<utp_connection_t*, NatPunchPassiveTransfer>::iterator, bool> inserted =
            app->passive_transfers.insert(std::make_pair(connection, transfer));

        if (!inserted.second) {
            LOG("nat_punch peer=%s [ConnectionRejected] reason=duplicate_connection", app->peer_id);
            utp_connection_close(connection);
            return;
        }
        inserted.first->second.app        = app;
        inserted.first->second.connection = connection;
        utp_connection_set_on_incoming_stream(connection, nat_punch_passive_incoming_stream, &inserted.first->second);
        return;
    }
    if (utp_connection_create_stream(connection, UTP_STREAM_TYPE_BIDIRECTIONAL, &stream_id) != UTP_STATUS_OK) {
        nat_punch_fail(app, "create_stream_failed");
        return;
    }
    app->stream = utp_connection_get_stream(connection, stream_id);
    if (app->stream == NULL) {
        nat_punch_fail(app, "get_stream_failed");
        return;
    }
    LOG("nat_punch peer=%s [StreamCreated] id=%" PRIu32, app->peer_id, stream_id);
    utp_stream_set_on_readable(app->stream, nat_punch_stream_readable, app);
    utp_stream_set_on_writable(app->stream, nat_punch_stream_writable, app);
    utp_stream_set_on_closed(app->stream, nat_punch_stream_closed, app);
    nat_punch_try_write(app);
}

static void nat_punch_passive_incoming_stream(utp_connection_t* connection, utp_stream_t* stream, void* user_data)
{
    NatPunchPassiveTransfer* transfer = static_cast<NatPunchPassiveTransfer*>(user_data);

    if (transfer->connection != connection || transfer->stream != NULL) {
        LOG("nat_punch peer=%s <- Peer [IncomingStreamRejected] id=%" PRIu32 " reason=single_transfer_only",
            transfer->app->peer_id, utp_stream_id(stream));
        utp_stream_shutdown(stream, UTP_STREAM_SHUTDOWN_BOTH);
        return;
    }
    transfer->stream = stream;
    utp_stream_set_on_readable(stream, nat_punch_passive_stream_readable, transfer);
    utp_stream_set_on_closed(stream, nat_punch_passive_stream_closed, transfer);
    LOG("nat_punch peer=%s <- Peer [IncomingStream] id=%" PRIu32, transfer->app->peer_id, utp_stream_id(stream));
}

static bool nat_punch_new_connection(const utp_new_connection_info_t* info, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);
    char         remote[80];

    LOG("nat_punch peer=%s <- Peer=%s [NewConnection] local_cid=%" PRIu32 " peer_cid=%" PRIu32 " encryption=%s",
        app->peer_id, nat_punch_endpoint_format(&info->remote, remote), info->local_cid, info->peer_cid,
        nat_punch_encryption_name(info->encryption));
    if (utp_context_accept(app->context) != UTP_STATUS_OK) {
        LOG("nat_punch peer=%s [ConnectionRejected] reason=accept_failed", app->peer_id);
        return false;
    }
    LOG("nat_punch peer=%s [ConnectionAccepted]", app->peer_id);
    return true;
}

static void nat_punch_connection_error(utp_connection_t* connection, const utp_connection_error_info_t* info,
                                       void* user_data)
{
    NatPunchApp*                 app = static_cast<NatPunchApp*>(user_data);
    utp_connection_description_t description;
    const char*                  remote      = "<unknown>";
    uint16_t                     remote_port = 0u;

    if (utp_connection_get_description(connection, &description) == UTP_STATUS_OK) {
        remote      = description.remote_host;
        remote_port = description.remote_port;
    }
    if (info != NULL) {
        LOG("nat_punch peer=%s <- Peer=%s:%" PRIu16 " [ConnectionError] status=%s peer_error=%" PRIu16
            " peer_initiated=%s reason=%.*s",
            app->peer_id, remote, remote_port, utp_status_string(info->status), info->peer_error_code,
            info->peer_initiated ? "true" : "false", static_cast<int>(info->reason_length),
            info->reason == NULL ? "" : reinterpret_cast<const char*>(info->reason));
    } else {
        LOG("nat_punch peer=%s [ConnectionError] status=unknown", app->peer_id);
    }

    if (!app->initiator) {
        app->passive_transfers.erase(connection);
        return;
    }
    nat_punch_log_connection_statistics(app, connection, "ConnectionStatistic");
    app->connection = NULL;
    app->stream = NULL;
    if (app->statistics_event != NULL) event_del(app->statistics_event);
    if (!app->finished && !app->stopping && !app->response_received) {
        nat_punch_fail(app, info == NULL ? "connection_error" :
                       info->status == UTP_STATUS_OK ? "connection_closed_before_response" : utp_status_string(info->status));
    }
}

static const char* nat_punch_rejection_reason(uint16_t reason_code)
{
    switch (reason_code) {
    case 2u:
        return "peer_not_found";
    case 3u:
        return "peer_id_exists";
    case 4u:
        return "token_invalid";
    default:
        return "unknown";
    }
}

static void nat_punch_register_result(utp_context_t*, utp_status_t, const utp_ntrs_register_result_t*, void*);

static void nat_punch_schedule_ntrs_retry(NatPunchApp* app)
{
    if (app->stopping || app->finished) return;
    const uint32_t delay = app->ntrs_retry_delay_seconds == 0u ? 1u : app->ntrs_retry_delay_seconds;
    const timeval retry_delay = {static_cast<decltype(timeval{}.tv_sec)>(delay), 0};
    if (evtimer_add(app->ntrs_retry_event, &retry_delay) != 0) {
        nat_punch_fail(app, "ntrs_retry_schedule_failed");
        return;
    }
    LOG("nat_punch peer=%s [NtrsRetryScheduled] delay_seconds=%" PRIu32, app->peer_id, delay);
    app->ntrs_retry_delay_seconds = delay >= 30u ? 60u : delay * 2u;
}

static void nat_punch_ntrs_retry(evutil_socket_t, short, void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);
    if (app->stopping || app->finished || app->ntrs_registered) return;
    LOG("nat_punch peer=%s -> NTRS=%s:%" PRIu16 " [Reregister]", app->peer_id, app->ntrs_address, app->ntrs_port);
    const utp_status_t status = utp_context_register_ntrs(app->context, &app->register_options,
                                                          nat_punch_register_result, app);
    if (status != UTP_STATUS_OK) {
        LOG("nat_punch peer=%s [ReregisterStartFailed] status=%s", app->peer_id, utp_status_string(status));
        nat_punch_schedule_ntrs_retry(app);
    }
}

static void nat_punch_register_result(utp_context_t*, utp_status_t status, const utp_ntrs_register_result_t* result,
                                      void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);
    char         endpoint[80];

    if (app->stopping || app->finished) return;
    if (status == UTP_STATUS_OK) {
        app->ntrs_registered = true;
        app->ntrs_retry_delay_seconds = 1u;
        event_del(app->ntrs_retry_event);
        LOG("nat_punch peer=%s <- NTRS=%s [Registered]", app->peer_id,
            nat_punch_endpoint_format(&result->ntrs_endpoint, endpoint));
        return;
    }
    if (app->ntrs_registered && status == UTP_STATUS_TIMEOUT) {
        app->ntrs_registered = false;
        LOG("nat_punch peer=%s <- NTRS=%s [RegistrationLost] status=%s reason=keepalive_timeout", app->peer_id,
            nat_punch_endpoint_format(&result->ntrs_endpoint, endpoint), utp_status_string(status));
        nat_punch_schedule_ntrs_retry(app);
        return;
    }
    if (status == UTP_STATUS_RENDEZVOUS_REJECTED) {
        LOG("nat_punch peer=%s <- NTRS=%s [RegisterFailed] status=rejected reason=%s code=%" PRIu16, app->peer_id,
            nat_punch_endpoint_format(&result->ntrs_endpoint, endpoint),
            nat_punch_rejection_reason(result->reason_code), result->reason_code);
        nat_punch_schedule_ntrs_retry(app);
        return;
    }
    LOG("nat_punch peer=%s <- NTRS=%s [RegisterFailed] status=%s reason=register_timeout", app->peer_id,
        nat_punch_endpoint_format(&result->ntrs_endpoint, endpoint), utp_status_string(status));
    nat_punch_schedule_ntrs_retry(app);
}

static void nat_punch_start_actions(NatPunchApp* app)
{
    utp_status_t status;

    if (app->register_requested && !app->register_started) {
        app->register_started = true;
        LOG("nat_punch peer=%s -> NTRS=%s:%" PRIu16 " [Register]", app->peer_id, app->ntrs_address, app->ntrs_port);
        status = utp_context_register_ntrs(app->context, &app->register_options, nat_punch_register_result, app);
        if (status != UTP_STATUS_OK) {
            LOG("nat_punch peer=%s [RegisterStartFailed] status=%s", app->peer_id, utp_status_string(status));
            nat_punch_schedule_ntrs_retry(app);
        }
    }
    if (app->target_peer_id != NULL && !app->connect_started) {
        app->connect_started = true;
        LOG("nat_punch peer=%s -> %s=%s:%" PRIu16 " [%s] target=%s encryption=%s", app->peer_id,
            app->rendezvous_connect ? "NTRS" : "Peer", app->connect_options.address, app->connect_options.port,
            app->rendezvous_connect ? "RendezvousConnect" : "Connect", app->target_peer_id,
            nat_punch_encryption_name(app->connect_options.encryption));
        status = utp_context_connect(app->context, &app->connect_options);
        if (status != UTP_STATUS_OK) nat_punch_fail(app, "connect_start_failed");
    }
    if (!app->register_requested && !app->listen_requested && app->target_peer_id == NULL)
        nat_punch_finish(app, "nat_probe_complete");
}

static void nat_punch_nat_complete(utp_context_t*, utp_status_t status, const utp_nat_probe_result_t* result,
                                   void* user_data)
{
    NatPunchApp* app = static_cast<NatPunchApp*>(user_data);

    app->nat_finished = true;
    if (status == UTP_STATUS_OK && result != NULL) {
        char primary[80];
        char secondary[80];

        LOG("nat_punch peer=%s [NatDetected] class=%s primary=%s secondary=%s samples=%u primary_rtt_ms=%" PRId32
            " secondary_rtt_ms=%" PRId32,
            app->peer_id, nat_punch_nat_name(result->nat_class),
            nat_punch_endpoint_format(&result->primary_mapped_endpoint, primary),
            nat_punch_endpoint_format(&result->secondary_mapped_endpoint, secondary),
            static_cast<unsigned>(result->port_sample_count), result->primary_rtt_ms, result->secondary_rtt_ms);
    } else {
        LOG("nat_punch nat_probe_failed status=%s; continue as UNKNOWN", utp_status_string(status));
        if (!app->register_requested && !app->listen_requested && app->target_peer_id == NULL) {
            nat_punch_fail(app, "nat_probe_failed");
            return;
        }
    }
    nat_punch_start_actions(app);
}

static void nat_punch_timeout(evutil_socket_t, short, void* user_data)
{
    nat_punch_fail(static_cast<NatPunchApp*>(user_data), "timeout");
}

static void nat_punch_signal(evutil_socket_t, short, void* user_data)
{
    nat_punch_fail(static_cast<NatPunchApp*>(user_data), "signal");
}

int main(int argc, char** argv)
{
    CLI::App                   cli{"libutp NAT detection and rendezvous client"};
    utp_context_options_t      tuning_options = UTP_CONTEXT_OPTIONS_INIT;
    std::string                peer_id;
    std::string                nat_address;
    std::string                ntrs_address;
    std::string                peer_address;
    std::string                bind_address;
    std::string                interface_name;
    std::string                target_peer_id;
    std::string                encryption_name      = "none";
    std::string                congestion_name      = "bbr";
    uint16_t                   nat_port             = 7800u;
    uint16_t                   ntrs_port            = 6600u;
    uint16_t                   peer_port            = 0u;
    uint16_t                   bind_port            = 0u;
    uint16_t                   mtu_base             = 1400u;
    uint64_t                   send_bytes           = 0u;
    uint64_t                   timeout_ms           = 60000u;
    uint64_t                   nat_timeout_ms       = 3000u;
    uint64_t                   stream_send_buffer   = 1024u * 1024u;
    uint64_t                   stream_recv_window   = 1024u * 1024u;
    uint16_t                   writable_space_rate  = 100u;
    utp_encryption_mode_t      encryption           = UTP_ENCRYPTION_NONE;
    utp_congestion_algorithm_t congestion_algorithm = UTP_CONGESTION_BBR;
    bool                       register_requested   = false;
    bool                       listen_requested     = false;
    bool                       use_ipv6             = false;
    bool                       disable_mtu_probe    = false;
    bool                       verbose              = false;
    bool                       verify_pattern       = false;
    bool                       random_pattern       = false;

    cli.add_option("-i,--peer-id", peer_id, "Local Context peer ID (1-128 bytes)")->required();
    cli.add_option("-n,--nat-address", nat_address, "NAT probe service address")->required();
    cli.add_option("-N,--nat-port", nat_port, "NAT probe service port (default: 7800)")
        ->check(CLI::Range(1u, static_cast<unsigned>(UINT16_MAX)));
    cli.add_option("-s,--ntrs-address", ntrs_address, "NTRS address");
    cli.add_option("-S,--ntrs-port", ntrs_port, "NTRS port (default: 6600)")
        ->check(CLI::Range(1u, static_cast<unsigned>(UINT16_MAX)));
    cli.add_flag("-r,--register", register_requested, "Register at NTRS and keep accepting incoming connections");
    cli.add_flag("-l,--listen", listen_requested, "Accept direct incoming connections without NTRS");
    cli.add_option("-t,--target-peer-id", target_peer_id, "Peer ID to connect to");
    cli.add_option("-a,--peer-address", peer_address, "Direct peer address");
    cli.add_option("-p,--peer-port", peer_port, "Direct peer port")
        ->check(CLI::Range(1u, static_cast<unsigned>(UINT16_MAX)));
    cli.add_option("-b,--bind-ip", bind_address, "Local bind address");
    cli.add_option("-P,--bind-port", bind_port, "Local bind port")
        ->check(CLI::Range(1u, static_cast<unsigned>(UINT16_MAX)));
    cli.add_option("-I,--bind-interface,--interface", interface_name, "Local network interface");
    cli.add_option("-d,--send-bytes", send_bytes, "Payload bytes to send");
    cli.add_option("-T,--timeout-ms", timeout_ms, "Active connection and transfer timeout")->check(CLI::PositiveNumber);
    cli.add_option("-M,--nat-timeout-ms", nat_timeout_ms, "NAT probe phase timeout")->check(CLI::PositiveNumber);
    cli.add_option("--mtu-base", mtu_base, "Initial path MTU (default: 1400)")->check(CLI::Range(1280u, 1500u));
    cli.add_flag("--disable-mtu-probe", disable_mtu_probe, "Disable DPLPMTUD for this Context");
    cli.add_option("--cc", congestion_name, "Congestion control: bbr or cubic (default: bbr)")
        ->check(CLI::IsMember({"bbr", "cubic"}));
    cli.add_option("--stream-send-buffer", stream_send_buffer,
                   "Per-stream send buffer capacity in bytes (default: 1048576)")
        ->check(CLI::PositiveNumber);
    cli.add_option("--stream-recv-window", stream_recv_window,
                   "Initial per-stream receive window in bytes for all stream directions (default: 1048576)")
        ->check(CLI::PositiveNumber);
    cli.add_option("--writable-space-rate", writable_space_rate, "Writable notification free-space threshold per mille (1-1000)")
        ->check(CLI::Range(1u, 1000u));
    cli.add_option("--ack-every", tuning_options.ack_every_n_packets, "ACK packet threshold (1-64, default: 4)")->check(CLI::Range(1u, 64u));
    cli.add_option("--ack-delay-ms", tuning_options.ack_delay, "Maximum ACK delay in ms (default: 25)")->check(CLI::Range(1u, 65535u));
    cli.add_option("--initial-max-data", tuning_options.initial_max_data, "Initial connection receive window bytes (default: 8388608)")->check(CLI::PositiveNumber);
    cli.add_option("--pacer-granularity-us", tuning_options.clock_granularity_us, "Pacer clock granularity in us (default: 1)")->check(CLI::PositiveNumber);
    cli.add_option("--bbr-init-cwnd-mss", tuning_options.bbr_init_cwnd_mss, "BBR initial cwnd in MSS (default: 10)")->check(CLI::PositiveNumber);
    cli.add_option("--bbr-min-cwnd-mss", tuning_options.bbr_min_cwnd_mss, "BBR minimum cwnd in MSS (default: 4)")->check(CLI::PositiveNumber);
    cli.add_option("--bbr-startup-gain", tuning_options.bbr_startup_high_gain, "BBR startup gain (default: 2.885)")->check(CLI::Range(1.0, 4.0));
    cli.add_option("--bbr-cwnd-gain", tuning_options.bbr_cwnd_gain, "BBR cwnd gain (default: 2)")->check(CLI::Range(1.0, 4.0));
    cli.add_option("--bbr-probe-up-gain", tuning_options.bbr_pacing_gains[0], "BBR probe bandwidth up gain (default: 1.25)")->check(CLI::PositiveNumber);
    cli.add_option("--bbr-probe-down-gain", tuning_options.bbr_pacing_gains[1], "BBR probe bandwidth down gain (default: 0.75)")->check(CLI::PositiveNumber);
    cli.add_option("--cubic-beta", tuning_options.cubic_beta, "CUBIC loss backoff factor, exclusive 0..1 (default: 0.7)");
    cli.add_option("--cubic-c", tuning_options.cubic_c, "CUBIC curve factor, exclusive 0..2 (default: 0.4)");
    cli.add_option("--cubic-init-cwnd-mss", tuning_options.cubic_init_cwnd_mss, "CUBIC initial cwnd in MSS (default: 10)")->check(CLI::PositiveNumber);
    cli.add_option("--cubic-min-cwnd-mss", tuning_options.cubic_min_cwnd_mss, "CUBIC minimum cwnd in MSS (default: 4)")->check(CLI::PositiveNumber);
    cli.add_flag("-v,--verbose", verbose, "Print UTP debug diagnostics");
    cli.add_flag("--verify-pattern", verify_pattern, "Verify received payload against the sender pattern");
    cli.add_flag("--random-pattern", random_pattern, "Use deterministic pseudorandom payload; enable on both peers");
    cli.add_option("-e,--encryption", encryption_name, "Encryption mode: none, aes128, or aes256")
        ->check(CLI::IsMember({"none", "aes128", "aes256"}));
    cli.add_flag("-6,--ipv6", use_ipv6, "Use IPv6");

    try {
        cli.parse(argc, argv);
    } catch (const CLI::CallForHelp&) {
        LOG("%s", cli.help().c_str());
        return EXIT_SUCCESS;
    } catch (const CLI::ParseError& error) {
        LOG("nat_punch argument_parse_failed: %s", error.what());
        LOG("%s", cli.help().c_str());
        return error.get_exit_code();
    }

#if defined(_WIN32)
    NatPunchWinsock winsock;
    if (!winsock.initialized) {
        LOG("nat_punch winsock_start_failed");
        return EXIT_FAILURE;
    }
#endif

    if (encryption_name == "aes128")
        encryption = UTP_ENCRYPTION_AES_GCM_128;
    else if (encryption_name == "aes256")
        encryption = UTP_ENCRYPTION_AES_GCM_256;
    if (congestion_name == "cubic") congestion_algorithm = UTP_CONGESTION_CUBIC;

    const bool has_direct_peer    = !peer_address.empty() || peer_port != 0u;
    const bool rendezvous_connect = !target_peer_id.empty() && !has_direct_peer;

    if (peer_id.empty() || peer_id.size() > UTP_PEER_ID_MAX_LENGTH || nat_address.empty() || nat_port == 0u ||
        ((register_requested || rendezvous_connect) && (ntrs_address.empty() || ntrs_port == 0u)) ||
        target_peer_id.size() > UTP_PEER_ID_MAX_LENGTH ||
        (has_direct_peer && (peer_address.empty() || peer_port == 0u)) || (target_peer_id.empty() && has_direct_peer) ||
        (listen_requested && (!target_peer_id.empty() || register_requested || has_direct_peer)) || timeout_ms == 0u ||
        nat_timeout_ms == 0u || stream_send_buffer == 0u || stream_send_buffer > SIZE_MAX || stream_recv_window == 0u) {
        LOG("nat_punch argument_invalid");
        LOG("%s", cli.help().c_str());
        return 2;
    }

    {
        const int               family = use_ipv6 ? AF_INET6 : AF_INET;
        std::string             nat_numeric;
        std::string             ntrs_numeric;
        std::string             peer_numeric;
        const char*             bind_ip;
        event_base*             base            = NULL;
        NatPunchApp             app             = {};
        utp_context_options_t   context_options = tuning_options;
        utp_nat_probe_options_t probe_options   = UTP_NAT_PROBE_OPTIONS_INIT;
        uint16_t                actual_port     = 0u;
        utp_status_t            status;

        const bool              ntrs_required = register_requested || rendezvous_connect;
        if (!nat_punch_resolve(nat_address, family, &nat_numeric) ||
            (ntrs_required && !nat_punch_resolve(ntrs_address, family, &ntrs_numeric)) ||
            (has_direct_peer && !nat_punch_resolve(peer_address, family, &peer_numeric))) {
            LOG("nat_punch address_resolve_failed");
            return EXIT_FAILURE;
        }
        if (bind_address.empty()) {
            bind_ip = use_ipv6 ? "::" : "0.0.0.0";
        } else {
            // Keep an IPv6 zone identifier such as %en0 or %7 intact. The
            // context parser owns numeric-address and scope validation.
            bind_ip = bind_address.c_str();
        }
        base = event_base_new();
        if (base == NULL) {
            LOG("nat_punch event_base_create_failed");
            return EXIT_FAILURE;
        }
        context_options.event_base                          = base;
        context_options.peer_id                             = peer_id.c_str();
        context_options.mtu_min                             = 1280u;
        context_options.mtu_base                            = mtu_base;
        context_options.mtu_max                             = 1500u;
        context_options.enable_dplpmtud                     = !disable_mtu_probe;
        context_options.cc_algorithm                        = congestion_algorithm;
        context_options.stream_send_buffer_capacity         = static_cast<size_t>(stream_send_buffer);
        context_options.stream_writable_space_rate          = writable_space_rate;
        context_options.initial_max_stream_data_bidi_local  = stream_recv_window;
        context_options.initial_max_stream_data_bidi_remote = stream_recv_window;
        context_options.initial_max_stream_data_uni         = stream_recv_window;
        LOG("nat_punch tuning ack_every=%u ack_delay_ms=%u initial_max_data=%" PRIu64
            " pacer_granularity_us=%u bbr_init_cwnd=%u bbr_min_cwnd=%u bbr_startup_gain=%.3f"
            " bbr_cwnd_gain=%.3f bbr_probe_gains=%.3f/%.3f cubic_beta=%.3f cubic_c=%.3f"
            " cubic_init_cwnd=%u cubic_min_cwnd=%u writable_space_rate=%u",
            static_cast<unsigned>(context_options.ack_every_n_packets), static_cast<unsigned>(context_options.ack_delay),
            context_options.initial_max_data, context_options.clock_granularity_us, context_options.bbr_init_cwnd_mss,
            context_options.bbr_min_cwnd_mss, context_options.bbr_startup_high_gain, context_options.bbr_cwnd_gain,
            context_options.bbr_pacing_gains[0], context_options.bbr_pacing_gains[1], context_options.cubic_beta,
            context_options.cubic_c, context_options.cubic_init_cwnd_mss, context_options.cubic_min_cwnd_mss,
            static_cast<unsigned>(context_options.stream_writable_space_rate));
        context_options.log_sink                            = nat_punch_context_log;
        context_options.log_level                           = verbose ? UTP_LOG_LEVEL_DEBUG : UTP_LOG_LEVEL_INFO;
        status                                              = utp_context_create(&context_options, &app.context);
        if (status == UTP_STATUS_OK) {
            status = utp_context_bind(app.context, bind_ip, bind_port,
                                      interface_name.empty() ? NULL : interface_name.c_str(), &actual_port);
        }
        if (status != UTP_STATUS_OK) {
            LOG("nat_punch context_setup_failed status=%s", utp_status_string(status));
            if (app.context != NULL) utp_context_destroy(app.context);
            event_base_free(base);
            return EXIT_FAILURE;
        }
        app.base                                       = base;
        app.peer_id                                    = peer_id.c_str();
        app.ntrs_address                               = ntrs_required ? ntrs_numeric.c_str() : NULL;
        app.target_peer_id                             = target_peer_id.empty() ? NULL : target_peer_id.c_str();
        app.ntrs_port                                  = ntrs_port;
        app.send_bytes                                 = send_bytes;
        app.register_requested                         = register_requested;
        app.listen_requested                           = listen_requested;
        app.rendezvous_connect                         = rendezvous_connect;
        app.initiator                                  = !target_peer_id.empty();
        app.verbose                                    = verbose;
        app.verify_pattern                             = verify_pattern;
        app.random_pattern                             = random_pattern;
        app.start_ms                                   = nat_punch_now_ms();
        app.register_options                           = utp_ntrs_register_options_t();
        app.register_options.ntrs_address              = app.ntrs_address;
        app.register_options.ntrs_port                 = ntrs_port;
        app.register_options.timeout_ms                = 1000u;
        app.register_options.retries                   = 3u;
        app.register_options.address_update_timeout_ms = 1000u;
        app.register_options.address_update_retries    = 3u;
        app.register_options.keepalive_interval_ms     = 15000u;
        app.register_options.keepalive_timeout_ms      = 3000u;
        app.connect_options                            = utp_connect_options_t();
        app.connect_options.address =
            target_peer_id.empty() ? NULL : (rendezvous_connect ? ntrs_numeric.c_str() : peer_numeric.c_str());
        app.connect_options.target_peer_id = app.target_peer_id;
        app.connect_options.port           = rendezvous_connect ? ntrs_port : peer_port;
        app.connect_options.timeout_ms     = 1000u;
        app.connect_options.retries        = 5;
        app.connect_options.encryption     = encryption;
        app.request_length =
            static_cast<size_t>(snprintf(app.request, sizeof(app.request), "DATA %" PRIu64 "\n", send_bytes));
        if (app.request_length >= sizeof(app.request)) {
            LOG("nat_punch request_format_failed");
            utp_context_destroy(app.context);
            event_base_free(base);
            return EXIT_FAILURE;
        }
        utp_context_set_on_connected(app.context, nat_punch_connected, &app);
        utp_context_set_on_connect_error(
            app.context,
            [](utp_status_t error_status, const char* message, const utp_connect_attempt_info_t* attempt, void* data) {
                NatPunchApp* callback_app = static_cast<NatPunchApp*>(data);
                char         remote[80];

                LOG("nat_punch peer=%s <- %s=%s [ConnectError] status=%s reason=%s", callback_app->peer_id,
                    callback_app->rendezvous_connect ? "NTRS" : "Peer",
                    nat_punch_endpoint_format(&attempt->remote, remote), utp_status_string(error_status), message);
                nat_punch_fail(callback_app, "connect_error");
            },
            &app);
        utp_context_set_on_new_connection(app.context, nat_punch_new_connection, &app);
        utp_context_set_on_connection_error(app.context, nat_punch_connection_error, &app);
        probe_options.nat_service_address = nat_numeric.c_str();
        probe_options.nat_service_port    = nat_port;
        probe_options.phase_timeout_ms    = static_cast<uint32_t>(std::min<uint64_t>(nat_timeout_ms, UINT32_MAX));
        app.timeout_event                 = app.initiator ? evtimer_new(base, nat_punch_timeout, &app) : NULL;
        if (app.timeout_event != NULL) {
            timeval timeout = {static_cast<decltype(timeval{}.tv_sec)>(timeout_ms / 1000u),
                               static_cast<decltype(timeval{}.tv_usec)>((timeout_ms % 1000u) * 1000u)};
            event_add(app.timeout_event, &timeout);
        }
        app.signal_int               = evsignal_new(base, SIGINT, nat_punch_signal, &app);
        app.signal_term              = evsignal_new(base, SIGTERM, nat_punch_signal, &app);
        app.unregister_timeout_event = evtimer_new(base, nat_punch_unregister_timeout, &app);
        app.ntrs_retry_event          = evtimer_new(base, nat_punch_ntrs_retry, &app);
        app.statistics_event         = event_new(base, -1, EV_PERSIST, nat_punch_statistics_event, &app);
        if (app.signal_int == NULL || app.signal_term == NULL || app.unregister_timeout_event == NULL ||
            app.ntrs_retry_event == NULL || app.statistics_event == NULL || event_add(app.signal_int, NULL) != 0 ||
            event_add(app.signal_term, NULL) != 0) {
            LOG("nat_punch signal_setup_failed");
            return EXIT_FAILURE;
        }
        LOG("nat_punch peer=%s [Bound] local=%s:%" PRIu16 " interface=%s mode=%s nat=%s:%" PRIu16 " ntrs=%s:%" PRIu16,
            app.peer_id, bind_ip, actual_port, interface_name.empty() ? "<any>" : interface_name.c_str(),
            register_requested ? "register"
                               : (rendezvous_connect ? "rendezvous-connect"
                                                     : (has_direct_peer ? "direct-connect"
                                                                        : (listen_requested ? "listen" : "nat-probe"))),
            nat_numeric.c_str(), nat_port, ntrs_required ? ntrs_numeric.c_str() : "<none>",
            ntrs_required ? ntrs_port : 0u);
        LOG("nat_punch peer=%s [TransportConfig] cc=%s mtu_base=%" PRIu16
            " dplpmtud=%s"
            " stream_send_buffer=%" PRIu64 " stream_recv_window=%" PRIu64,
            app.peer_id, congestion_name.c_str(), mtu_base, disable_mtu_probe ? "disabled" : "enabled",
            stream_send_buffer, stream_recv_window);
        LOG("nat_punch peer=%s -> NAT=%s:%" PRIu16 " [PrimaryBinding]", app.peer_id, nat_numeric.c_str(), nat_port);
        status = utp_context_probe_nat(app.context, &probe_options, nat_punch_nat_complete, &app);
        if (status != UTP_STATUS_OK) {
            LOG("nat_punch nat_probe_start_failed status=%s; continue as UNKNOWN", utp_status_string(status));
            if (!app.nat_finished) nat_punch_nat_complete(app.context, status, NULL, &app);
        }
        if (!app.finished) event_base_dispatch(base);
        if (!app.finished && (app.initiator || app.listen_requested)) nat_punch_fail(&app, "event_loop_stopped");
        if (app.signal_int != NULL) event_free(app.signal_int);
        if (app.signal_term != NULL) event_free(app.signal_term);
        if (app.timeout_event != NULL) event_free(app.timeout_event);
        if (app.unregister_timeout_event != NULL) event_free(app.unregister_timeout_event);
        if (app.ntrs_retry_event != NULL) event_free(app.ntrs_retry_event);
        if (app.statistics_event != NULL) event_free(app.statistics_event);
        utp_context_destroy(app.context);
        event_base_free(base);
        return app.failed ? EXIT_FAILURE : EXIT_SUCCESS;
    }
}
