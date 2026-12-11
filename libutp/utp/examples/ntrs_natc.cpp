#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200112L
#endif

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <chrono>
#include <cinttypes>
#include <cstdarg>
#include <string>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <netdb.h>

#include <arpa/inet.h>
#if defined(__APPLE__)
#include <pthread.h>
#elif defined(__linux__)
#include <unistd.h>

#include <sys/syscall.h>
#endif
#endif

#include <event2/event.h>
#include <event2/util.h>
#include <CLI11.hpp>
#include <utp/utp.h>

static uint64_t ntrs_natc_kernel_thread_id()
{
#if defined(_WIN32)
    return static_cast<uint64_t>(GetCurrentThreadId());
#elif defined(__APPLE__)
    uint64_t thread_id = 0u;

    (void)pthread_threadid_np(nullptr, &thread_id);
    return thread_id;
#elif defined(__linux__)
    return static_cast<uint64_t>(syscall(SYS_gettid));
#else
    return 0u;
#endif
}

static int32_t ntrs_natc_log_printf(FILE* stream, const char* source, int32_t line, const char* format, ...)
{
    char        message[1024];
    std::string content;
    va_list     arguments;
    const auto  now     = std::chrono::system_clock::now();
    const auto  seconds = std::chrono::system_clock::to_time_t(now);
    const auto  milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
    std::tm     local_time = {};
    const char* level      = "I";
    const char* file_name;
    int32_t     written;

    va_start(arguments, format);
    written = std::vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    if (written < 0) return written;
    message[std::strcspn(message, "\r\n")] = '\0';
    content                                = message;
    if (content.compare(0u, 16u, "ntrs_natc event=") == 0) content.erase(0u, 16u);
    if (content.find("level=debug") != std::string::npos)
        level = "D";
    else if (content.find("level=warning") != std::string::npos)
        level = "W";
    else if (content.find("level=error") != std::string::npos || content.find("failed") != std::string::npos)
        level = "E";
    const std::string::size_type message_offset = content.find("message=");
    if (message_offset != std::string::npos) content.erase(0u, message_offset + 8u);
#if defined(_WIN32)
    (void)localtime_s(&local_time, &seconds);
#else
    (void)localtime_r(&seconds, &local_time);
#endif
    file_name = std::strrchr(source, '/');
    return static_cast<int32_t>(std::fprintf(
        stream, "%04d-%02d-%02d %02d:%02d:%02d.%03lld %5" PRIu64 " %s ntrs_natc: %s    %s:%" PRId32 "\n",
        local_time.tm_year + 1900, local_time.tm_mon + 1, local_time.tm_mday, local_time.tm_hour, local_time.tm_min,
        local_time.tm_sec, static_cast<long long>(milliseconds), ntrs_natc_kernel_thread_id(), level, content.c_str(),
        file_name == nullptr ? source : file_name + 1, line));
}

#define fprintf(stream, ...) ntrs_natc_log_printf(stream, __FILE__, __LINE__, __VA_ARGS__)

typedef struct ntrs_natc_app {
    struct event_base* base;  // 调用方持有的 libevent loop
#if !defined(_WIN32)
    struct event* signal_int;   // SIGINT 退出事件
    struct event* signal_term;  // SIGTERM 退出事件
#endif
    utp_context_t* context;    // NAT 探测使用的 Context
    bool           completed;  // 是否收到 NAT 探测完成回调
    int32_t        exit_code;  // 进程最终退出码
} ntrs_natc_app_t;

static const char* ntrs_natc_log_level_name(utp_log_level_t level)
{
    switch (level) {
    case UTP_LOG_LEVEL_DEBUG:
        return "debug";
    case UTP_LOG_LEVEL_INFO:
        return "info";
    case UTP_LOG_LEVEL_WARNING:
        return "warning";
    case UTP_LOG_LEVEL_ERROR:
        return "error";
    case UTP_LOG_LEVEL_SILENCE:
        return "silence";
    default:
        return "unknown";
    }
}

static void ntrs_natc_log_sink(utp_log_level_t level, const char* message)
{
    (void)fprintf(stderr, "ntrs_natc event=libutp_log level=%s message=%s\n", ntrs_natc_log_level_name(level), message);
}

static const char* ntrs_natc_nat_class_name(utp_nat_class_t nat_class)
{
    switch (nat_class) {
    case UTP_NAT_CLASS_UNKNOWN:
        return "unknown";
    case UTP_NAT_CLASS_OPEN_PUBLIC:
        return "open_public";
    case UTP_NAT_CLASS_OPEN_PUBLIC_WITH_FIREWALL:
        return "open_public_with_firewall";
    case UTP_NAT_CLASS_FULL_CONE:
        return "full_cone";
    case UTP_NAT_CLASS_IP_RESTRICTED:
        return "ip_restricted";
    case UTP_NAT_CLASS_PORT_RESTRICTED:
        return "port_restricted";
    case UTP_NAT_CLASS_SYMMETRIC:
        return "symmetric";
    case UTP_NAT_CLASS_SYMMETRIC_MULTI_LINE:
        return "symmetric_multi_line";
    case UTP_NAT_CLASS_UDP_BLOCKED:
        return "udp_blocked";
    default:
        return "invalid";
    }
}

static const char* ntrs_natc_family_name(uint8_t family)
{
    if (family == 4u || family == (uint8_t)AF_INET) {
        return "ipv4";
    }
    if (family == 6u || family == (uint8_t)AF_INET6) {
        return "ipv6";
    }
    return "unknown";
}

static const char* ntrs_natc_endpoint_format(const utp_endpoint_t* endpoint, char output[80])
{
    char address[INET6_ADDRSTRLEN];

    if ((endpoint->family == 4u || endpoint->family == (uint8_t)AF_INET) &&
        inet_ntop(AF_INET, endpoint->address.ipv4, address, (socklen_t)sizeof(address)) != NULL) {
        (void)snprintf(output, 80u, "%s:%" PRIu16, address, endpoint->port);
        return output;
    }
    if ((endpoint->family == 6u || endpoint->family == (uint8_t)AF_INET6) &&
        inet_ntop(AF_INET6, endpoint->address.ipv6, address, (socklen_t)sizeof(address)) != NULL) {
        if (endpoint->scope_id != 0u) {
            (void)snprintf(output, 80u, "[%s%%%" PRIu32 "]:%" PRIu16, address, endpoint->scope_id, endpoint->port);
        } else {
            (void)snprintf(output, 80u, "[%s]:%" PRIu16, address, endpoint->port);
        }
        return output;
    }
    (void)snprintf(output, 80u, "<none>");
    return output;
}

static void ntrs_natc_print_port_samples(const utp_nat_probe_result_t* result)
{
    char    values[UTP_NAT_PORT_SAMPLE_CAPACITY * 6u + 1u] = {0};
    size_t  offset                                         = 0u;
    uint8_t index;

    if (result->port_sample_count == 0u) {
        (void)fprintf(stdout, "port samples: none\n");
        return;
    }
    for (index = 0u; index < result->port_sample_count; ++index) {
        const int32_t written = snprintf(values + offset, sizeof(values) - offset, "%s%" PRIu16, index == 0u ? "" : ",",
                                         result->port_samples[index]);

        if (written < 0 || (size_t)written >= sizeof(values) - offset) {
            return;
        }
        offset += (size_t)written;
    }
    (void)fprintf(stdout, "port samples: %s\n", values);
}

static void ntrs_natc_on_probe_complete(utp_context_t* context, utp_status_t status,
                                        const utp_nat_probe_result_t* result, void* user_data)
{
    ntrs_natc_app_t* app = static_cast<ntrs_natc_app_t*>(user_data);

    (void)context;
    app->completed = true;
    if (status != UTP_STATUS_OK || result == NULL) {
        app->exit_code = EXIT_FAILURE;
        (void)fprintf(stderr, "ntrs_natc event=probe_failed status=%s\n", utp_status_string(status));
        event_base_loopbreak(app->base);
        return;
    }
    {
        char primary[80];
        char secondary[80];

        (void)fprintf(stdout,
                      "ntrs_natc event=probe_complete status=ok class=%s family=%s primary_mapped=%s "
                      "secondary_mapped=%s primary_rtt_ms=%" PRId32 " secondary_rtt_ms=%" PRId32
                      " "
                      "probe_time_us=%" PRIu64 " expires_at_us=%" PRIu64 "\n",
                      ntrs_natc_nat_class_name(result->nat_class), ntrs_natc_family_name(result->address_family),
                      ntrs_natc_endpoint_format(&result->primary_mapped_endpoint, primary),
                      ntrs_natc_endpoint_format(&result->secondary_mapped_endpoint, secondary), result->primary_rtt_ms,
                      result->secondary_rtt_ms, result->probe_time_us, result->expires_at_us);
    }
    ntrs_natc_print_port_samples(result);
    app->exit_code = EXIT_SUCCESS;
    event_base_loopbreak(app->base);
}

#if !defined(_WIN32)
static void ntrs_natc_on_signal(evutil_socket_t fd, int16_t events, void* user_data)
{
    ntrs_natc_app_t* app = static_cast<ntrs_natc_app_t*>(user_data);

    (void)fd;
    (void)events;
    if (!app->completed) {
        (void)utp_context_cancel_nat_probe(app->context);
        (void)fprintf(stderr, "ntrs_natc event=probe_cancelled reason=signal\n");
    }
    app->exit_code = EXIT_FAILURE;
    event_base_loopbreak(app->base);
}
#endif

static bool ntrs_natc_address_is_ipv6(const char* address)
{
    struct in6_addr parsed;

    return inet_pton(AF_INET6, address, &parsed) == 1;
}

/** @brief 将 NAT 服务主机名解析为指定地址族的数字 IP。 */
static bool ntrs_natc_resolve_nat_address(const char* input, int32_t family, char output[INET6_ADDRSTRLEN],
                                          int32_t* resolver_error)
{
    struct addrinfo  hints     = {};
    struct addrinfo* addresses = NULL;
    struct addrinfo* current;
    int32_t          result;

    if (resolver_error != NULL) *resolver_error = 0;
    hints.ai_family   = family;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    result            = getaddrinfo(input, NULL, &hints, &addresses);
    if (result != 0) {
        if (resolver_error != NULL) *resolver_error = result;
        return false;
    }
    for (current = addresses; current != NULL; current = current->ai_next) {
        if (family == AF_INET && current->ai_family == AF_INET &&
            inet_ntop(AF_INET, &((const struct sockaddr_in*)current->ai_addr)->sin_addr, output, INET6_ADDRSTRLEN) !=
                NULL) {
            freeaddrinfo(addresses);
            return true;
        }
        if (family == AF_INET6 && current->ai_family == AF_INET6) {
            const struct in6_addr* address = &((const struct sockaddr_in6*)current->ai_addr)->sin6_addr;

            if (!IN6_IS_ADDR_V4MAPPED(address) && inet_ntop(AF_INET6, address, output, INET6_ADDRSTRLEN) != NULL) {
                freeaddrinfo(addresses);
                return true;
            }
        }
    }
    freeaddrinfo(addresses);
    if (resolver_error != NULL) *resolver_error = EAI_NONAME;
    return false;
}

static const char* ntrs_natc_gai_error_string(int32_t error)
{
#if defined(_WIN32)
    return gai_strerrorA(error);
#else
    return gai_strerror(error);
#endif
}

static int32_t ntrs_natc_run(const char* nat_address, uint16_t nat_port, const char* bind_address, uint16_t bind_port,
                             const char* interface_name, uint32_t phase_timeout_ms, bool verbose, bool use_ipv6)
{
    ntrs_natc_app_t         app             = {};
    utp_context_options_t   context_options = UTP_CONTEXT_OPTIONS_INIT;
    utp_nat_probe_options_t probe_options   = UTP_NAT_PROBE_OPTIONS_INIT;
    char                    nat_numeric_address[INET6_ADDRSTRLEN];
    uint16_t                local_port = 0u;
    utp_status_t            status;
    int32_t                 resolver_error;
#if defined(_WIN32)
    WSADATA winsock_data;
    bool    winsock_started = false;
#endif

    if (nat_address == NULL || nat_port == 0u) {
        return EXIT_FAILURE;
    }
    probe_options.phase_timeout_ms = phase_timeout_ms;
#if defined(_WIN32)
    if (WSAStartup(MAKEWORD(2, 2), &winsock_data) != 0) {
        (void)fprintf(stderr, "ntrs_natc event=winsock_start_failed\n");
        return EXIT_FAILURE;
    }
    winsock_started = true;
#endif
    if (!ntrs_natc_resolve_nat_address(nat_address, use_ipv6 ? AF_INET6 : AF_INET, nat_numeric_address,
                                       &resolver_error)) {
        (void)fprintf(
            stderr, "ntrs_natc event=nat_address_resolve_failed address=%s family=%s error=%" PRId32 " reason=%s\n",
            nat_address, use_ipv6 ? "ipv6" : "ipv4", resolver_error, ntrs_natc_gai_error_string(resolver_error));
        goto cleanup;
    }
    if (bind_address == NULL) {
        bind_address = use_ipv6 ? "::" : "0.0.0.0";
    } else if (ntrs_natc_address_is_ipv6(bind_address) != use_ipv6) {
        (void)fprintf(stderr, "ntrs_natc event=bind_address_family_mismatch address=%s family=%s\n", bind_address,
                      use_ipv6 ? "ipv6" : "ipv4");
        goto cleanup;
    }
    app.exit_code = EXIT_FAILURE;
    app.base      = event_base_new();
    if (app.base == NULL) {
        (void)fprintf(stderr, "ntrs_natc event=event_base_create_failed\n");
        goto cleanup;
    }
    context_options.event_base = app.base;
    context_options.peer_id    = "ntrs_natc";
    context_options.log_sink   = verbose ? ntrs_natc_log_sink : NULL;
    context_options.log_level  = verbose ? UTP_LOG_LEVEL_DEBUG : UTP_LOG_LEVEL_SILENCE;
    status                     = utp_context_create(&context_options, &app.context);
    if (status != UTP_STATUS_OK) {
        (void)fprintf(stderr, "ntrs_natc event=context_create_failed status=%s\n", utp_status_string(status));
        goto cleanup;
    }
    status = utp_context_bind(app.context, bind_address, bind_port, interface_name, &local_port);
    if (status != UTP_STATUS_OK) {
        (void)fprintf(stderr, "ntrs_natc event=context_bind_failed address=%s port=%" PRIu16 " status=%s\n",
                      bind_address, bind_port, utp_status_string(status));
        goto cleanup;
    }
    probe_options.nat_service_address = nat_numeric_address;
    probe_options.nat_service_port    = nat_port;
#if !defined(_WIN32)
    app.signal_int  = evsignal_new(app.base, SIGINT, ntrs_natc_on_signal, &app);
    app.signal_term = evsignal_new(app.base, SIGTERM, ntrs_natc_on_signal, &app);
    if (app.signal_int == NULL || app.signal_term == NULL || event_add(app.signal_int, NULL) != 0 ||
        event_add(app.signal_term, NULL) != 0) {
        (void)fprintf(stderr, "ntrs_natc event=signal_event_create_failed\n");
        goto cleanup;
    }
#endif
    (void)fprintf(
        stdout, "ntrs_natc [NAT Probe] bind=%s:%" PRIu16 " -> node=%s:%" PRIu16 " resolved=%s timeout_ms=%" PRIu32 "\n",
        bind_address, local_port, nat_address, nat_port, nat_numeric_address,
        probe_options.phase_timeout_ms == 0u ? 3000u : probe_options.phase_timeout_ms);
    status = utp_context_probe_nat(app.context, &probe_options, ntrs_natc_on_probe_complete, &app);
    if (status != UTP_STATUS_OK) {
        (void)fprintf(stderr, "ntrs_natc event=probe_start_failed status=%s\n", utp_status_string(status));
        goto cleanup;
    }
    // 本地发送错误可在启动调用内同步交付回调，此时尚未进入 libevent loop。
    if (!app.completed) {
        (void)event_base_dispatch(app.base);
    }

cleanup:
#if !defined(_WIN32)
    if (app.signal_int != NULL) {
        event_free(app.signal_int);
    }
    if (app.signal_term != NULL) {
        event_free(app.signal_term);
    }
#endif
    if (app.context != NULL) {
        utp_context_destroy(app.context);
    }
    if (app.base != NULL) {
        event_base_free(app.base);
    }
#if defined(_WIN32)
    if (winsock_started) {
        (void)WSACleanup();
    }
#endif
    return app.exit_code;
}

int main(int argc, char** argv)
{
    CLI::App    cli{"libutp NAT detection client"};
    std::string nat_address;
    uint16_t    nat_port = 7800u;
    std::string bind_address;
    uint16_t    bind_port = 0u;
    std::string interface_name;
    uint32_t    phase_timeout_ms = 3000u;
    bool        verbose          = false;
    bool        use_ipv6         = false;

    cli.add_option("-a,--nat-address", nat_address, "NAT Node probe hostname or IP")->required();
    cli.add_option("-p,--nat-port", nat_port, "NAT Node probe UDP port (default: 7800)")
        ->check(CLI::Range(1u, static_cast<unsigned>(UINT16_MAX)));
    cli.add_option("-b,--bind-address", bind_address, "Local bind IP");
    cli.add_option("-P,--bind-port", bind_port, "Local bind UDP port");
    cli.add_option("-i,--interface", interface_name, "Bind UDP socket to this interface");
    cli.add_option("-t,--phase-timeout-ms", phase_timeout_ms, "Per-phase timeout in milliseconds");
    cli.add_flag("-6", use_ipv6, "Use IPv6 only and resolve the NAT service with AAAA records");
    cli.add_flag("-v", verbose, "Print the complete NAT probe process");
    CLI11_PARSE(cli, argc, argv);

    return ntrs_natc_run(nat_address.c_str(), nat_port, bind_address.empty() ? NULL : bind_address.c_str(), bind_port,
                         interface_name.empty() ? NULL : interface_name.c_str(), phase_timeout_ms, verbose, use_ipv6);
}
