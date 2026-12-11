#ifndef EULAR_UTP_CONTEXT_H
#define EULAR_UTP_CONTEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <utp/log.h>
#include <utp/option.h>
#include <utp/export.h>
#include <utp/status.h>

#ifdef __cplusplus
extern "C" {
#endif

// 对外只暴露不透明句柄，对象内存均由对应的上级对象管理。
typedef struct utp_context    utp_context_t;
typedef struct utp_connection utp_connection_t;
typedef struct utp_stream     utp_stream_t;
struct event_base;

typedef enum utp_encryption_mode {
    UTP_ENCRYPTION_NONE,
    UTP_ENCRYPTION_AES_GCM_128,
    UTP_ENCRYPTION_AES_GCM_256,
} utp_encryption_mode_t;

/* 全包轻量混淆的 Context 级完整 seed 快照；不构成加密或身份认证。 */
#define UTP_OBFUSCATION_KEYSET_SLOT_COUNT   16u
#define UTP_OBFUSCATION_SEED_SIZE           16u

typedef struct utp_obfuscation_keyset {
    uint8_t  seeds[UTP_OBFUSCATION_KEYSET_SLOT_COUNT][UTP_OBFUSCATION_SEED_SIZE];
    uint64_t epoch;  // 外部完整快照的版本；默认内置表为 0。
} utp_obfuscation_keyset_t;

typedef enum utp_connect_attempt_type {
    UTP_CONNECT_ATTEMPT_NORMAL,
    UTP_CONNECT_ATTEMPT_ZERO_RTT_TOKEN,
    UTP_CONNECT_ATTEMPT_ZERO_RTT_STATE,
    UTP_CONNECT_ATTEMPT_PASSIVE,
} utp_connect_attempt_type_t;

typedef union utp_endpoint_address {
    uint8_t ipv4[4];   // 网络字节序 IPv4 地址
    uint8_t ipv6[16];  // 网络字节序 IPv6 地址
} utp_endpoint_address_t;

typedef struct utp_endpoint {
    uint8_t                family;    // IP 地址族，IPv4 为 4，IPv6 为 6
    uint16_t               port;      // 主机字节序端口号
    uint32_t               scope_id;  // IPv6 scope 标识，IPv4 时为 0
    utp_endpoint_address_t address;
} utp_endpoint_t;

#define UTP_NTRS_MAX_UPNP_MAPPINGS 3u

typedef struct utp_ntrs_upnp_mapping {
    utp_endpoint_t local_endpoint;   // IGD 映射目标的 LAN IPv4:port
    utp_endpoint_t public_endpoint;  // IGD 返回的 WAN IPv4:port
} utp_ntrs_upnp_mapping_t;

typedef struct utp_connect_options {
    const char*           address;         // 对端或 NTRS IP 文本地址
    const char*           target_peer_id;  // 目标 Context 路由标识，必须为 1..128 字节的字符串
    uint16_t              port;            // 对端端口号
    uint32_t              timeout_ms;      // 单次握手超时，单位 ms
    int8_t                retries;         // 超时后的额外重试次数
    utp_encryption_mode_t encryption;      // 本次连接使用的加密模式
} utp_connect_options_t;

// 主动连接配置的完整默认值。
#define UTP_CONNECT_OPTIONS_INIT {NULL, NULL, 0u, 3000u, 0, UTP_ENCRYPTION_NONE}

typedef struct utp_connect_0rtt_options {
    const char*    address;             // 对端或 NTRS IP 文本地址
    const char*    target_peer_id;      // 目标 Context 路由标识，必须为 1..128 字节的字符串
    uint16_t       port;                // 对端端口号
    uint32_t       timeout_ms;          // 单次握手超时，单位 ms
    int8_t         retries;             // 超时后的额外重试次数
    const uint8_t* session_token;       // 导出的恢复票据，只在调用期间借用
    size_t         session_token_size;  // 恢复票据长度
    const uint8_t* early_data;          // 首条双向流的早期数据，只在调用期间借用
    size_t         early_data_size;     // 早期数据长度
    bool           early_fin;           // 早期数据后是否立即关闭本地写方向
} utp_connect_0rtt_options_t;

// early_data 可被网络重放，调用方只能放入幂等或自行去重的应用数据。
#define UTP_CONNECT_0RTT_OPTIONS_INIT {NULL, NULL, 0u, 3000u, 0, NULL, 0u, NULL, 0u, false}

typedef struct utp_new_connection_info {
    utp_endpoint_t        remote;      // 已验证的对端地址
    uint32_t              local_cid;   // 本端分配的连接 ID
    uint32_t              peer_cid;    // 对端声明的连接 ID
    utp_encryption_mode_t encryption;  // 协商得到的加密模式
} utp_new_connection_info_t;

typedef struct utp_connect_attempt_info {
    utp_endpoint_t             remote;                 // 本次尝试的目标地址
    uint32_t                   timeout_ms;             // 配置的握手超时，单位 ms
    int8_t                     retries;                // 配置的额外重试次数
    utp_encryption_mode_t      encryption;             // 请求的加密模式
    utp_connect_attempt_type_t type;                   // 发起连接的具体路径
    uint32_t                   session_token_size;     // 输入票据长度
    uint32_t                   resumption_state_size;  // 已解析恢复状态长度
    uint32_t                   early_data_size;        // 随 0-RTT 发送的早期数据长度
    bool                       early_fin;              // 早期数据是否携带 FIN
} utp_connect_attempt_info_t;

typedef void (*utp_on_connected_fn)(utp_connection_t* connection, void* user_data);
typedef void (*utp_on_connect_error_fn)(utp_status_t status, const char* message,
                                        const utp_connect_attempt_info_t* attempt, void* user_data);
typedef bool (*utp_on_new_connection_fn)(const utp_new_connection_info_t* info, void* user_data);

// Context 级错误码。当前定义 socket 错误，后续可增加其他无明确 connection 归属的 Context 错误。
typedef enum utp_context_error {
    UTP_CONTEXT_ERROR_SOCKET_ENOBUFS = 1,
    UTP_CONTEXT_ERROR_SOCKET_EMSGSIZE,
    UTP_CONTEXT_ERROR_SOCKET_ECONNREFUSED,
    UTP_CONTEXT_ERROR_SOCKET_ENETUNREACH,
    UTP_CONTEXT_ERROR_SOCKET_EHOSTUNREACH,
    UTP_CONTEXT_ERROR_SOCKET_EADDRINUSE,
    UTP_CONTEXT_ERROR_SOCKET_EADDRNOTAVAIL,
    UTP_CONTEXT_ERROR_SOCKET_EACCES,
    UTP_CONTEXT_ERROR_SOCKET_EBADF,
    UTP_CONTEXT_ERROR_SOCKET_UNKNOWN,
} utp_context_error_t;

typedef void (*utp_on_context_error_fn)(utp_context_t* context, utp_context_error_t error, void* user_data);

// 返回 Context 错误码的稳定文本表示。
UTP_API const char* utp_context_error_string(utp_context_error_t error);

typedef struct utp_connection_error_info {
    // UTP_STATUS_OK 表示对端正常关闭，本地致命错误使用对应的终止状态码。
    utp_status_t   status;  // 映射后的关闭或本地错误状态
    // 对端 CONNECTION_CLOSE 中的原始错误码；本地错误固定为 0。
    uint16_t       peer_error_code;  // 对端关闭帧错误码，本地错误为 0
    // 零拷贝的关闭原因视图，仅在回调执行期间有效。
    const uint8_t* reason;          // 对端关闭原因视图，仅回调期间有效
    size_t         reason_length;   // 关闭原因长度
    bool           peer_initiated;  // 是否由对端 CONNECTION_CLOSE 触发
} utp_connection_error_info_t;

typedef void (*utp_on_connection_error_fn)(utp_connection_t* connection, const utp_connection_error_info_t* info,
                                           void* user_data);

typedef struct utp_ntrs_register_options {
    const char* ntrs_address;               // NTRS IP 文本地址，仅在调用期间借用
    uint16_t    ntrs_port;                  // NTRS UDP 端口
    uint32_t    timeout_ms;                 // 首次等待 REGISTERED 的时限，必须大于 0
    uint8_t     retries;                    // REGISTERED 丢失后的额外重试次数，0 时不重试
    uint32_t    address_update_timeout_ms;  // 首次等待 ADDRESS_UPDATED 的时限，必须大于 0
    uint8_t     address_update_retries;     // ADDRESS_UPDATED 丢失后的额外重试次数，0 时不重试
    uint32_t    keepalive_interval_ms;      // NTRS 关联空闲多久后发 PING，0 表示不发送
    uint32_t    keepalive_timeout_ms;       // PING 等待 PONG 的时限，启用 NTRS 保活时必须大于 0
} utp_ntrs_register_options_t;

#define UTP_NTRS_REGISTER_OPTIONS_INIT {NULL, 0u, 1000u, 3u, 1000u, 3u, 15000u, 3000u}

typedef struct utp_ntrs_register_result {
    const char*    peer_id;        // 仅回调期间借用，等于 Context 创建时的 peer_id
    utp_endpoint_t ntrs_endpoint;  // 响应注册请求或等待超时的 NTRS endpoint
    uint16_t       reason_code;    // REJECTED 携带的原因码，成功或超时时为 0
} utp_ntrs_register_result_t;

typedef void (*utp_on_ntrs_register_fn)(utp_context_t* context, utp_status_t status,
                                        const utp_ntrs_register_result_t* result, void* user_data);
typedef void (*utp_on_ntrs_unregistered_fn)(utp_context_t* context, void* user_data);

/** @brief 返回当前链接的 C 库语义版本字符串。 */
UTP_API const char*  utp_version(void);
/**
 * @brief 按选项创建 Context；成功时由 @p out_context 返回所有权。
 * @note Context 借用 @p options 指针直至销毁。调用方可在此期间修改连接级字段，修改只对之后创建的
 *       Connection 生效；Context 级固定字段不得修改，且整个生命周期内不得释放或移动该结构体。
 */
UTP_API utp_status_t utp_context_create(const utp_context_options_t* options, utp_context_t** out_context);
/**
 * @brief 同步销毁 Context 管理的连接和流；已建立连接仅尽力发送一次 CONNECTION_CLOSE。
 * @note 本调用是调用者主动终止，不会触发连接、流或建连失败回调；调用者负责释放关联的上层资源。
 */
UTP_API void         utp_context_destroy(utp_context_t* context);
/** @brief 绑定 UDP 地址及可选网卡，空 @p ifname 表示不绑定特定网卡；Windows 调用方须先初始化 Winsock。 */
UTP_API utp_status_t utp_context_bind(utp_context_t* context, const char* address, uint16_t port, const char* ifname,
                                     uint16_t* out_port);
/** @brief 动态设置日志回调和最低输出级别；非线程安全，NULL 回调会关闭日志输出。 */
UTP_API void         utp_context_set_logger(utp_context_t* context, utp_log_sink_fn callback, utp_log_level_t level);
/** @brief 设置连接建立成功回调，回调内获得的连接由 Context 持有。 */
UTP_API void         utp_context_set_on_connected(utp_context_t* context, utp_on_connected_fn callback, void* user_data);
/** @brief 设置主动建连失败回调。 */
UTP_API void utp_context_set_on_connect_error(utp_context_t* context, utp_on_connect_error_fn callback, void* user_data);
/**
 * @brief 设置无明确 connection 归属的 Context 级错误异步回调；回调中可销毁当前 Context。
 *
 * 同一轮异步通知仅投递最早发生的一个 Context 错误；该回调执行前出现的后续错误不会覆盖或追加投递。
 */
UTP_API void utp_context_set_on_context_error(utp_context_t* context, utp_on_context_error_fn callback,
                                              void* user_data);
/** @brief 设置被动建连决策回调，返回 false 会拒绝该连接。 */
UTP_API void utp_context_set_on_new_connection(utp_context_t* context, utp_on_new_connection_fn callback, void* user_data);
/** @brief 设置被动关闭或本地致命错误回调，关闭原因仅在回调期间有效。 */
UTP_API void utp_context_set_on_connection_error(utp_context_t* context, utp_on_connection_error_fn callback, void* user_data);
/** @brief 设置恢复根密钥；替换后立即废止该 Context 已签发的恢复凭证。 */
UTP_API void utp_context_set_resumption_key(utp_context_t* context, const uint8_t root_key[32]);
/** @brief 完整替换全包混淆 keyset；仅 `UTP_ENABLE_WIRE_OBFUSCATION=ON` 构建支持，调用者须串行使用 Context。 */
UTP_API utp_status_t utp_context_set_obfuscation_keyset(utp_context_t*                    context,
                                                         const utp_obfuscation_keyset_t* keyset);
/** @brief 发起异步主动连接，建连结果通过回调报告。 */
UTP_API utp_status_t utp_context_connect(utp_context_t* context, const utp_connect_options_t* options);
/** @brief 基于会话票据发起非加密 0-RTT 建连；早数据固定写入客户端首个双向流，可能被重放。 */
UTP_API utp_status_t utp_context_connect_0rtt(utp_context_t* context, const utp_connect_0rtt_options_t* options);
/** @brief 异步注册当前 Context 到 NTRS；注册结果及后续保活失效均通过 @p callback 通知，重复调用会更新已有注册。 */
UTP_API utp_status_t utp_context_register_ntrs(utp_context_t* context, const utp_ntrs_register_options_t* options,
                                              utp_on_ntrs_register_fn callback, void* user_data);
/** @brief 设置应用层维护的 UPnP UDP 映射；只复制映射值，不创建、续租或删除路由器映射。NULL/0 清空。 */
UTP_API utp_status_t utp_context_set_ntrs_upnp_mappings(utp_context_t* context, const utp_ntrs_upnp_mapping_t* mappings,
                                                        size_t mapping_count);
/** @brief 异步反注册当前 Context；收到 UNREGISTERED 后清除本地 NTRS 关联并调用 @p callback。 */
UTP_API utp_status_t utp_context_unregister_ntrs(utp_context_t* context, utp_on_ntrs_unregistered_fn callback,
                                                 void* user_data);
/** @brief 立即尝试将 Context 缓存的 OBSERVED_ADDRESS 样本批量上报给已注册 NTRS。 */
UTP_API utp_status_t utp_context_update_address(utp_context_t* context);
/** @brief 接受一个已通过 on_new_connection 回调的 pending 被动连接。 */
UTP_API utp_status_t utp_context_accept(utp_context_t* context);

#ifdef __cplusplus
}
#endif

#include <utp/connection.h>
#include <utp/stream.h>

#endif  // EULAR_UTP_CONTEXT_H
