#ifndef EULAR_UTP_CONNECTION_H
#define EULAR_UTP_CONNECTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <utp/export.h>
#include <utp/status.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct utp_connection utp_connection_t;
typedef struct utp_stream     utp_stream_t;

typedef enum utp_stream_type {
    UTP_STREAM_TYPE_BIDIRECTIONAL = 0,
    UTP_STREAM_TYPE_UNIDIRECTIONAL,
    UTP_STREAM_TYPE_ALL = 0xff
} utp_stream_type_t;

#define UTP_CONNECTION_REMOTE_HOST_MAX_LENGTH 46u

/** @brief 连接的稳定描述信息；remote_host 为以 NUL 结尾的 IPv4 或 IPv6 文本。 */
typedef struct utp_connection_description {
    uint32_t local_cid;                                           // 本端连接 ID
    uint32_t peer_cid;                                            // 对端连接 ID
    char     remote_host[UTP_CONNECTION_REMOTE_HOST_MAX_LENGTH];  // NUL 结尾的对端 IP 文本
    uint16_t remote_port;                                         // 对端主机字节序端口号
} utp_connection_description_t;

/** @brief 连接当前的传输状态。 */
typedef enum utp_connection_transport_state {
    UTP_CONNECTION_TRANSPORT_STATE_NEW = 0,
    UTP_CONNECTION_TRANSPORT_STATE_INITIAL_SENT,
    UTP_CONNECTION_TRANSPORT_STATE_CONNECTED,
    UTP_CONNECTION_TRANSPORT_STATE_CLOSING,
    UTP_CONNECTION_TRANSPORT_STATE_DRAINING,
    UTP_CONNECTION_TRANSPORT_STATE_CLOSED,
} utp_connection_transport_state_t;

/** @brief 当前发送受限原因位图；可同时包含多个原因。 */
typedef enum utp_connection_transmission_limit {
    UTP_CONNECTION_TRANSMISSION_LIMIT_NONE         = 0u,
    UTP_CONNECTION_TRANSMISSION_LIMIT_APPLICATION  = 1u << 0u,  // 没有待发送的 STREAM payload
    UTP_CONNECTION_TRANSMISSION_LIMIT_CONGESTION   = 1u << 1u,  // 待发包受 cwnd 限制
    UTP_CONNECTION_TRANSMISSION_LIMIT_PACING       = 1u << 2u,  // 待发包等待 pacer 放行
    UTP_CONNECTION_TRANSMISSION_LIMIT_FLOW_CONTROL = 1u << 3u,  // 待发送 STREAM payload 受对端额度限制
} utp_connection_transmission_limit_t;

/** @brief 连接运行统计快照；时间单位为 us，带宽单位为 bytes/s。 */
typedef struct utp_connection_statistic {
    uint16_t pmtu;                                      // 当前路径 MTU，单位 bytes
    uint64_t rtt;                                       // 平滑 RTT，单位 us
    uint64_t rttvar;                                    // RTT 方差，单位 us
    uint64_t bw_estimate;                               // 兼容字段：当前拥塞控制给出的 pacing 速率，单位 bytes/s
    uint64_t rx_bytes;                                  // 已认证且非重复的接收 UTP wire 字节数
    uint64_t tx_bytes;                                  // 实际发送的 UTP wire 字节数，含重传
    uint64_t rtx_bytes;                                 // 实际重传的 UTP wire 字节数
    uint64_t scheduler_select_total;                    // 流调度器总选择次数
    uint64_t scheduler_select_strict;                   // Strict 模式选择次数
    uint64_t scheduler_select_drr;                      // DRR 模式选择次数
    uint64_t scheduler_strict_aging_promoted;           // Strict 老化提升次数
    uint64_t scheduler_mode_switches;                   // 调度模式切换次数
    uint64_t scheduler_drr_refills;                     // DRR 配额补充次数
    uint64_t scheduler_drr_consumes;                    // DRR 配额消耗次数
    uint64_t stream_acked_bytes;                        // 已被对端 ACK 确认的唯一非空 STREAM payload 字节数
    uint64_t min_rtt;                                   // 历史最小 RTT，单位 us
    uint64_t rto;                                       // 当前重传超时，单位 us
    uint64_t bytes_in_flight;                           // 当前已发送未确认的 UTP wire 字节数
    uint64_t congestion_window;                         // 当前拥塞窗口，单位 bytes
    uint64_t pacing_rate;                               // 当前拥塞控制给出的 pacing 速率，单位 bytes/s
    uint64_t queued_send_bytes;                         // 已构造且等待实际发送的 UTP wire 字节数
    uint64_t peer_send_credit;                          // 对端连接级额度中仍可用于新 STREAM payload 的字节数
    uint64_t original_transmitted_bytes;                // 首次实际发送的 UTP wire 字节数
    uint64_t retransmitted_wire_bytes;                  // 重传实际发送的 UTP wire 字节数
    uint64_t acknowledged_wire_bytes;                   // 被 ACK 确认的唯一受跟踪 UTP wire 字节数
    uint64_t packet_threshold_loss_packets;             // 首次仅按包号阈值判丢的逻辑包数
    uint64_t packet_threshold_loss_bytes;               // 首次仅按包号阈值判丢的 wire 字节数
    uint64_t time_threshold_loss_packets;               // 首次仅按时间阈值判丢的逻辑包数
    uint64_t time_threshold_loss_bytes;                 // 首次仅按时间阈值判丢的 wire 字节数
    uint64_t combined_threshold_loss_packets;           // 首次同时满足两个阈值判丢的逻辑包数
    uint64_t combined_threshold_loss_bytes;             // 首次同时满足两个阈值判丢的 wire 字节数
    uint64_t spurious_packet_threshold_loss_packets;    // 被原始包迟到 ACK 证伪的包号阈值判丢数
    uint64_t spurious_packet_threshold_loss_bytes;      // 被原始包迟到 ACK 证伪的包号阈值判丢字节数
    uint64_t spurious_time_threshold_loss_packets;      // 被原始包迟到 ACK 证伪的时间阈值判丢数
    uint64_t spurious_time_threshold_loss_bytes;        // 被原始包迟到 ACK 证伪的时间阈值判丢字节数
    uint64_t spurious_combined_threshold_loss_packets;  // 被原始包迟到 ACK 证伪的双阈值判丢数
    uint64_t spurious_combined_threshold_loss_bytes;    // 被原始包迟到 ACK 证伪的双阈值判丢字节数
    uint64_t reorder_depth_max;                         // 迟到原始 ACK 的最大乱序深度
    uint64_t reorder_depth_p50;                         // 迟到原始 ACK 乱序深度 P50，精确到 1 个包号，超过 255 饱和
    uint64_t reorder_depth_p95;                         // 迟到原始 ACK 乱序深度 P95，精确到 1 个包号，超过 255 饱和
    uint64_t late_ack_delay_max;                        // 首次判丢到原始包迟到 ACK 的最大时间，单位 us
    uint64_t late_ack_delay_p50;                        // 首次判丢到原始包迟到 ACK 的 P50 时间，单位 us，2 的幂分桶下界
    uint64_t late_ack_delay_p95;                        // 首次判丢到原始包迟到 ACK 的 P95 时间，单位 us，2 的幂分桶下界
    uint64_t recovery_epoch_count;                      // 发送侧触发拥塞恢复 epoch 的次数
    uint64_t last_loss_cutback_cwnd_before;             // 最近一次 cutback 前 cwnd，单位 bytes
    uint64_t last_loss_cutback_cwnd_after;              // 最近一次 cutback 后 cwnd，单位 bytes
    uint64_t last_loss_cutback_recovery_window_before;  // 最近一次 cutback 前恢复窗口，非 BBR 为 0，单位 bytes
    uint64_t last_loss_cutback_recovery_window_after;   // 最近一次 cutback 后恢复窗口，非 BBR 为 0，单位 bytes
    uint64_t last_loss_cutback_pacing_rate_before;      // 最近一次 cutback 前 pacing 速率，单位 bytes/s
    uint64_t last_loss_cutback_pacing_rate_after;       // 最近一次 cutback 后 pacing 速率，单位 bytes/s
    uint64_t app_limited_events;                        // 进入应用数据不足状态的次数
    uint64_t flow_control_limited_events;               // 进入流控受限状态的次数
    uint64_t cwnd_limited_events;                       // 进入拥塞窗口受限状态的次数
    uint64_t pacer_limited_events;                      // 进入 pacing 受限状态的次数
    utp_connection_transport_state_t transport_state;   // 连接传输状态
    uint32_t transmission_limit_reasons;  // utp_connection_transmission_limit_t 位图，仅 CONNECTED 状态有效
} utp_connection_statistic_t;

/** @brief 对端首次创建流时同步调用；Connection 和 Stream 均为借用指针，仅在其所属对象存续期间有效。 */
typedef void (*utp_on_incoming_stream_fn)(utp_connection_t* connection, utp_stream_t* stream, void* user_data);
/** @brief 本地恢复状态缓存就绪时同步调用；回调内可通过 utp_connection_export_session_token() 导出。 */
typedef void (*utp_on_session_token_ready_fn)(utp_connection_t* connection, void* user_data);

/** @brief 发起连接关闭；发送错误通过 Context 的错误回调异步报告。 */
UTP_API void          utp_connection_close(utp_connection_t* connection);
/** @brief 创建本端发起流，并通过 @p out_stream_id 返回流标识。 */
UTP_API utp_status_t  utp_connection_create_stream(utp_connection_t* connection, utp_stream_type_t type,
                                                   uint32_t* out_stream_id);
/** @brief 返回由 Connection 持有的借用流指针，流回收或 Connection 销毁后失效。 */
UTP_API utp_stream_t* utp_connection_get_stream(utp_connection_t* connection, uint32_t stream_id);
/** @brief 设置对端新建流回调；回调在 Context 事件循环线程的入站包处理期间同步执行，传入 NULL 可关闭通知。 */
UTP_API void    utp_connection_set_on_incoming_stream(utp_connection_t* connection, utp_on_incoming_stream_fn callback,
                                                      void* user_data);
/** @brief 设置恢复状态就绪回调；若当前已缓存恢复状态，设置回调时会立即同步通知一次，传入 NULL 可关闭通知。 */
UTP_API void    utp_connection_set_on_session_token_ready(utp_connection_t*             connection,
                                                          utp_on_session_token_ready_fn callback, void* user_data);
/** @brief 判断连接是否处于可读写的 CONNECTED 状态。 */
UTP_API bool    utp_connection_is_connected(const utp_connection_t* connection);
/** @brief 返回指定类型的现存流数；UTP_STREAM_TYPE_ALL 表示全部流，参数无效返回 -1。 */
UTP_API int32_t utp_connection_stream_count(const utp_connection_t* connection, utp_stream_type_t type);
/** @brief 返回当前仍可由本端创建的流数；仅接受双向或单向流类型，参数无效返回 -1。 */
UTP_API int32_t utp_connection_creatable_stream_count(const utp_connection_t* connection, utp_stream_type_t type);
/** @brief 获取连接运行统计快照。 */
UTP_API utp_status_t utp_connection_get_statistic(const utp_connection_t*     connection,
                                                  utp_connection_statistic_t* out_statistic);
/** @brief 获取连接 CID 与对端地址描述。 */
UTP_API utp_status_t utp_connection_get_description(const utp_connection_t*       connection,
                                                    utp_connection_description_t* out_description);
/** @brief 导出最近接收的会话票据；缓冲区不足时返回 OVERFLOW 并给出所需长度。 */
UTP_API utp_status_t utp_connection_export_session_token(const utp_connection_t* connection, uint8_t* buffer,
                                                         size_t capacity, size_t* out_length);

#ifdef __cplusplus
}
#endif

#endif  // EULAR_UTP_CONNECTION_H
