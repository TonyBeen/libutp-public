#ifndef EULAR_UTP_INTERNAL_PROTO_H
#define EULAR_UTP_INTERNAL_PROTO_H

#include <stddef.h>
#include <stdint.h>

#include "util/error.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UTP_PACKET_HEADER_SIZE 20u
#ifndef UTP_ENABLE_WIRE_OBFUSCATION
#define UTP_ENABLE_WIRE_OBFUSCATION 0
#endif

#define UTP_PROTOCOL_VERSION (UTP_ENABLE_WIRE_OBFUSCATION ? 4u : 3u)
#define UTP_PACKET_MTU_FLOOR   1280u
#define UTP_PACKET_NUMBER_MAX  UINT64_C(0x3fffffffffffffff)

typedef enum utp_packet_type {
    UTP_PACKET_TYPE_NONE             = 0x00,
    UTP_PACKET_TYPE_INITIAL          = 0x01,
    UTP_PACKET_TYPE_HANDSHAKE        = 0x02,
    UTP_PACKET_TYPE_0RTT             = 0x03,
    UTP_PACKET_TYPE_CONNECTION_CLOSE = 0x04,
    UTP_PACKET_TYPE_CTRL             = 0x05,
    UTP_PACKET_TYPE_RENDEZVOUS       = 0x06,
    UTP_PACKET_TYPE_NAT_PROBE        = 0x07
} utp_packet_type_t;

typedef struct utp_packet_header {
    uint32_t scid;            // 发送方连接 ID
    uint32_t dcid;            // 接收方连接 ID
    uint64_t packet_number;   // 单方向递增包号
    uint16_t payload_length;  // payload 字节数，不含固定包头
    uint8_t  type;            // utp_packet_type_t
    uint8_t  reserve;         // 保留位，编码时必须为 0
} utp_packet_header_t;

utp_internal_error_t utp_proto_encode_header(uint8_t* buffer, size_t capacity, const utp_packet_header_t* header);
utp_internal_error_t utp_proto_decode_header(utp_packet_header_t* header, const uint8_t* buffer, size_t length);

#ifdef __cplusplus
}
#endif

#endif  // EULAR_UTP_INTERNAL_PROTO_H
