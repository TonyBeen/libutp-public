#ifndef EULAR_UTP_CONNECTION_SEND_BUFFER_H
#define EULAR_UTP_CONNECTION_SEND_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "queue.h"
#include "util/allocator.h"
#include "util/error.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UTP_SEND_BLOCK_POOL_SLAB_TARGET_SIZE (64u * 1024u)

typedef struct utp_send_block_pool   utp_send_block_pool_t;
typedef struct utp_send_segment_pool utp_send_segment_pool_t;
typedef struct utp_send_block_slab   utp_send_block_slab_t;
typedef struct utp_send_segment_slab utp_send_segment_slab_t;

typedef struct utp_send_block {
    TAILQ_ENTRY(utp_send_block) stream_next;
    struct utp_send_block* free_next;
    utp_send_block_pool_t* pool;           // 所属 Context 或测试连接池，不拥有
    utp_send_block_slab_t* slab;           // 所属稳定 slab，不拥有
    uint64_t               stream_offset;  // data[0] 对应的 Stream 偏移
    uint32_t               ref_count;      // Stream 链、segment 和 acquire view 的持有数
    uint16_t               capacity;       // 本次借出冻结的可写业务容量
    uint16_t               data_length;    // data[] 内已经提交的业务字节数
    bool                   in_use;
    uint8_t                data[1];  // 与头部连续分配的尾随业务存储
} utp_send_block_t;

TAILQ_HEAD(utp_send_block_tailq, utp_send_block);

struct utp_send_block_slab {
    utp_send_block_slab_t* next;
    uint8_t*               storage;
    size_t                 block_count;
    size_t                 free_count;
};

struct utp_send_block_pool {
    const utp_allocator_t* allocator;  // 不拥有
    utp_send_block_slab_t* slabs;
    utp_send_block_t*      free_blocks;
    size_t                 allocated_count;
    size_t                 free_count;
    size_t                 object_size;
    size_t                 blocks_per_slab;
    uint16_t               payload_capacity;  // 物理 data[] 容量，所有 Connection 共用
};

typedef struct utp_send_segment {
    struct utp_send_segment* free_next;
    utp_send_segment_pool_t* pool;           // 所属 Context 池，不拥有
    utp_send_segment_slab_t* slab;           // 所属稳定 slab，不拥有
    utp_send_block_t*        block;          // 业务字节所在 block，持有一份 block 引用
    uint64_t                 stream_offset;  // 精确可靠发送范围起点
    uint32_t                 length;         // 精确可靠发送范围长度
    uint32_t                 ref_count;      // PacketOut / transmission attempt 持有数
    uint16_t                 block_offset;   // 相对 block.data[] 的起始位置
    bool                     fin;
    bool                     in_use;
} utp_send_segment_t;

struct utp_send_segment_slab {
    utp_send_segment_slab_t* next;
    utp_send_segment_t*      segments;
    size_t                   segment_count;
    size_t                   free_count;
};

struct utp_send_segment_pool {
    const utp_allocator_t*   allocator;  // 不拥有
    utp_send_segment_slab_t* slabs;
    utp_send_segment_t*      free_segments;
    size_t                   allocated_count;
    size_t                   free_count;
    size_t                   segments_per_slab;
};

utp_internal_error_t utp_send_block_pool_init(utp_send_block_pool_t* pool, const utp_allocator_t* allocator,
                                              uint16_t payload_capacity);
void                 utp_send_block_pool_cleanup(utp_send_block_pool_t* pool);
utp_internal_error_t utp_send_block_pool_acquire(utp_send_block_pool_t* pool, uint16_t capacity,
                                                 utp_send_block_t** out_block);
bool                 utp_send_block_ref(utp_send_block_t* block);
void                 utp_send_block_release(utp_send_block_t* block);

utp_internal_error_t utp_send_segment_pool_init(utp_send_segment_pool_t* pool, const utp_allocator_t* allocator);
void                 utp_send_segment_pool_cleanup(utp_send_segment_pool_t* pool);
utp_internal_error_t utp_send_segment_pool_acquire(utp_send_segment_pool_t* pool, utp_send_segment_t** out_segment);
bool                 utp_send_segment_ref(utp_send_segment_t* segment);
void                 utp_send_segment_release(utp_send_segment_t* segment);

#ifdef __cplusplus
}
#endif

#endif  // EULAR_UTP_CONNECTION_SEND_BUFFER_H
