#include "connection/send_buffer.h"

#include <assert.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

static bool utp_send_buffer_aligned_size(size_t size, size_t* out_size)
{
#if defined(_MSC_VER)
    const size_t alignment = _Alignof(long double);
#else
    const size_t alignment = _Alignof(max_align_t);
#endif
    const size_t remainder = size % alignment;

    assert(out_size != NULL);
    if (remainder == 0u) {
        *out_size = size;
        return true;
    }
    if (size > SIZE_MAX - (alignment - remainder)) {
        return false;
    }
    *out_size = size + alignment - remainder;
    return true;
}

static utp_internal_error_t utp_send_block_pool_grow(utp_send_block_pool_t* pool)
{
    utp_send_block_slab_t* slab;
    size_t                 storage_size;

    assert(pool != NULL);
    assert(pool->allocator != NULL);
    assert(pool->object_size != 0u);
    assert(pool->blocks_per_slab != 0u);
    if (pool->blocks_per_slab > SIZE_MAX / pool->object_size ||
        pool->allocated_count > SIZE_MAX - pool->blocks_per_slab) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    storage_size = pool->blocks_per_slab * pool->object_size;
    slab         = utp_allocator_alloc(pool->allocator, sizeof(*slab));
    if (slab == NULL) {
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    slab->storage = utp_allocator_alloc(pool->allocator, storage_size);
    if (slab->storage == NULL) {
        utp_allocator_free(pool->allocator, slab);
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    slab->block_count = pool->blocks_per_slab;
    slab->free_count  = pool->blocks_per_slab;
    for (size_t index = 0u; index < slab->block_count; ++index) {
        utp_send_block_t* block = (utp_send_block_t*)(void*)(slab->storage + index * pool->object_size);

        memset(block, 0, offsetof(utp_send_block_t, data));
        block->pool       = pool;
        block->slab       = slab;
        block->free_next  = pool->free_blocks;
        pool->free_blocks = block;
    }
    slab->next             = pool->slabs;
    pool->slabs            = slab;
    pool->free_count      += slab->free_count;
    pool->allocated_count += slab->block_count;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_block_pool_init(utp_send_block_pool_t* pool, const utp_allocator_t* allocator,
                                              uint16_t payload_capacity)
{
    const utp_allocator_t* resolved_allocator;
    size_t                 object_size;
    size_t                 blocks_per_slab;

    if (pool == NULL || payload_capacity == 0u) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    resolved_allocator = utp_allocator_resolve(allocator);
    if (resolved_allocator == NULL ||
        !utp_send_buffer_aligned_size(offsetof(utp_send_block_t, data) + (size_t)payload_capacity, &object_size)) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    blocks_per_slab = UTP_SEND_BLOCK_POOL_SLAB_TARGET_SIZE / object_size;
    if (blocks_per_slab == 0u) {
        blocks_per_slab = 1u;
    }
    *pool                  = (utp_send_block_pool_t){0};
    pool->allocator        = resolved_allocator;
    pool->object_size      = object_size;
    pool->blocks_per_slab  = blocks_per_slab;
    pool->payload_capacity = payload_capacity;
    return UTP_INTERNAL_ERROR_OK;
}

void utp_send_block_pool_cleanup(utp_send_block_pool_t* pool)
{
    utp_send_block_slab_t* slab;

    if (pool == NULL) {
        return;
    }
    slab = pool->slabs;
    while (slab != NULL) {
        utp_send_block_slab_t* next = slab->next;

        utp_allocator_free(pool->allocator, slab->storage);
        utp_allocator_free(pool->allocator, slab);
        slab = next;
    }
    *pool = (utp_send_block_pool_t){0};
}

utp_internal_error_t utp_send_block_pool_acquire(utp_send_block_pool_t* pool, uint16_t capacity,
                                                 utp_send_block_t** out_block)
{
    utp_send_block_t*    block;
    utp_internal_error_t error;

    if (out_block != NULL) {
        *out_block = NULL;
    }
    if (pool == NULL || out_block == NULL || pool->allocator == NULL || capacity == 0u ||
        capacity > pool->payload_capacity) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (pool->free_blocks == NULL) {
        error = utp_send_block_pool_grow(pool);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    block = pool->free_blocks;
    assert(block != NULL);
    assert(block->slab != NULL);
    assert(block->slab->free_count != 0u);
    pool->free_blocks = block->free_next;
    --pool->free_count;
    --block->slab->free_count;
    block->free_next     = NULL;
    block->stream_offset = 0u;
    block->ref_count     = 1u;
    block->capacity      = capacity;
    block->data_length   = 0u;
    block->in_use        = true;
    *out_block           = block;
    return UTP_INTERNAL_ERROR_OK;
}

bool utp_send_block_ref(utp_send_block_t* block)
{
    if (block == NULL || !block->in_use || block->ref_count == UINT32_MAX) {
        return false;
    }
    ++block->ref_count;
    return true;
}

void utp_send_block_release(utp_send_block_t* block)
{
    utp_send_block_pool_t* pool;

    if (block == NULL || !block->in_use || block->ref_count == 0u) {
        return;
    }
    --block->ref_count;
    if (block->ref_count != 0u) {
        return;
    }
    pool = block->pool;
    assert(pool != NULL);
    assert(block->slab != NULL);
    block->stream_offset = 0u;
    block->capacity      = 0u;
    block->data_length   = 0u;
    block->in_use        = false;
    block->free_next     = pool->free_blocks;
    pool->free_blocks    = block;
    ++pool->free_count;
    ++block->slab->free_count;
}

static utp_internal_error_t utp_send_segment_pool_grow(utp_send_segment_pool_t* pool)
{
    utp_send_segment_slab_t* slab;
    size_t                   storage_size;

    assert(pool != NULL);
    assert(pool->allocator != NULL);
    assert(pool->segments_per_slab != 0u);
    if (pool->segments_per_slab > SIZE_MAX / sizeof(*slab->segments) ||
        pool->allocated_count > SIZE_MAX - pool->segments_per_slab) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    storage_size = pool->segments_per_slab * sizeof(*slab->segments);
    slab         = utp_allocator_alloc(pool->allocator, sizeof(*slab));
    if (slab == NULL) {
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    slab->segments = utp_allocator_alloc(pool->allocator, storage_size);
    if (slab->segments == NULL) {
        utp_allocator_free(pool->allocator, slab);
        return UTP_INTERNAL_ERROR_NOMEM;
    }
    slab->segment_count = pool->segments_per_slab;
    slab->free_count    = pool->segments_per_slab;
    for (size_t index = 0u; index < slab->segment_count; ++index) {
        utp_send_segment_t* segment = &slab->segments[index];

        *segment            = (utp_send_segment_t){0};
        segment->pool       = pool;
        segment->slab       = slab;
        segment->free_next  = pool->free_segments;
        pool->free_segments = segment;
    }
    slab->next             = pool->slabs;
    pool->slabs            = slab;
    pool->free_count      += slab->free_count;
    pool->allocated_count += slab->segment_count;
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_send_segment_pool_init(utp_send_segment_pool_t* pool, const utp_allocator_t* allocator)
{
    const utp_allocator_t* resolved_allocator;
    size_t                 segments_per_slab;

    if (pool == NULL) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    resolved_allocator = utp_allocator_resolve(allocator);
    if (resolved_allocator == NULL) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    segments_per_slab = UTP_SEND_BLOCK_POOL_SLAB_TARGET_SIZE / sizeof(utp_send_segment_t);
    if (segments_per_slab == 0u) {
        segments_per_slab = 1u;
    }
    *pool                   = (utp_send_segment_pool_t){0};
    pool->allocator         = resolved_allocator;
    pool->segments_per_slab = segments_per_slab;
    return UTP_INTERNAL_ERROR_OK;
}

void utp_send_segment_pool_cleanup(utp_send_segment_pool_t* pool)
{
    utp_send_segment_slab_t* slab;

    if (pool == NULL) {
        return;
    }
    slab = pool->slabs;
    while (slab != NULL) {
        utp_send_segment_slab_t* next = slab->next;

        utp_allocator_free(pool->allocator, slab->segments);
        utp_allocator_free(pool->allocator, slab);
        slab = next;
    }
    *pool = (utp_send_segment_pool_t){0};
}

utp_internal_error_t utp_send_segment_pool_acquire(utp_send_segment_pool_t* pool, utp_send_segment_t** out_segment)
{
    utp_send_segment_t*  segment;
    utp_internal_error_t error;

    if (out_segment != NULL) {
        *out_segment = NULL;
    }
    if (pool == NULL || out_segment == NULL || pool->allocator == NULL) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (pool->free_segments == NULL) {
        error = utp_send_segment_pool_grow(pool);
        if (error != UTP_INTERNAL_ERROR_OK) {
            return error;
        }
    }
    segment = pool->free_segments;
    assert(segment != NULL);
    assert(segment->slab != NULL);
    assert(segment->slab->free_count != 0u);
    pool->free_segments = segment->free_next;
    --pool->free_count;
    --segment->slab->free_count;
    segment->free_next     = NULL;
    segment->block         = NULL;
    segment->stream_offset = 0u;
    segment->length        = 0u;
    segment->ref_count     = 1u;
    segment->block_offset  = 0u;
    segment->fin           = false;
    segment->in_use        = true;
    *out_segment           = segment;
    return UTP_INTERNAL_ERROR_OK;
}

bool utp_send_segment_ref(utp_send_segment_t* segment)
{
    if (segment == NULL || !segment->in_use || segment->ref_count == UINT32_MAX) {
        return false;
    }
    ++segment->ref_count;
    return true;
}

void utp_send_segment_release(utp_send_segment_t* segment)
{
    utp_send_segment_pool_t* pool;

    if (segment == NULL || !segment->in_use || segment->ref_count == 0u) {
        return;
    }
    --segment->ref_count;
    if (segment->ref_count != 0u) {
        return;
    }
    if (segment->block != NULL) {
        utp_send_block_release(segment->block);
    }
    pool = segment->pool;
    assert(pool != NULL);
    assert(segment->slab != NULL);
    segment->block         = NULL;
    segment->stream_offset = 0u;
    segment->length        = 0u;
    segment->block_offset  = 0u;
    segment->fin           = false;
    segment->in_use        = false;
    segment->free_next     = pool->free_segments;
    pool->free_segments    = segment;
    ++pool->free_count;
    ++segment->slab->free_count;
}
