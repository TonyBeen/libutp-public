#include "proto/obfuscation.h"

#include <assert.h>
#include <string.h>

#include "proto/proto.h"

static const uint8_t k_default_keyset[UTP_OBFUSCATION_KEYSET_SLOT_COUNT][UTP_OBFUSCATION_SEED_SIZE] = {
    {0x8eu, 0x21u, 0x5au, 0xc4u, 0x13u, 0x6fu, 0x98u, 0x02u, 0xb7u, 0x4du, 0xe0u, 0x39u, 0x76u, 0xacu, 0x55u, 0x1bu},
    {0x32u, 0xd9u, 0x70u, 0x0fu, 0xa5u, 0x48u, 0xceu, 0x81u, 0x1du, 0xf4u, 0x67u, 0xb2u, 0x09u, 0x5cu, 0x93u, 0xe8u},
    {0xc7u, 0x04u, 0xadu, 0x58u, 0x96u, 0x2bu, 0xf1u, 0x3eu, 0x64u, 0xd0u, 0x17u, 0x8au, 0xb5u, 0x49u, 0xecu, 0x20u},
    {0x5du, 0xb8u, 0x16u, 0xe3u, 0x2cu, 0x91u, 0x4au, 0xf7u, 0x08u, 0xc6u, 0x73u, 0x9eu, 0x35u, 0xd4u, 0x6bu, 0xa0u},
    {0xf2u, 0x6cu, 0x83u, 0x19u, 0xd7u, 0x40u, 0xaeu, 0x65u, 0x0bu, 0x94u, 0x3fu, 0xc1u, 0x78u, 0x25u, 0xedu, 0x56u},
    {0x0au, 0xe5u, 0x4cu, 0xb1u, 0x7du, 0x26u, 0x90u, 0xdfu, 0x53u, 0x18u, 0xa7u, 0x68u, 0xcdu, 0x34u, 0xf9u, 0x82u},
    {0x9bu, 0x47u, 0xf0u, 0x2du, 0x61u, 0xceu, 0x85u, 0x3au, 0xd8u, 0x14u, 0x6eu, 0xb9u, 0x05u, 0x7cu, 0xa2u, 0x59u},
    {0x44u, 0x9fu, 0x28u, 0xd6u, 0x71u, 0x0cu, 0xb3u, 0xeau, 0x5fu, 0x86u, 0x1au, 0xc8u, 0x39u, 0xf5u, 0x62u, 0x0du},
    {0xd1u, 0x3bu, 0xa4u, 0x75u, 0x0eu, 0x98u, 0x46u, 0xc2u, 0x6du, 0xf8u, 0x20u, 0x5bu, 0xb0u, 0x17u, 0xecu, 0x94u},
    {0x67u, 0xc0u, 0x1fu, 0x8du, 0x52u, 0xe9u, 0x34u, 0xabu, 0x79u, 0x06u, 0xd5u, 0x4eu, 0x91u, 0x2au, 0xf3u, 0x68u},
    {0x24u, 0x7au, 0xd3u, 0x0bu, 0xbcu, 0x56u, 0x89u, 0xe1u, 0x3du, 0xa6u, 0x4fu, 0x10u, 0xc9u, 0x75u, 0x2eu, 0x98u},
    {0xb6u, 0x0du, 0x94u, 0x63u, 0x1eu, 0xc7u, 0x38u, 0xfau, 0x85u, 0x29u, 0xdeu, 0x47u, 0x70u, 0xabu, 0x15u, 0xecu},
    {0x7fu, 0xe2u, 0x49u, 0xa0u, 0x36u, 0x8cu, 0xd1u, 0x5bu, 0x0fu, 0xb4u, 0x68u, 0x95u, 0x2cu, 0xf6u, 0x13u, 0xcdu},
    {0x18u, 0xb5u, 0x6eu, 0xd4u, 0x41u, 0x9au, 0x27u, 0xf0u, 0xceu, 0x53u, 0x0du, 0x86u, 0x79u, 0x34u, 0xebu, 0x62u},
    {0xe8u, 0x31u, 0x7cu, 0x05u, 0xadu, 0x64u, 0x92u, 0x3fu, 0x50u, 0xcbu, 0x16u, 0xf9u, 0x47u, 0x80u, 0x2du, 0xb6u},
    {0x4fu, 0x96u, 0x20u, 0xdbu, 0x75u, 0x0au, 0xc4u, 0x38u, 0xe7u, 0x51u, 0x8bu, 0x14u, 0xf2u, 0x6du, 0xa9u, 0x03u},
};

static uint64_t utp_obfuscation_mix64(uint64_t value)
{
    value ^= value >> 30u;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27u;
    value *= UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31u);
}

static uint64_t utp_obfuscation_load_be64(const uint8_t bytes[8])
{
    return ((uint64_t)bytes[0] << 56u) | ((uint64_t)bytes[1] << 48u) | ((uint64_t)bytes[2] << 40u) |
           ((uint64_t)bytes[3] << 32u) | ((uint64_t)bytes[4] << 24u) | ((uint64_t)bytes[5] << 16u) |
           ((uint64_t)bytes[6] << 8u) | (uint64_t)bytes[7];
}

static uint64_t utp_obfuscation_hash_byte(uint64_t hash, uint8_t value)
{
    return (hash ^ value) * UINT64_C(1099511628211);
}

static uint64_t utp_obfuscation_hash_u32(uint64_t hash, uint32_t value)
{
    for (uint8_t shift = 24u;; shift = (uint8_t)(shift - 8u)) {
        hash = utp_obfuscation_hash_byte(hash, (uint8_t)(value >> shift));
        if (shift == 0u) {
            return hash;
        }
    }
}

static uint64_t utp_obfuscation_hash_u64(uint64_t hash, uint64_t value)
{
    for (uint8_t shift = 56u;; shift = (uint8_t)(shift - 8u)) {
        hash = utp_obfuscation_hash_byte(hash, (uint8_t)(value >> shift));
        if (shift == 0u) {
            return hash;
        }
    }
}

static uint8_t utp_obfuscation_expand_byte(const uint8_t seed[UTP_OBFUSCATION_SEED_SIZE], size_t offset)
{
    uint64_t state = utp_obfuscation_load_be64(seed) ^
                     ((utp_obfuscation_load_be64(seed + 8u) << 29u) |
                      (utp_obfuscation_load_be64(seed + 8u) >> 35u));

    state ^= ((uint64_t)offset + UINT64_C(1)) * UINT64_C(0x9e3779b97f4a7c15);
    state = utp_obfuscation_mix64(state);
    return (uint8_t)(state >> ((offset & 7u) * 8u));
}

static bool utp_obfuscation_header_valid(const uint8_t* packet, size_t packet_length)
{
    utp_packet_header_t header;

    if (utp_proto_decode_header(&header, packet, packet_length) != UTP_INTERNAL_ERROR_OK || header.reserve != 0u ||
        header.payload_length != packet_length - UTP_PACKET_HEADER_SIZE || header.type < UTP_PACKET_TYPE_INITIAL ||
        header.type > UTP_PACKET_TYPE_RENDEZVOUS) {
        return false;
    }
    return true;
}

void utp_obfuscation_default_keyset(utp_obfuscation_keyset_t* keyset)
{
    assert(keyset != NULL);
    memcpy(keyset->seeds, k_default_keyset, sizeof(k_default_keyset));
    keyset->epoch = 0u;
}

uint8_t utp_obfuscation_select(const utp_address_t* peer, uint64_t packet_number)
{
    uint64_t hash = UINT64_C(1469598103934665603);
    size_t   address_length;

    if (peer == NULL || packet_number == 0u ||
        (peer->family != UTP_ADDRESS_FAMILY_IPV4 && peer->family != UTP_ADDRESS_FAMILY_IPV6)) {
        return 0u;
    }
    address_length = peer->family == UTP_ADDRESS_FAMILY_IPV4 ? 4u : 16u;
    hash           = utp_obfuscation_hash_byte(hash, peer->family);
    for (size_t index = 0u; index < address_length; ++index) {
        hash = utp_obfuscation_hash_byte(hash, peer->address[index]);
    }
    hash = utp_obfuscation_hash_byte(hash, (uint8_t)(peer->port >> 8u));
    hash = utp_obfuscation_hash_byte(hash, (uint8_t)peer->port);
    hash = utp_obfuscation_hash_u32(hash, peer->scope_id);
    hash = utp_obfuscation_hash_u64(hash, packet_number);
    static const uint8_t domain[] = "utp-wire-selector-v1";
    for (size_t index = 0u; index < sizeof(domain) - 1u; ++index) {
        hash = utp_obfuscation_hash_byte(hash, domain[index]);
    }
    return (uint8_t)(1u + hash % UTP_OBFUSCATION_SENDABLE_SLOT_COUNT);
}

utp_internal_error_t utp_obfuscation_copy(uint8_t* destination, const uint8_t* source, size_t length,
                                          size_t wire_offset, const utp_obfuscation_keyset_t* keyset,
                                          uint8_t seed_slot, uint8_t wire_selector)
{
    if (destination == NULL || source == NULL || keyset == NULL ||
        seed_slot >= UTP_OBFUSCATION_KEYSET_SLOT_COUNT || wire_selector == 0u ||
        wire_selector >= UTP_OBFUSCATION_KEYSET_SLOT_COUNT) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    if (length > SIZE_MAX - wire_offset) {
        return UTP_INTERNAL_ERROR_OVERFLOW;
    }
    for (size_t index = 0u; index < length; ++index) {
        const size_t wire_index = wire_offset + index;
        const uint8_t mask = wire_index == UTP_PACKET_HEADER_SIZE - 1u
                                 ? wire_selector
                                 : utp_obfuscation_expand_byte(keyset->seeds[seed_slot], wire_index);

        destination[index] = source[index] ^ mask;
    }
    return UTP_INTERNAL_ERROR_OK;
}

utp_internal_error_t utp_obfuscation_apply(uint8_t* packet, size_t packet_length,
                                           const utp_obfuscation_keyset_t* keyset, uint8_t seed_slot,
                                           uint8_t wire_selector)
{
    if (packet == NULL || packet_length < UTP_PACKET_HEADER_SIZE) {
        return UTP_INTERNAL_ERROR_INVALID_ARGUMENT;
    }
    return utp_obfuscation_copy(packet, packet, packet_length, 0u, keyset, seed_slot, wire_selector);
}

bool utp_obfuscation_decode(uint8_t* packet, size_t packet_length, const utp_obfuscation_keyset_t* keyset)
{
    uint8_t candidates[3];
    uint8_t candidate_count = 0u;
    uint8_t selector;

    if (packet == NULL || keyset == NULL || packet_length < UTP_PACKET_HEADER_SIZE) {
        return false;
    }
    selector = packet[UTP_PACKET_HEADER_SIZE - 1u];
    if (selector == 0u || selector >= UTP_OBFUSCATION_KEYSET_SLOT_COUNT) {
        return false;
    }
    candidates[candidate_count++] = selector;
    candidates[candidate_count++] = (uint8_t)(selector - 1u);
    if (selector + 1u < UTP_OBFUSCATION_KEYSET_SLOT_COUNT) {
        candidates[candidate_count++] = (uint8_t)(selector + 1u);
    }
    for (uint8_t index = 0u; index < candidate_count; ++index) {
        if (utp_obfuscation_apply(packet, packet_length, keyset, candidates[index], selector) != UTP_INTERNAL_ERROR_OK) {
            return false;
        }
        if (utp_obfuscation_header_valid(packet, packet_length)) {
            return true;
        }
        (void)utp_obfuscation_apply(packet, packet_length, keyset, candidates[index], selector);
    }
    return false;
}
