#ifndef EULAR_UTP_INTERNAL_OBFUSCATION_H
#define EULAR_UTP_INTERNAL_OBFUSCATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <utp/context.h>

#include "socket/address.h"
#include "util/error.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Slots 0 and 15 only absorb keyset rotation; sender selects 1..14. */
#define UTP_OBFUSCATION_SENDABLE_SLOT_COUNT (UTP_OBFUSCATION_KEYSET_SLOT_COUNT - 2u)

void utp_obfuscation_default_keyset(utp_obfuscation_keyset_t* keyset);

uint8_t utp_obfuscation_select(const utp_address_t* peer, uint64_t packet_number);

/* Copies one contiguous wire range while applying the packet-wide mask at @p wire_offset. */
utp_internal_error_t utp_obfuscation_copy(uint8_t* destination, const uint8_t* source, size_t length,
                                          size_t wire_offset, const utp_obfuscation_keyset_t* keyset,
                                          uint8_t seed_slot, uint8_t wire_selector);

utp_internal_error_t utp_obfuscation_apply(uint8_t* packet, size_t packet_length,
                                           const utp_obfuscation_keyset_t* keyset, uint8_t seed_slot,
                                           uint8_t wire_selector);

/* Reverses an obfuscated non-NAT packet in place and validates its canonical fixed header. */
bool utp_obfuscation_decode(uint8_t* packet, size_t packet_length, const utp_obfuscation_keyset_t* keyset);

#ifdef __cplusplus
}
#endif

#endif  // EULAR_UTP_INTERNAL_OBFUSCATION_H
