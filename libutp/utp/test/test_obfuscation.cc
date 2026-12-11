#define CATCH_CONFIG_MAIN

#include <array>
#include <cstdint>

#include <catch2/catch.hpp>

extern "C" {
#include "proto/obfuscation.h"
#include "proto/frame.h"
#include "proto/proto.h"
#include "socket/address.h"
}

namespace {

constexpr size_t kPacketLength = UTP_PACKET_HEADER_SIZE + 3u;

static std::array<uint8_t, kPacketLength> make_packet(uint64_t packet_number)
{
    std::array<uint8_t, kPacketLength> packet = {};
    const utp_packet_header_t header = {UINT32_C(101), UINT32_C(202), packet_number, 3u, UTP_PACKET_TYPE_CTRL, 0u};

    REQUIRE(utp_proto_encode_header(packet.data(), packet.size(), &header) == UTP_INTERNAL_ERROR_OK);
    packet[UTP_PACKET_HEADER_SIZE]       = UTP_FRAME_TYPE_PING;
    packet[UTP_PACKET_HEADER_SIZE + 1u]  = UTP_FRAME_TYPE_PADDING;
    packet[UTP_PACKET_HEADER_SIZE + 2u]  = UTP_FRAME_TYPE_PADDING;
    return packet;
}

static uint64_t find_packet_number(const utp_address_t& peer, uint8_t minimum_selector, uint8_t maximum_selector)
{
    for (uint64_t packet_number = 1u; packet_number <= UINT64_C(10000); ++packet_number) {
        const uint8_t selector = utp_obfuscation_select(&peer, packet_number);

        if (selector >= minimum_selector && selector <= maximum_selector) return packet_number;
    }
    FAIL("could not find a selector in the requested range");
    return 0u;
}

static utp_obfuscation_keyset_t advance_keyset(const utp_obfuscation_keyset_t& previous)
{
    utp_obfuscation_keyset_t next = {};

    for (size_t slot = 0u; slot + 1u < UTP_OBFUSCATION_KEYSET_SLOT_COUNT; ++slot) {
        for (size_t index = 0u; index < UTP_OBFUSCATION_SEED_SIZE; ++index) {
            next.seeds[slot][index] = previous.seeds[slot + 1u][index];
        }
    }
    for (size_t index = 0u; index < UTP_OBFUSCATION_SEED_SIZE; ++index) {
        next.seeds[UTP_OBFUSCATION_KEYSET_SLOT_COUNT - 1u][index] =
            static_cast<uint8_t>(previous.seeds[UTP_OBFUSCATION_KEYSET_SLOT_COUNT - 1u][index] ^
                                 static_cast<uint8_t>(UINT8_C(0xa5) + index));
    }
    next.epoch = previous.epoch + 1u;
    return next;
}

}  // namespace

TEST_CASE("obfuscation round trip preserves canonical packet bytes", "[obfuscation]")
{
    utp_obfuscation_keyset_t keyset = {};
    utp_address_t            peer   = {};
    const uint64_t           packet_number = UINT64_C(0x0102030405060708);
    std::array<uint8_t, kPacketLength> packet;
    std::array<uint8_t, kPacketLength> wire;

    REQUIRE(utp_address_parse(&peer, "203.0.113.17", UINT16_C(4711)) == UTP_INTERNAL_ERROR_OK);
    utp_obfuscation_default_keyset(&keyset);
    packet = make_packet(packet_number);
    wire   = packet;
    const uint8_t selector = utp_obfuscation_select(&peer, packet_number);

    REQUIRE(selector >= 1u);
    REQUIRE(selector < UTP_OBFUSCATION_KEYSET_SLOT_COUNT);
    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &keyset, selector, selector) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(wire[UTP_PACKET_HEADER_SIZE - 1u] == selector);
    REQUIRE(wire != packet);
    REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &keyset));
    REQUIRE(wire == packet);
}

TEST_CASE("obfuscation selector is deterministic for IPv4 and IPv6 endpoints", "[obfuscation]")
{
    utp_address_t ipv4 = {};
    utp_address_t ipv6 = {};

    REQUIRE(utp_address_parse(&ipv4, "198.51.100.7", UINT16_C(8080)) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_address_parse(&ipv6, "2001:db8::7", UINT16_C(8080)) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_obfuscation_select(&ipv4, UINT64_C(77)) == utp_obfuscation_select(&ipv4, UINT64_C(77)));
    REQUIRE(utp_obfuscation_select(&ipv6, UINT64_C(77)) == utp_obfuscation_select(&ipv6, UINT64_C(77)));
    REQUIRE(utp_obfuscation_select(&ipv4, 0u) == 0u);
    REQUIRE(utp_obfuscation_select(&ipv6, UINT64_C(77)) >= 1u);
    REQUIRE(utp_obfuscation_select(&ipv6, UINT64_C(77)) < UTP_OBFUSCATION_KEYSET_SLOT_COUNT);
}

TEST_CASE("obfuscation accepts adjacent keyset rotation slots", "[obfuscation]")
{
    utp_obfuscation_keyset_t keyset = {};
    utp_address_t            peer   = {};
    std::array<uint8_t, kPacketLength> packet;
    std::array<uint8_t, kPacketLength> wire;

    REQUIRE(utp_address_parse(&peer, "203.0.113.99", UINT16_C(9000)) == UTP_INTERNAL_ERROR_OK);
    utp_obfuscation_default_keyset(&keyset);
    const uint64_t packet_number = find_packet_number(peer, 2u, UTP_OBFUSCATION_KEYSET_SLOT_COUNT - 2u);
    const uint8_t selector       = utp_obfuscation_select(&peer, packet_number);
    packet                       = make_packet(packet_number);

    wire = packet;
    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &keyset, (uint8_t)(selector - 1u), selector) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &keyset));
    REQUIRE(wire == packet);

    wire = packet;
    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &keyset, (uint8_t)(selector + 1u), selector) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &keyset));
    REQUIRE(wire == packet);
}

TEST_CASE("obfuscation accepts a one-period keyset slide and rejects two", "[obfuscation][rotation]")
{
    utp_obfuscation_keyset_t current = {};
    utp_address_t            peer    = {};
    std::array<uint8_t, kPacketLength> packet;
    std::array<uint8_t, kPacketLength> wire;
    std::array<uint8_t, kPacketLength> rejected_wire;

    REQUIRE(utp_address_parse(&peer, "203.0.113.100", UINT16_C(9001)) == UTP_INTERNAL_ERROR_OK);
    utp_obfuscation_default_keyset(&current);
    const utp_obfuscation_keyset_t next      = advance_keyset(current);
    const utp_obfuscation_keyset_t next_next = advance_keyset(next);
    const uint64_t packet_number = find_packet_number(peer, 3u, UTP_OBFUSCATION_KEYSET_SLOT_COUNT - 3u);
    const uint8_t  selector      = utp_obfuscation_select(&peer, packet_number);

    packet = make_packet(packet_number);
    wire   = packet;
    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &current, selector, selector) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &next));
    REQUIRE(wire == packet);

    wire = packet;
    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &next, selector, selector) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &current));
    REQUIRE(wire == packet);

    wire = packet;
    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &current, selector, selector) == UTP_INTERNAL_ERROR_OK);
    rejected_wire = wire;
    REQUIRE_FALSE(utp_obfuscation_decode(wire.data(), wire.size(), &next_next));
    REQUIRE(wire == rejected_wire);
}

TEST_CASE("obfuscation decodes rotation at both selector boundaries", "[obfuscation][rotation]")
{
    utp_obfuscation_keyset_t current = {};
    utp_address_t peer = {};

    REQUIRE(utp_address_parse(&peer, "203.0.113.100", UINT16_C(9001)) == UTP_INTERNAL_ERROR_OK);
    utp_obfuscation_default_keyset(&current);
    const utp_obfuscation_keyset_t next = advance_keyset(current);
    const utp_obfuscation_keyset_t next_next = advance_keyset(next);

    for (const uint8_t selector : {uint8_t{1}, uint8_t{14}}) {
        INFO("selector=" << static_cast<unsigned>(selector));
        const uint64_t packet_number = find_packet_number(peer, selector, selector);
        const auto packet = make_packet(packet_number);
        auto wire = packet;

        REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &current, selector, selector) == UTP_INTERNAL_ERROR_OK);
        const auto rejected_wire = wire;
        REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &next));
        REQUIRE(wire == packet);

        wire = rejected_wire;
        REQUIRE_FALSE(utp_obfuscation_decode(wire.data(), wire.size(), &next_next));
        REQUIRE(wire == rejected_wire);

        wire = packet;
        REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &next, selector, selector) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_obfuscation_decode(wire.data(), wire.size(), &current));
        REQUIRE(wire == packet);
    }
}

TEST_CASE("obfuscation rejects malformed candidates without mutating input", "[obfuscation]")
{
    utp_obfuscation_keyset_t keyset = {};
    utp_address_t            peer   = {};
    std::array<uint8_t, kPacketLength> packet;
    std::array<uint8_t, kPacketLength> wire;
    std::array<uint8_t, UTP_PACKET_HEADER_SIZE> invalid_selector = {};

    REQUIRE(utp_address_parse(&peer, "192.0.2.40", UINT16_C(7000)) == UTP_INTERNAL_ERROR_OK);
    utp_obfuscation_default_keyset(&keyset);
    packet = make_packet(UINT64_C(321));
    packet[17u] = 2u;  // PayloadLength claims two bytes, while the UDP payload carries three.
    wire        = packet;
    const uint8_t selector = utp_obfuscation_select(&peer, UINT64_C(321));

    REQUIRE(utp_obfuscation_apply(wire.data(), wire.size(), &keyset, selector, selector) == UTP_INTERNAL_ERROR_OK);
    const std::array<uint8_t, kPacketLength> malformed_wire = wire;
    REQUIRE_FALSE(utp_obfuscation_decode(wire.data(), wire.size(), &keyset));
    REQUIRE(wire == malformed_wire);

    invalid_selector[UTP_PACKET_HEADER_SIZE - 1u] = 0u;
    const std::array<uint8_t, UTP_PACKET_HEADER_SIZE> zero_selector = invalid_selector;
    REQUIRE_FALSE(utp_obfuscation_decode(invalid_selector.data(), invalid_selector.size(), &keyset));
    REQUIRE(invalid_selector == zero_selector);

    invalid_selector[UTP_PACKET_HEADER_SIZE - 1u] = UTP_OBFUSCATION_KEYSET_SLOT_COUNT - 1u;
    const std::array<uint8_t, UTP_PACKET_HEADER_SIZE> retired_selector = invalid_selector;
    REQUIRE_FALSE(utp_obfuscation_decode(invalid_selector.data(), invalid_selector.size(), &keyset));
    REQUIRE(invalid_selector == retired_selector);
}
