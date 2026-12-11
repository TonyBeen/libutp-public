#define CATCH_CONFIG_MAIN

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <numeric>

#include <catch2/catch.hpp>

extern "C" {
#include "crypto/crypto.h"
#include "crypto/token.h"
}

namespace {

struct allocation_tracker {
    size_t allocations = 0;
    size_t frees       = 0;
};

void* tracked_alloc(void* user_data, size_t size)
{
    auto* tracker = static_cast<allocation_tracker*>(user_data);
    ++tracker->allocations;
    return std::malloc(size);
}

void* tracked_realloc(void* user_data, void* pointer, size_t size)
{
    auto* tracker = static_cast<allocation_tracker*>(user_data);
    ++tracker->allocations;
    return std::realloc(pointer, size);
}

void tracked_free(void* user_data, void* pointer)
{
    auto* tracker = static_cast<allocation_tracker*>(user_data);
    ++tracker->frees;
    std::free(pointer);
}

}  // namespace

TEST_CASE("crypto generates an X25519 key pair", "[crypto]")
{
    utp_crypto_key_pair_t key_pair = {};

    REQUIRE(utp_crypto_key_pair_generate(&key_pair) == UTP_INTERNAL_ERROR_OK);

    utp_crypto_key_pair_clear(&key_pair);
}

TEST_CASE("X25519 derives equal non-zero shared secrets", "[crypto]")
{
    utp_crypto_key_pair_t                           client        = {};
    utp_crypto_key_pair_t                           server        = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> client_secret = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> server_secret = {};

    REQUIRE(utp_crypto_key_pair_generate(&client) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_key_pair_generate(&server) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_x25519_derive(client_secret.data(), client.private_key, server.public_key) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_x25519_derive(server_secret.data(), server.private_key, client.public_key) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(client_secret == server_secret);
    REQUIRE(std::any_of(client_secret.begin(), client_secret.end(), [](uint8_t value) { return value != 0; }));

    utp_crypto_key_pair_clear(&client);
    utp_crypto_key_pair_clear(&server);
}

TEST_CASE("X25519 matches the RFC 7748 vector", "[crypto]")
{
    const std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> private_key = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
    };
    const std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> peer_public_key = {
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
        0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
    };
    const std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> expected_public_key = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
    };
    const std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> expected_shared_secret = {
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
        0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
    };
    utp_crypto_key_pair_t                           key_pair      = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> shared_secret = {};

    REQUIRE(utp_crypto_key_pair_from_private(&key_pair, private_key.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(std::memcmp(key_pair.public_key, expected_public_key.data(), expected_public_key.size()) == 0);
    REQUIRE(utp_crypto_x25519_derive(shared_secret.data(), key_pair.private_key, peer_public_key.data()) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(shared_secret == expected_shared_secret);

    utp_crypto_key_pair_clear(&key_pair);
}

TEST_CASE("X25519 rejects an all-zero peer public key", "[crypto]")
{
    utp_crypto_key_pair_t                           client          = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> peer_public_key = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> shared_secret   = {};

    REQUIRE(utp_crypto_key_pair_generate(&client) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_x25519_derive(shared_secret.data(), client.private_key, peer_public_key.data()) ==
            UTP_INTERNAL_ERROR_CRYPTO);
    REQUIRE(std::all_of(shared_secret.begin(), shared_secret.end(), [](uint8_t value) { return value == 0; }));

    utp_crypto_key_pair_clear(&client);
}

TEST_CASE("AES-GCM matches the NIST AES-128 vector", "[crypto]")
{
    const std::array<uint8_t, UTP_CRYPTO_AES_128_KEY_SIZE>                            key                 = {};
    const std::array<uint8_t, UTP_CRYPTO_AEAD_NONCE_SIZE>                             nonce               = {};
    const std::array<uint8_t, UTP_CRYPTO_AES_128_KEY_SIZE>                            plaintext           = {};
    const std::array<uint8_t, UTP_CRYPTO_AES_128_KEY_SIZE + UTP_CRYPTO_AEAD_TAG_SIZE> expected_ciphertext = {
        0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78,
        0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf,
    };
    std::array<uint8_t, expected_ciphertext.size()> ciphertext        = {};
    std::array<uint8_t, plaintext.size()>           decoded           = {};
    size_t                                          ciphertext_length = 0u;
    size_t                                          decoded_length    = 0u;

    REQUIRE(utp_crypto_aead_seal_with_nonce(key.data(), key.size(), nonce.data(), plaintext.data(), plaintext.size(),
                                            nullptr, 0u, ciphertext.data(), ciphertext.size(),
                                            &ciphertext_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(ciphertext_length == expected_ciphertext.size());
    REQUIRE(ciphertext == expected_ciphertext);
    REQUIRE(utp_crypto_aead_open_with_nonce(key.data(), key.size(), nonce.data(), ciphertext.data(), ciphertext_length,
                                            nullptr, 0u, decoded.data(), decoded.size(),
                                            &decoded_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(decoded_length == plaintext.size());
    REQUIRE(decoded == plaintext);
}

TEST_CASE("traffic material binds the transcript and isolates directions", "[crypto]")
{
    utp_crypto_key_pair_t                           client        = {};
    utp_crypto_key_pair_t                           server        = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE> shared_secret = {};
    utp_crypto_traffic_material_t                   material      = {};
    utp_crypto_traffic_material_t                   altered       = {};

    REQUIRE(utp_crypto_key_pair_generate(&client) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_key_pair_generate(&server) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_x25519_derive(shared_secret.data(), client.private_key, server.public_key) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_derive_traffic_material(&material, shared_secret.data(), client.public_key, server.public_key,
                                               1001u, 2001u, UTP_CRYPTO_TYPE_AES_GCM_256,
                                               UTP_CRYPTO_AES_256_KEY_SIZE) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_derive_traffic_material(&altered, shared_secret.data(), client.public_key, server.public_key,
                                               1001u, 2002u, UTP_CRYPTO_TYPE_AES_GCM_256,
                                               UTP_CRYPTO_AES_256_KEY_SIZE) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(material.key_size == UTP_CRYPTO_AES_256_KEY_SIZE);
    REQUIRE(std::memcmp(material.client_to_server.key, material.server_to_client.key, material.key_size) != 0);
    REQUIRE(std::memcmp(material.client_to_server.key, altered.client_to_server.key, material.key_size) != 0);

    utp_crypto_traffic_material_clear(&material);
    utp_crypto_traffic_material_clear(&altered);
    utp_crypto_key_pair_clear(&client);
    utp_crypto_key_pair_clear(&server);
}

TEST_CASE("traffic material matches the versioned key schedule vector", "[crypto]")
{
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE>        shared_secret                 = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE>        client_public_key             = {};
    std::array<uint8_t, UTP_CRYPTO_X25519_KEY_SIZE>        server_public_key             = {};
    const std::array<uint8_t, UTP_CRYPTO_AES_256_KEY_SIZE> expected_client_to_server_key = {
#if UTP_ENABLE_WIRE_OBFUSCATION
        0xfe, 0x6a, 0x16, 0xd5, 0x89, 0x2b, 0x8d, 0x27, 0x2b, 0xa3, 0xf1, 0xc8, 0x23, 0x34, 0xcf, 0x02,
        0xbf, 0xac, 0x6c, 0xc9, 0xc7, 0x64, 0xb2, 0xca, 0x1d, 0x9a, 0x43, 0xc4, 0x96, 0x9b, 0x9f, 0x8e,
#else
        0x2e, 0x00, 0x57, 0x42, 0x88, 0xf5, 0x90, 0xe0, 0x88, 0x8a, 0xa4, 0xea, 0x06, 0xb0, 0x20, 0x8b,
        0xb4, 0xf0, 0x72, 0x30, 0x59, 0xd1, 0x1e, 0x91, 0xab, 0x0a, 0xa0, 0x98, 0x9c, 0x72, 0x4a, 0x61,
#endif
    };
    const std::array<uint8_t, UTP_CRYPTO_NONCE_PREFIX_SIZE> expected_client_to_server_nonce = {
#if UTP_ENABLE_WIRE_OBFUSCATION
        0x83,
        0xc3,
        0x74,
        0x25,
#else
        0x30,
        0xf7,
        0x01,
        0x76,
#endif
    };
    const std::array<uint8_t, UTP_CRYPTO_AES_256_KEY_SIZE> expected_server_to_client_key = {
#if UTP_ENABLE_WIRE_OBFUSCATION
        0x67, 0x2a, 0x91, 0x73, 0x61, 0x0c, 0x80, 0x9e, 0xde, 0x97, 0x65, 0x94, 0x1f, 0xb8, 0xa6, 0xfb,
        0x44, 0x92, 0xe4, 0x07, 0xe3, 0xac, 0xd0, 0x57, 0x32, 0xf2, 0xf5, 0xb0, 0xd2, 0xaa, 0xd1, 0xd0,
#else
        0xef, 0x78, 0xb5, 0xf1, 0xd3, 0xd7, 0x04, 0x55, 0x91, 0xb9, 0x25, 0x38, 0x54, 0x71, 0xa9, 0x61,
        0xdb, 0xf3, 0x55, 0x1b, 0xad, 0x43, 0x59, 0x56, 0x96, 0x56, 0x52, 0x73, 0x60, 0xfd, 0xf7, 0x83,
#endif
    };
    const std::array<uint8_t, UTP_CRYPTO_NONCE_PREFIX_SIZE> expected_server_to_client_nonce = {
#if UTP_ENABLE_WIRE_OBFUSCATION
        0x31,
        0xda,
        0x10,
        0x28,
#else
        0xe3,
        0x8e,
        0xb0,
        0xfd,
#endif
    };
    utp_crypto_traffic_material_t material = {};

    for (size_t index = 0; index < shared_secret.size(); ++index) {
        shared_secret[index]     = static_cast<uint8_t>(index);
        client_public_key[index] = static_cast<uint8_t>(index + 32u);
        server_public_key[index] = static_cast<uint8_t>(index + 64u);
    }
    REQUIRE(utp_crypto_derive_traffic_material(
                &material, shared_secret.data(), client_public_key.data(), server_public_key.data(), 0x01020304u,
                0xa0b0c0d0u, UTP_CRYPTO_TYPE_AES_GCM_256, UTP_CRYPTO_AES_256_KEY_SIZE) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(std::memcmp(material.client_to_server.key, expected_client_to_server_key.data(),
                        expected_client_to_server_key.size()) == 0);
    REQUIRE(std::memcmp(material.client_to_server.nonce_prefix, expected_client_to_server_nonce.data(),
                        expected_client_to_server_nonce.size()) == 0);
    REQUIRE(std::memcmp(material.server_to_client.key, expected_server_to_client_key.data(),
                        expected_server_to_client_key.size()) == 0);
    REQUIRE(std::memcmp(material.server_to_client.nonce_prefix, expected_server_to_client_nonce.data(),
                        expected_server_to_client_nonce.size()) == 0);

    utp_crypto_traffic_material_clear(&material);
}

TEST_CASE("AES-GCM authenticates ciphertext, AAD, and packet number", "[crypto]")
{
    const std::array<uint8_t, UTP_CRYPTO_AES_256_KEY_SIZE> key = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    };
    const std::array<uint8_t, UTP_CRYPTO_NONCE_PREFIX_SIZE>          nonce_prefix        = {0xa0, 0xa1, 0xa2, 0xa3};
    const std::array<uint8_t, 8>                                     plaintext           = {1, 2, 3, 4, 5, 6, 7, 8};
    std::array<uint8_t, 20>                                          aad                 = {};
    std::array<uint8_t, plaintext.size() + UTP_CRYPTO_AEAD_TAG_SIZE> ciphertext          = {};
    std::array<uint8_t, plaintext.size() + UTP_CRYPTO_AEAD_TAG_SIZE> original_ciphertext = {};
    std::array<uint8_t, plaintext.size()>                            decoded             = {};
    utp_crypto_aead_t                                                aead                = {};
    size_t                                                           ciphertext_length   = 0;
    size_t                                                           decoded_length      = 0;

    REQUIRE(utp_crypto_aead_init(&aead, nullptr, key.data(), key.size(), nonce_prefix.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_aead_seal(&aead, 7u, plaintext.data(), plaintext.size(), aad.data(), aad.size(),
                                 ciphertext.data(), ciphertext.size(), &ciphertext_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(ciphertext_length == ciphertext.size());
    original_ciphertext = ciphertext;
    REQUIRE(utp_crypto_aead_open(&aead, 7u, ciphertext.data(), ciphertext_length, aad.data(), aad.size(),
                                 decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(decoded_length == plaintext.size());
    REQUIRE(decoded == plaintext);

    ciphertext      = original_ciphertext;
    ciphertext[0]  ^= 0x01u;
    decoded_length  = decoded.size();
    REQUIRE(utp_crypto_aead_open(&aead, 7u, ciphertext.data(), ciphertext_length, aad.data(), aad.size(),
                                 decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_CRYPTO);

    ciphertext      = original_ciphertext;
    aad[0]         ^= 0x01u;
    decoded_length  = decoded.size();
    REQUIRE(utp_crypto_aead_open(&aead, 7u, ciphertext.data(), ciphertext_length, aad.data(), aad.size(),
                                 decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_CRYPTO);
    aad[0] ^= 0x01u;

    decoded_length = decoded.size();
    REQUIRE(utp_crypto_aead_open(&aead, 8u, ciphertext.data(), ciphertext_length, aad.data(), aad.size(),
                                 decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_CRYPTO);

    ciphertext_length = ciphertext.size() - 1u;
    REQUIRE(utp_crypto_aead_seal(&aead, 8u, plaintext.data(), plaintext.size(), aad.data(), aad.size(),
                                 ciphertext.data(), ciphertext_length,
                                 &ciphertext_length) == UTP_INTERNAL_ERROR_OVERFLOW);
    REQUIRE(ciphertext_length == 0u);

    decoded_length = decoded.size() - 1u;
    REQUIRE(utp_crypto_aead_open(&aead, 7u, original_ciphertext.data(), original_ciphertext.size(), aad.data(),
                                 aad.size(), decoded.data(), decoded_length,
                                 &decoded_length) == UTP_INTERNAL_ERROR_OVERFLOW);
    REQUIRE(decoded_length == 0u);

    utp_crypto_aead_cleanup(&aead);
}

TEST_CASE("AES-GCM context uses the supplied allocator", "[crypto]")
{
    const std::array<uint8_t, UTP_CRYPTO_AES_128_KEY_SIZE>  key          = {};
    const std::array<uint8_t, UTP_CRYPTO_NONCE_PREFIX_SIZE> nonce_prefix = {};
    allocation_tracker                                      tracker      = {};
    const utp_allocator_t                                   allocator    = {
        tracked_alloc,
        tracked_realloc,
        tracked_free,
        &tracker,
    };
    utp_crypto_aead_t aead = {};

    REQUIRE(utp_crypto_aead_init(&aead, &allocator, key.data(), key.size(), nonce_prefix.data()) ==
            UTP_INTERNAL_ERROR_OK);
    REQUIRE(tracker.allocations == 1u);
    REQUIRE(tracker.frees == 0u);

    utp_crypto_aead_cleanup(&aead);
    REQUIRE(tracker.frees == 1u);
}

TEST_CASE("AES-GCM supports the UTP in-place packet path", "[crypto]")
{
    const std::array<uint8_t, UTP_CRYPTO_AES_128_KEY_SIZE>           key           = {};
    const std::array<uint8_t, UTP_CRYPTO_NONCE_PREFIX_SIZE>          nonce_prefix  = {};
    const std::array<uint8_t, 8>                                     plaintext     = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    std::array<uint8_t, plaintext.size() + UTP_CRYPTO_AEAD_TAG_SIZE> packet        = {};
    utp_crypto_aead_t                                                aead          = {};
    size_t                                                           sealed_length = 0u;
    size_t                                                           opened_length = 0u;

    std::copy(plaintext.begin(), plaintext.end(), packet.begin());
    REQUIRE(utp_crypto_aead_init(&aead, nullptr, key.data(), key.size(), nonce_prefix.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_aead_seal(&aead, 7u, packet.data(), plaintext.size(), nullptr, 0u, packet.data(), packet.size(),
                                 &sealed_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(sealed_length == packet.size());
    REQUIRE(utp_crypto_aead_open(&aead, 7u, packet.data(), sealed_length, nullptr, 0u, packet.data(), plaintext.size(),
                                 &opened_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(opened_length == plaintext.size());
    REQUIRE(std::equal(plaintext.begin(), plaintext.end(), packet.begin()));

    utp_crypto_aead_cleanup(&aead);
}

TEST_CASE("0-RTT token binds address and survives one key rotation", "[crypto]")
{
    utp_token_auth_t                    auth    = {};
    utp_token_meta_t                    meta    = {};
    utp_token_meta_t                    decoded = {};
    utp_address_t                       peer    = {};
    std::array<uint8_t, UTP_TOKEN_SIZE> token   = {};

    peer.family            = UTP_ADDRESS_FAMILY_IPV4;
    peer.address[0]        = 192u;
    peer.address[1]        = 0u;
    peer.address[2]        = 2u;
    peer.address[3]        = 1u;
    meta.token_type        = UTP_TOKEN_TYPE_ZERO_RTT;
    meta.timestamp_seconds = 100u;
    meta.cid               = 42u;
    meta.version           = 2u;
    meta.family            = UTP_ADDRESS_FAMILY_IPV4;
    std::memcpy(meta.address, peer.address, 4u);

    REQUIRE(utp_token_auth_init(&auth, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_token_auth_seal(&auth, &meta, token.data(), 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_token_auth_open(&auth, token.data(), UTP_TOKEN_TYPE_ZERO_RTT, &decoded, 100u) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(decoded.cid == meta.cid);
    REQUIRE(utp_token_meta_address_matches(&decoded, &peer));

    peer.address[3] = 2u;
    REQUIRE_FALSE(utp_token_meta_address_matches(&decoded, &peer));
    peer.address[3] = 1u;
    REQUIRE(utp_token_auth_open(&auth, token.data(), UTP_TOKEN_TYPE_ZERO_RTT, &decoded, 3700u) ==
            UTP_INTERNAL_ERROR_OK);

    token[UTP_TOKEN_NONCE_SIZE] ^= 0x01u;
    REQUIRE(utp_token_auth_open(&auth, token.data(), UTP_TOKEN_TYPE_ZERO_RTT, &decoded, 3700u) ==
            UTP_INTERNAL_ERROR_CRYPTO);
    utp_token_auth_cleanup(&auth);
}

TEST_CASE("directional AEAD contexts interoperate in both directions in place", "[crypto]")
{
    const std::array<uint8_t, 2> crypto_types = {
        UTP_CRYPTO_TYPE_AES_GCM_128,
        UTP_CRYPTO_TYPE_AES_GCM_256,
    };
    const std::array<uint8_t, 9>  client_message = {0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u};
    const std::array<uint8_t, 7>  server_message = {0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u};
    const std::array<uint8_t, 20> aad = {0x30u, 0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u, 0x37u, 0x38u, 0x39u,
                                         0x3au, 0x3bu, 0x3cu, 0x3du, 0x3eu, 0x3fu, 0x40u, 0x41u, 0x42u, 0x43u};

    for (uint8_t crypto_type : crypto_types) {
        utp_crypto_key_pair_t                                                 client_key_pair  = {};
        utp_crypto_key_pair_t                                                 server_key_pair  = {};
        utp_crypto_aead_t                                                     client_tx        = {};
        utp_crypto_aead_t                                                     client_rx        = {};
        utp_crypto_aead_t                                                     server_tx        = {};
        utp_crypto_aead_t                                                     server_rx        = {};
        std::array<uint8_t, client_message.size() + UTP_CRYPTO_AEAD_TAG_SIZE> client_buffer    = {};
        std::array<uint8_t, server_message.size() + UTP_CRYPTO_AEAD_TAG_SIZE> server_buffer    = {};
        size_t                                                                encrypted_length = 0u;
        size_t                                                                decrypted_length = 0u;

        REQUIRE(utp_crypto_key_pair_generate(&client_key_pair) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_crypto_key_pair_generate(&server_key_pair) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_crypto_create_directional_aead(&client_key_pair, server_key_pair.public_key, 1001u, 2001u,
                                                   crypto_type, true, &client_tx, &client_rx) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(utp_crypto_create_directional_aead(&server_key_pair, client_key_pair.public_key, 1001u, 2001u,
                                                   crypto_type, false, &server_tx,
                                                   &server_rx) == UTP_INTERNAL_ERROR_OK);

        std::copy(client_message.begin(), client_message.end(), client_buffer.begin());
        REQUIRE(utp_crypto_aead_seal(&client_tx, 17u, client_buffer.data(), client_message.size(), aad.data(),
                                     aad.size(), client_buffer.data(), client_buffer.size(),
                                     &encrypted_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(encrypted_length == client_buffer.size());
        REQUIRE(utp_crypto_aead_open(&server_rx, 17u, client_buffer.data(), encrypted_length, aad.data(), aad.size(),
                                     client_buffer.data(), client_buffer.size(),
                                     &decrypted_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(decrypted_length == client_message.size());
        REQUIRE(std::equal(client_message.begin(), client_message.end(), client_buffer.begin()));

        std::copy(server_message.begin(), server_message.end(), server_buffer.begin());
        REQUIRE(utp_crypto_aead_seal(&server_tx, 18u, server_buffer.data(), server_message.size(), aad.data(),
                                     aad.size(), server_buffer.data(), server_buffer.size(),
                                     &encrypted_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(encrypted_length == server_buffer.size());
        REQUIRE(utp_crypto_aead_open(&client_rx, 18u, server_buffer.data(), encrypted_length, aad.data(), aad.size(),
                                     server_buffer.data(), server_buffer.size(),
                                     &decrypted_length) == UTP_INTERNAL_ERROR_OK);
        REQUIRE(decrypted_length == server_message.size());
        REQUIRE(std::equal(server_message.begin(), server_message.end(), server_buffer.begin()));

        utp_crypto_aead_cleanup(&client_tx);
        utp_crypto_aead_cleanup(&client_rx);
        utp_crypto_aead_cleanup(&server_tx);
        utp_crypto_aead_cleanup(&server_rx);
        utp_crypto_key_pair_clear(&client_key_pair);
        utp_crypto_key_pair_clear(&server_key_pair);
    }
}

TEST_CASE("resumption keys are isolated and local state sealing authenticates data", "[crypto]")
{
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_KEY_SIZE> root      = {};
    std::array<uint8_t, 13>                             plaintext = {0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
                                                                     0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du};
    std::array<uint8_t, 7>                              aad       = {0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u};
    std::array<uint8_t, UTP_CRYPTO_AEAD_NONCE_SIZE + plaintext.size() + UTP_CRYPTO_AEAD_TAG_SIZE> sealed         = {};
    std::array<uint8_t, plaintext.size()>                                                         decoded        = {};
    utp_crypto_resumption_keys_t                                                                  keys           = {};
    size_t                                                                                        sealed_length  = 0u;
    size_t                                                                                        decoded_length = 0u;

    utp_crypto_default_resumption_key(root.data());
    REQUIRE(utp_crypto_derive_resumption_keys(&keys, root.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(std::memcmp(keys.ticket_seal_key, keys.local_state_key, UTP_CRYPTO_RESUMPTION_KEY_SIZE) != 0);
    REQUIRE(utp_crypto_aes256gcm_seal(keys.local_state_key, plaintext.data(), plaintext.size(), aad.data(), aad.size(),
                                      sealed.data(), sealed.size(), &sealed_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(sealed_length == sealed.size());
    REQUIRE(utp_crypto_aes256gcm_open(keys.local_state_key, sealed.data(), sealed_length, aad.data(), aad.size(),
                                      decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(decoded_length == plaintext.size());
    REQUIRE(decoded == plaintext);

    sealed.back() ^= 0x01u;
    REQUIRE(utp_crypto_aes256gcm_open(keys.local_state_key, sealed.data(), sealed_length, aad.data(), aad.size(),
                                      decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_CRYPTO);
    utp_crypto_resumption_keys_clear(&keys);
}

TEST_CASE("early AEAD separates directions and binds the complete attempt context", "[crypto]")
{
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_PSK_SIZE>              psk           = {};
    std::array<uint8_t, UTP_CRYPTO_EARLY_ATTEMPT_NONCE_SIZE>         attempt_nonce = {};
    std::array<uint8_t, UTP_CRYPTO_ENCRYPTED_SERVER_INFO_SIZE>       server_info   = {};
    std::array<uint8_t, 5>                                           plaintext = {0x30u, 0x31u, 0x32u, 0x33u, 0x34u};
    std::array<uint8_t, 4>                                           aad       = {0x40u, 0x41u, 0x42u, 0x43u};
    std::array<uint8_t, plaintext.size() + UTP_CRYPTO_AEAD_TAG_SIZE> sealed    = {};
    std::array<uint8_t, plaintext.size()>                            decoded   = {};
    utp_crypto_aead_t                                                client_tx = {};
    utp_crypto_aead_t                                                server_rx = {};
    utp_crypto_aead_t                                                wrong_direction = {};
    size_t                                                           sealed_length   = 0u;
    size_t                                                           decoded_length  = 0u;

    std::iota(psk.begin(), psk.end(), static_cast<uint8_t>(1u));
    std::iota(attempt_nonce.begin(), attempt_nonce.end(), static_cast<uint8_t>(33u));
    std::iota(server_info.begin(), server_info.end(), static_cast<uint8_t>(49u));
    REQUIRE(utp_crypto_derive_early_aead(&client_tx, psk.data(), attempt_nonce.data(), server_info.data(),
                                         UTP_CRYPTO_TYPE_AES_GCM_256, true) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_derive_early_aead(&server_rx, psk.data(), attempt_nonce.data(), server_info.data(),
                                         UTP_CRYPTO_TYPE_AES_GCM_256, true) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_derive_early_aead(&wrong_direction, psk.data(), attempt_nonce.data(), server_info.data(),
                                         UTP_CRYPTO_TYPE_AES_GCM_256, false) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_aead_seal(&client_tx, 7u, plaintext.data(), plaintext.size(), aad.data(), aad.size(),
                                 sealed.data(), sealed.size(), &sealed_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_aead_open(&server_rx, 7u, sealed.data(), sealed_length, aad.data(), aad.size(), decoded.data(),
                                 decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(decoded == plaintext);
    decoded.fill(0xa5u);
    REQUIRE(utp_crypto_aead_open(&wrong_direction, 7u, sealed.data(), sealed_length, aad.data(), aad.size(),
                                 decoded.data(), decoded.size(), &decoded_length) == UTP_INTERNAL_ERROR_CRYPTO);
    REQUIRE(decoded_length == 0u);
    REQUIRE(std::all_of(decoded.begin(), decoded.end(), [](uint8_t value) { return value == 0u; }));

    utp_crypto_aead_cleanup(&client_tx);
    utp_crypto_aead_cleanup(&server_rx);
    utp_crypto_aead_cleanup(&wrong_direction);
}

TEST_CASE("encrypted resumption state round-trips only with its root-derived keys", "[crypto]")
{
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_KEY_SIZE>         root               = {};
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_KEY_SIZE>         other_root         = {};
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_PSK_SIZE>         psk                = {};
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_PSK_SIZE>         opened_psk         = {};
    std::array<uint8_t, UTP_CRYPTO_SESSION_TOKEN_PAYLOAD_SIZE>  token_payload      = {};
    std::array<uint8_t, UTP_CRYPTO_SESSION_TOKEN_PAYLOAD_SIZE>  opened_payload     = {};
    std::array<uint8_t, UTP_CRYPTO_ENCRYPTED_SERVER_INFO_SIZE>  server_info        = {};
    std::array<uint8_t, UTP_CRYPTO_ENCRYPTED_SERVER_INFO_SIZE>  opened_server_info = {};
    std::array<uint8_t, UTP_CRYPTO_LOCAL_RESUMPTION_STATE_SIZE> state              = {};
    utp_crypto_resumption_keys_t                                keys               = {};
    utp_crypto_resumption_keys_t                                other_keys         = {};
    uint8_t                                                     encryption_mode    = UINT8_MAX;
    uint64_t                                                    expires_at_seconds = 0u;
    size_t                                                      state_length       = 0u;
    size_t                                                      payload_length     = 0u;

    std::iota(root.begin(), root.end(), static_cast<uint8_t>(1u));
    std::iota(other_root.begin(), other_root.end(), static_cast<uint8_t>(2u));
    std::iota(psk.begin(), psk.end(), static_cast<uint8_t>(31u));
    REQUIRE(utp_crypto_derive_resumption_keys(&keys, root.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_derive_resumption_keys(&other_keys, other_root.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_server_info_seal(keys.ticket_seal_key, psk.data(), UTP_CRYPTO_ENCRYPTION_MODE_AES_GCM_256,
                                        UINT64_C(1710000000), server_info.data()) == UTP_INTERNAL_ERROR_OK);
    std::copy(psk.begin(), psk.end(), token_payload.begin());
    std::copy(server_info.begin(), server_info.end(), token_payload.begin() + UTP_CRYPTO_RESUMPTION_PSK_SIZE);
    REQUIRE(utp_crypto_local_resumption_state_seal(keys.local_state_key, UTP_CRYPTO_ENCRYPTION_MODE_AES_GCM_256,
                                                   UINT64_C(1710000000), token_payload.data(),
                                                   static_cast<uint8_t>(token_payload.size()), state.data(),
                                                   state.size(), &state_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(state_length == state.size());
    REQUIRE(utp_crypto_local_resumption_state_open(keys.local_state_key, state.data(), state_length, &encryption_mode,
                                                   &expires_at_seconds, opened_payload.data(), opened_payload.size(),
                                                   &payload_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(payload_length == token_payload.size());
    REQUIRE(opened_payload == token_payload);
    REQUIRE(encryption_mode == UTP_CRYPTO_ENCRYPTION_MODE_AES_GCM_256);
    REQUIRE(expires_at_seconds == UINT64_C(1710000000));
    std::copy(opened_payload.begin() + UTP_CRYPTO_RESUMPTION_PSK_SIZE, opened_payload.end(),
              opened_server_info.begin());
    REQUIRE(utp_crypto_server_info_open(keys.ticket_seal_key, expires_at_seconds, opened_server_info.data(),
                                        opened_psk.data(), &encryption_mode) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(opened_psk == psk);
    REQUIRE(utp_crypto_local_resumption_state_open(
                other_keys.local_state_key, state.data(), state_length, &encryption_mode, &expires_at_seconds,
                opened_payload.data(), opened_payload.size(), &payload_length) == UTP_INTERNAL_ERROR_CRYPTO);

    utp_crypto_resumption_keys_clear(&keys);
    utp_crypto_resumption_keys_clear(&other_keys);
}

TEST_CASE("local resumption state length follows its authenticated payload", "[crypto]")
{
    std::array<uint8_t, UTP_CRYPTO_RESUMPTION_KEY_SIZE>             root           = {};
    std::array<uint8_t, 7u>                                         payload        = {1u, 2u, 3u, 4u, 5u, 6u, 7u};
    std::array<uint8_t, UTP_CRYPTO_LOCAL_RESUMPTION_STATE_MAX_SIZE> state          = {};
    std::array<uint8_t, 16u>                                        opened_payload = {};
    utp_crypto_resumption_keys_t                                    keys           = {};
    uint8_t                                                         encryption_mode;
    uint64_t                                                        expires_at_seconds;
    size_t                                                          state_length;
    size_t                                                          payload_length;

    std::iota(root.begin(), root.end(), static_cast<uint8_t>(9u));
    REQUIRE(utp_crypto_derive_resumption_keys(&keys, root.data()) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(utp_crypto_local_resumption_state_seal(keys.local_state_key, UTP_CRYPTO_ENCRYPTION_MODE_NONE,
                                                   UINT64_C(1810000000), payload.data(),
                                                   static_cast<uint8_t>(payload.size()), state.data(), state.size(),
                                                   &state_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(state_length == UTP_CRYPTO_LOCAL_RESUMPTION_OVERHEAD_SIZE + payload.size());
    REQUIRE(state_length != UTP_CRYPTO_LOCAL_RESUMPTION_STATE_SIZE);
    REQUIRE(utp_crypto_local_resumption_state_open(keys.local_state_key, state.data(), state_length, &encryption_mode,
                                                   &expires_at_seconds, opened_payload.data(), opened_payload.size(),
                                                   &payload_length) == UTP_INTERNAL_ERROR_OK);
    REQUIRE(encryption_mode == UTP_CRYPTO_ENCRYPTION_MODE_NONE);
    REQUIRE(expires_at_seconds == UINT64_C(1810000000));
    REQUIRE(payload_length == payload.size());
    REQUIRE(std::equal(payload.begin(), payload.end(), opened_payload.begin()));
    utp_crypto_resumption_keys_clear(&keys);
}
