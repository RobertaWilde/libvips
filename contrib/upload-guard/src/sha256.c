#include "upload_guard.h"

#include <stdlib.h>
#include <string.h>

static uint32_t rotr32(uint32_t value, unsigned int amount) {
    return (value >> amount) | (value << (32 - amount));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t constants[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    uint32_t words[64];
    for (unsigned int index = 0; index < 16; ++index) {
        words[index] = ((uint32_t) block[index * 4] << 24) |
                       ((uint32_t) block[index * 4 + 1] << 16) |
                       ((uint32_t) block[index * 4 + 2] << 8) |
                       (uint32_t) block[index * 4 + 3];
    }
    for (unsigned int index = 16; index < 64; ++index) {
        uint32_t value15 = words[index - 15];
        uint32_t value2 = words[index - 2];
        uint32_t sigma0 = rotr32(value15, 7) ^ rotr32(value15, 18) ^ (value15 >> 3);
        uint32_t sigma1 = rotr32(value2, 17) ^ rotr32(value2, 19) ^ (value2 >> 10);
        words[index] = words[index - 16] + sigma0 + words[index - 7] + sigma1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (unsigned int index = 0; index < 64; ++index) {
        uint32_t sum1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t choose = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + sum1 + choose + constants[index] + words[index];
        uint32_t sum0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = sum0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void ug_sha256(const uint8_t *data, size_t length, uint8_t digest[UG_SHA256_SIZE]) {
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    size_t offset = 0;
    while (length - offset >= 64) {
        sha256_transform(state, data + offset);
        offset += 64;
    }

    uint8_t block[64];
    size_t remaining = length - offset;
    memcpy(block, data + offset, remaining);
    block[remaining++] = 0x80;

    if (remaining > 56) {
        memset(block + remaining, 0, 64 - remaining);
        sha256_transform(state, block);
        remaining = 0;
    }
    memset(block + remaining, 0, 56 - remaining);

    uint64_t bit_length = (uint64_t) length * 8U;
    for (int index = 7; index >= 0; --index) {
        block[56 + index] = (uint8_t) (bit_length & 0xffU);
        bit_length >>= 8;
    }
    sha256_transform(state, block);

    for (unsigned int index = 0; index < 8; ++index) {
        digest[index * 4] = (uint8_t) (state[index] >> 24);
        digest[index * 4 + 1] = (uint8_t) (state[index] >> 16);
        digest[index * 4 + 2] = (uint8_t) (state[index] >> 8);
        digest[index * 4 + 3] = (uint8_t) state[index];
    }
}

void ug_hmac_sha256(const uint8_t *key, size_t key_length,
                    const uint8_t *data, size_t data_length,
                    uint8_t mac[UG_SHA256_SIZE]) {
    uint8_t normalized_key[64] = {0};
    uint8_t inner_pad[64];
    uint8_t outer_pad[64];
    uint8_t inner_digest[UG_SHA256_SIZE];
    uint8_t inner_input[64 + 4096];
    uint8_t outer_input[64 + UG_SHA256_SIZE];

    if (key_length > sizeof(normalized_key)) {
        ug_sha256(key, key_length, normalized_key);
    } else if (key_length != 0) {
        memcpy(normalized_key, key, key_length);
    }

    for (size_t index = 0; index < 64; ++index) {
        inner_pad[index] = normalized_key[index] ^ 0x36U;
        outer_pad[index] = normalized_key[index] ^ 0x5cU;
    }

    if (data_length > sizeof(inner_input) - 64) {
        uint8_t *input = malloc(64 + data_length);
        if (input == NULL) {
            memset(mac, 0, UG_SHA256_SIZE);
            return;
        }
        memcpy(input, inner_pad, 64);
        memcpy(input + 64, data, data_length);
        ug_sha256(input, 64 + data_length, inner_digest);
        free(input);
    } else {
        memcpy(inner_input, inner_pad, 64);
        memcpy(inner_input + 64, data, data_length);
        ug_sha256(inner_input, 64 + data_length, inner_digest);
    }

    memcpy(outer_input, outer_pad, 64);
    memcpy(outer_input + 64, inner_digest, sizeof(inner_digest));
    ug_sha256(outer_input, sizeof(outer_input), mac);
}
