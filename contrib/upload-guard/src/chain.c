#include "upload_guard.h"

#include <stdio.h>
#include <string.h>

static int constant_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference |= (uint8_t) (left[index] ^ right[index]);
    }
    return difference == 0;
}

static int build_envelope_message(const ug_envelope *envelope,
                                 uint8_t *message, size_t message_size, int *text_length) {
    int written = snprintf((char *) message, message_size - UG_SHA256_SIZE,
                           "ug-guard-envelope-v1\n"
                           "%u\n"
                           "%s\n"
                           "%s\n"
                           "%llu\n"
                           "%d\n"
                           "%d\n"
                           "%s\n"
                           "%u\n"
                           "%u\n"
                           "%zu\n",
                           envelope->schema_version,
                           envelope->engine_version,
                           envelope->rules_version,
                           (unsigned long long) envelope->sequence,
                           (int) envelope->layer,
                           (int) envelope->decision,
                           envelope->reason_code,
                           envelope->width,
                           envelope->height,
                           envelope->size);
    if (written < 0 || (size_t) written + UG_SHA256_SIZE > message_size) {
        return -1;
    }
    memcpy(message + written, envelope->sha256, UG_SHA256_SIZE);
    *text_length = written + UG_SHA256_SIZE;
    return 0;
}

int ug_envelope_seal(const ug_verdict *verdict, const uint8_t digest[UG_SHA256_SIZE],
                     uint64_t sequence, ug_layer layer,
                     const uint8_t key[UG_SHA256_SIZE], ug_envelope *envelope) {
    if (verdict == NULL || digest == NULL || key == NULL || envelope == NULL) {
        return -1;
    }

    memset(envelope, 0, sizeof(*envelope));
    envelope->schema_version = 1;
    snprintf(envelope->engine_version, sizeof(envelope->engine_version), "%s",
             UG_ENGINE_VERSION);
    snprintf(envelope->rules_version, sizeof(envelope->rules_version), "%s",
             UG_RULES_VERSION);
    envelope->sequence = sequence;
    envelope->layer = layer;
    envelope->format = verdict->format;
    envelope->decision = verdict->decision;
    snprintf(envelope->reason_code, sizeof(envelope->reason_code), "%s",
             verdict->reason_code ? verdict->reason_code : "unknown");
    envelope->width = verdict->width;
    envelope->height = verdict->height;
    envelope->size = verdict->size;
    memcpy(envelope->sha256, digest, UG_SHA256_SIZE);

    uint8_t message[1024];
    int message_length = 0;
    if (build_envelope_message(envelope, message, sizeof(message), &message_length) != 0) {
        return -1;
    }
    ug_hmac_sha256(key, UG_SHA256_SIZE, message, (size_t) message_length, envelope->mac);
    return 0;
}

static int envelope_mac_valid(const ug_envelope *envelope,
                             const uint8_t key[UG_SHA256_SIZE]) {
    uint8_t message[1024];
    uint8_t expected_mac[UG_SHA256_SIZE];
    int message_length = 0;
    if (build_envelope_message(envelope, message, sizeof(message), &message_length) != 0) {
        return 0;
    }
    ug_hmac_sha256(key, UG_SHA256_SIZE, message, (size_t) message_length, expected_mac);
    return constant_equal(expected_mac, envelope->mac, UG_SHA256_SIZE);
}

static int envelope_matches_verdict(const ug_envelope *envelope,
                                   const ug_verdict *verdict,
                                   const uint8_t digest[UG_SHA256_SIZE],
                                   ug_layer current_layer) {
    if (envelope->schema_version != 1 ||
        strcmp(envelope->engine_version, UG_ENGINE_VERSION) != 0 ||
        strcmp(envelope->rules_version, UG_RULES_VERSION) != 0 ||
        envelope->format != verdict->format ||
        envelope->decision != verdict->decision ||
        strcmp(envelope->reason_code, verdict->reason_code ? verdict->reason_code : "unknown") != 0 ||
        envelope->width != verdict->width ||
        envelope->height != verdict->height ||
        envelope->size != verdict->size ||
        !constant_equal(envelope->sha256, digest, UG_SHA256_SIZE)) {
        return 0;
    }
    if ((int) envelope->layer + 1 != (int) current_layer) {
        return 0;
    }
    return 1;
}

int ug_layer_inspect(const uint8_t *data, size_t length,
                     const ug_envelope *previous, ug_layer layer,
                     const uint8_t key[UG_SHA256_SIZE],
                     uint64_t sequence, ug_layer_result *result) {
    if (data == NULL || key == NULL || result == NULL || (data == NULL && length != 0)) {
        return -1;
    }

    memset(result, 0, sizeof(*result));
    if (ug_classify(data, length, &result->verdict) != 0) {
        return -1;
    }

    uint8_t digest[UG_SHA256_SIZE];
    ug_sha256(data, length, digest);

    if (previous == NULL) {
        if (layer != UG_LAYER_EDGE) {
            result->envelope_verified = 0;
            result->canonical_match = 0;
        } else {
            result->envelope_verified = 1;
            result->canonical_match = 1;
        }
    } else {
        result->envelope_verified = envelope_mac_valid(previous, key);
        result->canonical_match = result->envelope_verified &&
                                  envelope_matches_verdict(previous, &result->verdict,
                                                           digest, layer);
    }

    if (ug_envelope_seal(&result->verdict, digest, sequence, layer, key,
                         &result->envelope) != 0) {
        return -1;
    }
    return 0;
}

int ug_pipeline_inspect(const uint8_t *data, size_t length,
                        const uint8_t key[UG_SHA256_SIZE],
                        ug_layer_result results[UG_LAYER_COUNT]) {
    if (results == NULL || key == NULL) {
        return -1;
    }
    if (ug_layer_inspect(data, length, NULL, UG_LAYER_EDGE, key, 1, &results[0]) != 0) {
        return -1;
    }
    if (ug_layer_inspect(data, length, &results[0].envelope, UG_LAYER_RELAY, key, 2,
                          &results[1]) != 0) {
        return -1;
    }
    if (ug_layer_inspect(data, length, &results[1].envelope, UG_LAYER_STORAGE, key, 3,
                          &results[2]) != 0) {
        return -1;
    }
    return 0;
}
