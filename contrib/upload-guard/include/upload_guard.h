#ifndef UPLOAD_GUARD_H
#define UPLOAD_GUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UG_ENGINE_VERSION "1.0.0"
#define UG_RULES_VERSION "2026-12-12"
#define UG_SHA256_SIZE 32
#define UG_REASON_SIZE 40
#define UG_LAYER_COUNT 3

typedef enum ug_format {
    UG_FORMAT_UNKNOWN = 0,
    UG_FORMAT_JPEG,
    UG_FORMAT_PNG,
    UG_FORMAT_GIF,
    UG_FORMAT_WEBP,
    UG_FORMAT_BMP,
    UG_FORMAT_ICO,
    UG_FORMAT_TIFF,
    UG_FORMAT_COUNT
} ug_format;

typedef enum ug_decision {
    UG_DECISION_REJECT = 0,
    UG_DECISION_ACCEPT = 1
} ug_decision;

typedef enum ug_layer {
    UG_LAYER_EDGE = 0,
    UG_LAYER_RELAY = 1,
    UG_LAYER_STORAGE = 2
} ug_layer;

typedef struct ug_verdict {
    ug_format format;
    ug_decision decision;
    const char *media_type;
    const char *format_name;
    const char *reason_code;
    const char *reason;
    uint32_t width;
    uint32_t height;
    size_t size;
} ug_verdict;

typedef struct ug_envelope {
    uint32_t schema_version;
    char engine_version[24];
    char rules_version[20];
    uint64_t sequence;
    ug_layer layer;
    ug_format format;
    ug_decision decision;
    char reason_code[UG_REASON_SIZE];
    uint32_t width;
    uint32_t height;
    size_t size;
    uint8_t sha256[UG_SHA256_SIZE];
    uint8_t mac[UG_SHA256_SIZE];
} ug_envelope;

typedef struct ug_layer_result {
    ug_verdict verdict;
    ug_envelope envelope;
    int envelope_verified;
    int canonical_match;
} ug_layer_result;

/* Content-only classification. Filename and declared MIME are intentionally
 * absent: every gateway must reach the same answer from the bytes. */
int ug_classify(const uint8_t *data, size_t length, ug_verdict *verdict);

const char *ug_format_media_type(ug_format format);
const char *ug_format_extension(ug_format format);
const char *ug_layer_name(ug_layer layer);

void ug_sha256(const uint8_t *data, size_t length, uint8_t digest[UG_SHA256_SIZE]);
void ug_hmac_sha256(const uint8_t *key, size_t key_length,
                    const uint8_t *data, size_t data_length,
                    uint8_t mac[UG_SHA256_SIZE]);

/* Seal a canonical verdict. The key is shared by the three logical tiers in
 * the reference deployment; production can replace this with mTLS or a KMS
 * issued verdict token without changing classification. */
int ug_envelope_seal(const ug_verdict *verdict, const uint8_t digest[UG_SHA256_SIZE],
                     uint64_t sequence, ug_layer layer,
                     const uint8_t key[UG_SHA256_SIZE], ug_envelope *envelope);

/* Re-classify raw bytes at one layer and compare against the previous tier's
 * signed envelope. A NULL previous envelope is valid only at the edge. */
int ug_layer_inspect(const uint8_t *data, size_t length,
                     const ug_envelope *previous, ug_layer layer,
                     const uint8_t key[UG_SHA256_SIZE],
                     uint64_t sequence, ug_layer_result *result);

/* Atomic storage boundary. Accepted bytes are content-addressed; receipts are
 * unique per upload. Rejected uploads never create an object. */
int ug_vault_store_accepted(const char *root, const ug_verdict *verdict,
                            const uint8_t *data, size_t length,
                            const char *upload_id, char *object_path,
                            size_t object_path_size);

int ug_vault_write_quarantine_receipt(const char *root, const ug_verdict *verdict,
                                     const uint8_t digest[UG_SHA256_SIZE],
                                     const char *upload_id);

/* Convenience pipeline used by the stress and end-to-end checks. Returns the
 * storage-layer result when all tiers agree. */
int ug_pipeline_inspect(const uint8_t *data, size_t length,
                        const uint8_t key[UG_SHA256_SIZE],
                        ug_layer_result results[UG_LAYER_COUNT]);

#ifdef __cplusplus
}
#endif

#endif
