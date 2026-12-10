/*
 * secdetect.h - Secondary encoding detection component for upload gates.
 *
 * The component looks past the outermost representation of an uploaded
 * file: it recognises the outer format, repeatedly removes supported
 * encoding wrappers (Base64/Base32/Hex/percent-encoded data URIs), and
 * identifies the terminal payload format.  It also cross-checks the
 * declared filename extension against the detected truth.
 *
 * The API is intentionally dependency-free (C11 + libc) and fully
 * reentrant: every call owns its result and working buffers, and the
 * implementation only touches read-only tables.  It is safe to call the
 * same entry point concurrently from many upload threads.
 *
 * Safety properties:
 *   - every inspected buffer is bounded by a hard cap (compile-time
 *     defaults, optionally lowered per call);
 *   - nesting depth is capped and the traversal is iterative (no
 *     recursion, so pathological nesting cannot overflow the stack);
 *   - all decoders write only into capacity-checked buffers;
 *   - file inputs are read through a bounded prefix read, never whole;
 *   - every failure is reported through a distinct status / reason and
 *     the gate helper fails closed.
 */

#ifndef SECDETECT_H
#define SECDETECT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SECDETECT_VERSION_MAJOR 1
#define SECDETECT_VERSION_MINOR 0
#define SECDETECT_VERSION_PATCH 0

/* Hard defaults.  These are the guaranteed upper bounds of detection
 * work per call; callers may lower them through secdetect_options_t but
 * never raise them past SECDETECT_ABS_MAX_*. */
#ifndef SECDETECT_DEFAULT_SCAN_BYTES
#define SECDETECT_DEFAULT_SCAN_BYTES (1u << 20)   /* 1 MiB outer prefix */
#endif
#ifndef SECDETECT_DEFAULT_LAYER_BYTES
#define SECDETECT_DEFAULT_LAYER_BYTES (1u << 20)  /* 1 MiB per decoded layer */
#endif
#ifndef SECDETECT_DEFAULT_DEPTH
#define SECDETECT_DEFAULT_DEPTH 16                /* encoding wraps peeled */
#endif
#define SECDETECT_ABS_MAX_SCAN_BYTES  (64u << 20) /* compile-time ceiling */
#define SECDETECT_ABS_MAX_LAYER_BYTES (64u << 20)
#define SECDETECT_ABS_MAX_DEPTH 256
#define SECDETECT_MAX_LAYERS 24
#define SECDETECT_MAX_REASONS 8
#define SECDETECT_MESSAGE_SIZE 160
#define SECDETECT_EXT_SIZE 32

#if defined(__GNUC__) && defined(SECDETECT_EXPORT)
#define SECDETECT_API __attribute__((visibility("default")))
#else
#define SECDETECT_API
#endif

/* Execution status of the detector itself.  Policy verdicts live in
 * secdetect_result_t.decision / .cls. */
typedef enum secdetect_status {
    SECDETECT_OK = 0,
    SECDETECT_E_ARG = 1,        /* NULL pointer / inconsistent arguments */
    SECDETECT_E_TOO_LARGE = 2,  /* reserved: input beyond hard cap */
    SECDETECT_E_DEPTH = 3,      /* nesting depth cap reached */
    SECDETECT_E_BUFFER = 4,     /* a layer hit the buffer hard cap */
    SECDETECT_E_CORRUPT = 5,    /* an encoded layer is malformed */
    SECDETECT_E_UNKNOWN = 6,    /* terminal payload matches no format */
    SECDETECT_E_IO = 7,         /* file could not be read / stat'd */
    SECDETECT_E_NOMEM = 8       /* allocation failure */
} secdetect_status_t;

/* Structural classification of the input, matching the four required
 * file classes plus an explicit reject bucket. */
typedef enum secdetect_class {
    SECDETECT_CLASS_UNKNOWN = 0,
    SECDETECT_CLASS_SINGLE = 1,    /* one physical format, no encoding wrap */
    SECDETECT_CLASS_DOUBLE = 2,    /* exactly one encoding wrap */
    SECDETECT_CLASS_MULTI = 3,     /* two or more encoding wraps */
    SECDETECT_CLASS_SPOOF_EXT = 4, /* extension/declared type lies */
    SECDETECT_CLASS_REJECT = 5     /* corrupt / capped / unknown / unsafe */
} secdetect_class_t;

/* Upload-gate decision.  SECDETECT_DECISION_ERROR means the detector
 * could not reach a trustworthy answer and callers must fail closed. */
typedef enum secdetect_decision {
    SECDETECT_DECISION_ALLOW = 0,
    SECDETECT_DECISION_REJECT = 1,
    SECDETECT_DECISION_ERROR = 2
} secdetect_decision_t;

/* Formats / encodings known to the detector.  Numeric values are part of
 * the stable ABI used by the Python binding and JSON output. */
typedef enum secdetect_kind {
    SECDETECT_KIND_UNKNOWN = 0,
    SECDETECT_KIND_JPEG = 1,
    SECDETECT_KIND_PNG = 2,
    SECDETECT_KIND_GIF = 3,
    SECDETECT_KIND_WEBP = 4,
    SECDETECT_KIND_BMP = 5,
    SECDETECT_KIND_TIFF = 6,
    SECDETECT_KIND_ICO = 7,
    SECDETECT_KIND_AVIF = 8,
    SECDETECT_KIND_HEIF = 9,
    SECDETECT_KIND_JXL = 10,
    SECDETECT_KIND_PNM = 11,
    SECDETECT_KIND_PSD = 12,
    SECDETECT_KIND_SVG = 13,
    SECDETECT_KIND_PDF = 14,
    SECDETECT_KIND_HTML = 15,
    SECDETECT_KIND_XML = 16,
    SECDETECT_KIND_SCRIPT = 17,
    SECDETECT_KIND_TEXT = 18,
    SECDETECT_KIND_ZIP = 19,
    SECDETECT_KIND_GZIP = 20,
    SECDETECT_KIND_BZIP2 = 21,
    SECDETECT_KIND_XZ = 22,
    SECDETECT_KIND_ELF = 23,
    SECDETECT_KIND_PE = 24,
    SECDETECT_KIND_BASE64 = 32,
    SECDETECT_KIND_BASE32 = 33,
    SECDETECT_KIND_HEX = 34,
    SECDETECT_KIND_PCTENC = 35,
    SECDETECT_KIND_DATA_URI = 36
} secdetect_kind_t;

typedef struct secdetect_format_info {
    secdetect_kind_t kind;
    const char *name;   /* stable lowercase identifier, e.g. "png" */
    const char *mime;   /* canonical MIME type */
    const char *ext;    /* canonical extension without dot */
    int is_image;       /* 1 for formats the image gate may accept */
} secdetect_format_info_t;

/* One traversed layer (outermost first). */
typedef struct secdetect_layer {
    uint32_t presentation; /* secdetect_kind_t of this layer's bytes */
    uint32_t codec;        /* encoding peeled here (KIND_UNKNOWN for terminal) */
    uint64_t bytes;         /* length of this layer's input bytes */
    uint64_t decoded;      /* decoded length after peeling, 0 for terminal */
    uint32_t truncated;    /* 1 if bounded cap cut this layer */
} secdetect_layer_t;

typedef struct secdetect_options {
    /* Maximum number of outer input bytes inspected.  0 selects the
     * compiled-in default.  Values above SECDETECT_ABS_MAX_* are clamped. */
    size_t max_scan_bytes;
    /* Maximum bytes retained for one decoded layer. */
    size_t max_layer_bytes;
    /* Maximum number of encoding wraps peeled. */
    unsigned max_depth;
    /* 1 (default): cross-check the filename extension against the truth.
     * 0: content-only classification. */
    int check_extension;
} secdetect_options_t;

typedef struct secdetect_result {
    secdetect_status_t status;
    secdetect_class_t cls;
    secdetect_decision_t decision;

    secdetect_kind_t outer_kind;   /* presentation of the outermost bytes */
    secdetect_kind_t inner_kind;   /* terminal payload format */
    const char *outer_name;        /* static strings, never NULL */
    const char *inner_name;
    const char *declared_ext;      /* points at result.declared_ext_buf */
    const char *expected_ext;      /* canonical ext of inner format */
    int ext_match;                 /* -1 unknown/no ext, 0 mismatch, 1 match */

    unsigned depth;                /* encoding wraps peeled */
    unsigned layer_count;
    unsigned reason_count;
    const char *reasons[SECDETECT_MAX_REASONS]; /* static reason codes */

    uint64_t input_bytes;          /* caller buffer size or real file size */
    size_t scanned_bytes;          /* outer bytes actually inspected */
    size_t peak_buffer_bytes;      /* high-water mark of referenced buffers */
    int input_truncated;           /* input exceeded the scan cap */

    secdetect_layer_t layers[SECDETECT_MAX_LAYERS];
    char declared_ext_buf[SECDETECT_EXT_SIZE];
    char message[SECDETECT_MESSAGE_SIZE];
} secdetect_result_t;

/* Fill @opt with the built-in safe defaults. */
SECDETECT_API void secdetect_options_default(secdetect_options_t *opt);

/* Inspect an in-memory buffer.  @data must be readable for @size bytes;
 * the call never retains the pointer and never writes through it.
 * @filename is optional and used for extension / double-extension checks.
 * @opt may be NULL for defaults.  Always fills @result (when non-NULL)
 * and returns the detector status.  Thread-safe. */
SECDETECT_API secdetect_status_t secdetect_detect_buffer(
    const void *data, size_t size,
    const char *filename,
    const secdetect_options_t *opt,
    secdetect_result_t *result);

/* Bounded file inspection.  Only the first scan cap bytes are read; a
 * multi-gigabyte file costs the same bounded read as a small one.
 * Thread-safe: opens the path read-only per call. */
SECDETECT_API secdetect_status_t secdetect_detect_file(
    const char *path,
    const secdetect_options_t *opt,
    secdetect_result_t *result);

/* Same as secdetect_detect_file, but @declared_name (the client-supplied
 * upload filename) is used for extension and double-extension checks
 * instead of @path (the server-side spool/temp path).  Pass NULL to use
 * @path.  Thread-safe. */
SECDETECT_API secdetect_status_t secdetect_detect_file_named(
    const char *path,
    const char *declared_name,
    const secdetect_options_t *opt,
    secdetect_result_t *result);

/* Static metadata for a kind; returns the UNKNOWN descriptor for 0. */
SECDETECT_API const secdetect_format_info_t *secdetect_format_info(
    secdetect_kind_t kind);

SECDETECT_API const char *secdetect_status_name(secdetect_status_t status);
SECDETECT_API const char *secdetect_class_name(secdetect_class_t cls);
SECDETECT_API const char *secdetect_decision_name(secdetect_decision_t decision);
SECDETECT_API const char *secdetect_kind_name(secdetect_kind_t kind);

/* Drop-in gate for pipelines that prefer a process boundary: analyses
 * @data and writes a single JSON object (NUL-terminated) into @out.
 * Returns 0 for ALLOW, 1 for REJECT, 2 for detector ERROR (fail closed),
 * 3 for invalid arguments / output too small. */
SECDETECT_API int secdetect_gate_buffer(
    const void *data, size_t size,
    const char *filename,
    const secdetect_options_t *opt,
    char *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* SECDETECT_H */
