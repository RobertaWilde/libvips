/*
 * secdetect_test.c - contract, classification, safety and fuzz tests for
 * the public secdetect C API.  Built by the Makefile and run under both
 * normal and ASan+UBSan builds.
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned g_checks;
static unsigned g_failures;

static void
check_fail(const char *file, int line, const char *expr, const char *detail)
{
    g_failures++;
    printf("FAIL %s:%d: %s%s%s\n", file, line, expr,
        detail != NULL && detail[0] != '\0' ? " -- " : "",
        detail != NULL ? detail : "");
}

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) check_fail(__FILE__, __LINE__, #cond, NULL); \
} while (0)

#define CHECK_MSG(cond, msg) do { \
    g_checks++; \
    if (!(cond)) check_fail(__FILE__, __LINE__, #cond, msg); \
} while (0)

static int
has_reason(const secdetect_result_t *r, const char *code)
{
    unsigned i;
    for (i = 0; i < r->reason_count; i++) {
        if (strcmp(r->reasons[i], code) == 0)
            return 1;
    }
    return 0;
}

static secdetect_status_t
detect(const void *data, size_t len, const char *name,
    const secdetect_options_t *opt, secdetect_result_t *r)
{
    return secdetect_detect_buffer(data, len, name, opt, r);
}

/* ---- independent test-side encoders (deliberately separate code) ---- */

static size_t
b64_encode(const uint8_t *in, size_t n, char *out, size_t out_size)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    size_t i;

    for (i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t) in[i] << 16;
        if (i + 1 < n)
            v |= (uint32_t) in[i + 1] << 8;
        if (i + 2 < n)
            v |= in[i + 2];
        if (o + 4 >= out_size)
            break;
        out[o++] = alphabet[(v >> 18) & 63];
        out[o++] = alphabet[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? alphabet[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? alphabet[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

static size_t
hex_encode(const uint8_t *in, size_t n, char *out, size_t out_size)
{
    static const char h[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n && i * 2 + 2 < out_size; i++) {
        out[i * 2] = h[in[i] >> 4];
        out[i * 2 + 1] = h[in[i] & 15];
    }
    out[i * 2] = '\0';
    return i * 2;
}

static size_t
b32_encode(const uint8_t *in, size_t n, char *out, size_t out_size)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    size_t o = 0;
    size_t i;
    uint64_t acc = 0;
    unsigned bits = 0;

    for (i = 0; i < n; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            if (o + 1 >= out_size)
                return o;
            out[o++] = alphabet[(unsigned) ((acc >> bits) & 31)];
        }
    }
    if (bits > 0 && o + 1 < out_size)
        out[o++] = alphabet[(unsigned) ((acc << (5 - bits)) & 31)];
    while (o % 8 != 0 && o + 1 < out_size)
        out[o++] = '=';
    if (o < out_size)
        out[o] = '\0';
    return o;
    }

/* Build a real nested encoding chain of @depth Base64 wraps around core. */
static void
make_b64_chain(const uint8_t *core, size_t core_len, unsigned depth,
    uint8_t **out, size_t *out_len)
{
    uint8_t *cur = malloc(core_len ? core_len : 1);
    size_t len = core_len;
    unsigned d;

    memcpy(cur, core, core_len);
    for (d = 0; d < depth; d++) {
        size_t cap = ((len + 2) / 3) * 4 + 1;
        char *enc = malloc(cap);
        size_t elen = b64_encode(cur, len, enc, cap);
        free(cur);
        cur = (uint8_t *) enc;
        len = elen;
    }
    *out = cur;
    *out_len = len;
}

static int
write_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return -1;
    }
    return fclose(f);
}

/* ---- fixture bytes -------------------------------------------------- */

static const uint8_t PNG_BYTES[] = {
    0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A,
    'I', 'H', 'D', 'R', 0x00, 0x00, 0x00, 0x0D
};
static const uint8_t JPEG_BYTES[] = {
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F',
    0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0xFF, 0xD9
};
static const uint8_t GIF_BYTES[] = { 'G', 'I', 'F', '8', '9', 'a',
    0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00 };
static const uint8_t WEBP_BYTES[] = { 'R', 'I', 'F', 'F', 0x1A, 0x00,
    0x00, 0x00, 'W', 'E', 'B', 'P', 'V', 'P', '8', ' ' };
static const uint8_t BMP_BYTES[] = { 'B', 'M', 0x3A, 0x00, 0x00, 0x00 };
static const uint8_t TIFF_LE[] = { 'I', 'I', 0x2A, 0x00, 0x08, 0x00,
    0x00, 0x00 };
static const uint8_t ICO_BYTES[] = { 0x00, 0x00, 0x01, 0x00, 0x01, 0x00 };
static const uint8_t AVIF_BYTES[] = { 0x00, 0x00, 0x00, 0x1C, 'f', 't',
    'y', 'p', 'a', 'v', 'i', 'f', 0x00, 0x00, 0x00, 0x00 };
static const uint8_t PDF_BYTES[] = { '%', 'P', 'D', 'F', '-', '1', '.',
    '4', '\n' };
static const uint8_t ZIP_BYTES[] = { 'P', 'K', 0x03, 0x04, 0x14, 0x00 };
static const uint8_t GZIP_BYTES[] = { 0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00 };
static const uint8_t ELF_BYTES[] = { 0x7F, 'E', 'L', 'F', 0x02, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const uint8_t PE_BYTES[] = { 'M', 'Z', 0x90, 0x00, 0x03, 0x00 };
static const uint8_t SVG_BYTES[] = {
    '<', '?', 'x', 'm', 'l', ' ', 'v', 'e', 'r', 's', 'i', 'o', 'n',
    '=', '"', '1', '.', '0', '"', '?', '>', '\n',
    '<', 's', 'v', 'g', ' ', 'x', 'm', 'l', 'n', 's', '=', '"',
    'h', 't', 't', 'p', ':', '/', '/', 'w', 'w', 'w', '.', 'w', '3',
    '.', 'o', 'r', 'g', '/', '2', '0', '0', '0', '/', 's', 'v', 'g',
    '"', '>', '<', '/', 's', 'v', 'g', '>'
};
static const uint8_t PHP_BYTES[] = { '<', '?', 'p', 'h', 'p', ' ',
    'e', 'c', 'h', 'o', ' ', '1', ';', ' ', '?', '>', '\n' };

/* ---- tests ---------------------------------------------------------- */

static void
test_api_contract(void)
{
    secdetect_result_t r;
    secdetect_status_t st;

    st = secdetect_detect_buffer(PNG_BYTES, sizeof(PNG_BYTES), "a.png",
        NULL, NULL);
    CHECK_MSG(st == SECDETECT_E_ARG, "NULL result must return E_ARG");

    st = secdetect_detect_buffer(NULL, 16, "a.png", NULL, &r);
    CHECK_MSG(st == SECDETECT_E_ARG, "NULL data with size must be E_ARG");
    CHECK(r.status == SECDETECT_E_ARG);

    memset(&r, 0xAB, sizeof(r));
    st = detect(NULL, 0, "empty.png", NULL, &r);
    CHECK(st == SECDETECT_OK);
    CHECK(r.cls == SECDETECT_CLASS_REJECT);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);
    CHECK(r.inner_kind == SECDETECT_KIND_UNKNOWN);
    CHECK(has_reason(&r, "unknown_format"));

    memset(&r, 0xCD, sizeof(r));
    st = detect(PNG_BYTES, sizeof(PNG_BYTES), NULL, NULL, &r);
    CHECK(st == SECDETECT_OK);
    CHECK(r.cls == SECDETECT_CLASS_SINGLE);
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);
    CHECK(r.ext_match == -1);
    CHECK(strcmp(r.inner_name, "png") == 0);
    CHECK(r.outer_name == r.inner_name);

    CHECK(strcmp(secdetect_status_name(SECDETECT_E_DEPTH), "depth_limit") == 0);
    CHECK(strcmp(secdetect_class_name(SECDETECT_CLASS_MULTI), "multi") == 0);
    CHECK(strcmp(secdetect_decision_name(SECDETECT_DECISION_REJECT),
        "reject") == 0);
    CHECK(secdetect_format_info(SECDETECT_KIND_PNG)->is_image == 1);
    CHECK(secdetect_format_info(SECDETECT_KIND_ELF)->is_image == 0);
}

struct sig_case {
    const char *name;
    const uint8_t *bytes;
    size_t len;
    secdetect_kind_t kind;
    int image;
};

static void
test_outer_formats(void)
{
    const struct sig_case cases[] = {
        { "a.jpg", JPEG_BYTES, sizeof(JPEG_BYTES), SECDETECT_KIND_JPEG, 1 },
        { "a.png", PNG_BYTES, sizeof(PNG_BYTES), SECDETECT_KIND_PNG, 1 },
        { "a.gif", GIF_BYTES, sizeof(GIF_BYTES), SECDETECT_KIND_GIF, 1 },
        { "a.webp", WEBP_BYTES, sizeof(WEBP_BYTES), SECDETECT_KIND_WEBP, 1 },
        { "a.bmp", BMP_BYTES, sizeof(BMP_BYTES), SECDETECT_KIND_BMP, 1 },
        { "a.tiff", TIFF_LE, sizeof(TIFF_LE), SECDETECT_KIND_TIFF, 1 },
        { "a.ico", ICO_BYTES, sizeof(ICO_BYTES), SECDETECT_KIND_ICO, 1 },
        { "a.avif", AVIF_BYTES, sizeof(AVIF_BYTES), SECDETECT_KIND_AVIF, 1 },
        { "a.pdf", PDF_BYTES, sizeof(PDF_BYTES), SECDETECT_KIND_PDF, 0 },
        { "a.zip", ZIP_BYTES, sizeof(ZIP_BYTES), SECDETECT_KIND_ZIP, 0 },
        { "a.gz", GZIP_BYTES, sizeof(GZIP_BYTES), SECDETECT_KIND_GZIP, 0 },
        { "a.elf", ELF_BYTES, sizeof(ELF_BYTES), SECDETECT_KIND_ELF, 0 },
        { "a.exe", PE_BYTES, sizeof(PE_BYTES), SECDETECT_KIND_PE, 0 },
        { "a.svg", SVG_BYTES, sizeof(SVG_BYTES), SECDETECT_KIND_SVG, 1 },
        { "a.php", PHP_BYTES, sizeof(PHP_BYTES), SECDETECT_KIND_SCRIPT, 0 }
    };
    unsigned i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        secdetect_result_t r;
        secdetect_status_t st = detect(cases[i].bytes, cases[i].len,
            cases[i].name, NULL, &r);
        char detail[160];
        snprintf(detail, sizeof(detail), "case %s got inner=%s",
            cases[i].name, secdetect_kind_name(r.inner_kind));
        CHECK_MSG(st == SECDETECT_OK, detail);
        CHECK_MSG(r.inner_kind == cases[i].kind, detail);
        CHECK_MSG(r.depth == 0, detail);
        CHECK_MSG(r.layer_count == 1, detail);
        if (cases[i].image)
            CHECK_MSG(r.decision == SECDETECT_DECISION_ALLOW, detail);
        else
            CHECK_MSG(r.decision == SECDETECT_DECISION_REJECT, detail);
    }
}

static void
test_four_classes(void)
{
    secdetect_result_t r;
    uint8_t *encoded;
    size_t encoded_len;
    char buf[4096];

    /* 1) single layer */
    detect(PNG_BYTES, sizeof(PNG_BYTES), "photo.png", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_SINGLE);
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);
    CHECK(r.ext_match == 1);

    /* 2) double layer: one Base64 wrap around a PNG, matching name */
    encoded_len = b64_encode(PNG_BYTES, sizeof(PNG_BYTES), buf, sizeof(buf));
    detect(buf, encoded_len, "photo.png", NULL, &r);
    CHECK_MSG(r.cls == SECDETECT_CLASS_DOUBLE, "b64(png).png class");
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);
    CHECK(r.inner_kind == SECDETECT_KIND_PNG);
    CHECK(r.outer_kind == SECDETECT_KIND_BASE64);
    CHECK(r.depth == 1);
    CHECK(r.ext_match == 1);
    CHECK(has_reason(&r, "double_encoding"));

    /* 2b) double layer whose truth disagrees with the declared extension:
     * the headline "outer claim is jpg, real content is png" case. */
    detect(buf, encoded_len, "upload.jpg", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_DOUBLE);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);
    CHECK(r.ext_match == 0);
    CHECK(has_reason(&r, "extension_mismatch"));

    /* 2c) double encoding hiding an executable payload behind .png */
    encoded_len = b64_encode(ELF_BYTES, sizeof(ELF_BYTES), buf, sizeof(buf));
    detect(buf, encoded_len, "evil.png", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_DOUBLE);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);
    CHECK(r.inner_kind == SECDETECT_KIND_ELF);
    CHECK(has_reason(&r, "content_not_image"));

    /* 3) multi-layer nesting: two and three wraps */
    make_b64_chain(PNG_BYTES, sizeof(PNG_BYTES), 2, &encoded, &encoded_len);
    detect(encoded, encoded_len, "deep.png", NULL, &r);
    CHECK_MSG(r.cls == SECDETECT_CLASS_MULTI, "depth2 class");
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);
    CHECK(r.depth == 2);
    CHECK(r.inner_kind == SECDETECT_KIND_PNG);
    free(encoded);

    make_b64_chain(JPEG_BYTES, sizeof(JPEG_BYTES), 3, &encoded, &encoded_len);
    detect(encoded, encoded_len, "deep.jpg", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_MULTI);
    CHECK(r.depth == 3);
    CHECK(r.inner_kind == SECDETECT_KIND_JPEG);
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);
    free(encoded);

    /* 4) spoofed extension with no nesting */
    detect(PNG_BYTES, sizeof(PNG_BYTES), "disguised.jpg", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_SPOOF_EXT);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);
    CHECK(r.ext_match == 0);

    detect(JPEG_BYTES, sizeof(JPEG_BYTES), "disguised.png", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_SPOOF_EXT);
    CHECK(r.inner_kind == SECDETECT_KIND_JPEG);

    detect(ELF_BYTES, sizeof(ELF_BYTES), "logo.png", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_SPOOF_EXT);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);

    /* double-extension attack name */
    detect(JPEG_BYTES, sizeof(JPEG_BYTES), "shell.php.jpg", NULL, &r);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);
    CHECK(has_reason(&r, "double_extension"));
}

static void
test_other_codecs_and_data_uri(void)
{
    secdetect_result_t r;
    char buf[8192];
    size_t len;
    char uri[16384];

    len = hex_encode(JPEG_BYTES, sizeof(JPEG_BYTES), buf, sizeof(buf));
    detect(buf, len, "hex.jpg", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_DOUBLE);
    CHECK(r.outer_kind == SECDETECT_KIND_HEX);
    CHECK(r.inner_kind == SECDETECT_KIND_JPEG);
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);

    len = b32_encode(GIF_BYTES, sizeof(GIF_BYTES), buf, sizeof(buf));
    detect(buf, len, "b32.gif", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_DOUBLE);
    CHECK(r.outer_kind == SECDETECT_KIND_BASE32);
    CHECK(r.inner_kind == SECDETECT_KIND_GIF);
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);

    len = b64_encode(PNG_BYTES, sizeof(PNG_BYTES), buf, sizeof(buf));
    {
        int n = snprintf(uri, sizeof(uri), "data:image/png;base64,%s", buf);
        CHECK(n > 0 && (size_t) n < sizeof(uri));
    }
    detect(uri, strlen(uri), "uri.png", NULL, &r);
    CHECK(r.cls == SECDETECT_CLASS_DOUBLE);
    CHECK(r.outer_kind == SECDETECT_KIND_DATA_URI);
    CHECK(r.inner_kind == SECDETECT_KIND_PNG);
    CHECK(r.decision == SECDETECT_DECISION_ALLOW);

    /* MIME-wrapped Base64 with embedded newlines must still peel. */
    {
        char wrapped[8192];
        size_t wi = 0;
        size_t i;
        for (i = 0; i < len; i++) {
            if (wi + 2 >= sizeof(wrapped))
                break;
            wrapped[wi++] = buf[i];
            if ((i + 1) % 16 == 0)
                wrapped[wi++] = '\n';
        }
        wrapped[wi] = '\0';
        detect(wrapped, wi, "wrapped.png", NULL, &r);
        CHECK_MSG(r.inner_kind == SECDETECT_KIND_PNG, "mime-wrapped b64");
        CHECK(r.decision == SECDETECT_DECISION_ALLOW);
    }

    /* URL-safe alphabet with '-' and '_' decodes as Base64. */
    {
        char urlsafe[4096];
        size_t i;
        for (i = 0; i < len; i++) {
            urlsafe[i] = buf[i] == '+' ? '-' : (buf[i] == '/' ? '_' : buf[i]);
        }
        urlsafe[len] = '\0';
        detect(urlsafe, len, "url.png", NULL, &r);
        CHECK(r.inner_kind == SECDETECT_KIND_PNG);
    }
}

static void
test_depth_and_corruption_limits(void)
{
    secdetect_result_t r;
    secdetect_options_t opt;
    uint8_t *chain;
    size_t chain_len;
    static const uint8_t garbage[64] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    char encoded[256];
    size_t elen;
    unsigned depth;

    /* A real 24-deep chain must be stopped by the default depth cap. */
    make_b64_chain(PNG_BYTES, sizeof(PNG_BYTES), 24, &chain, &chain_len);
    CHECK(chain_len > 1000);
    detect(chain, chain_len, "superdeep.png", NULL, &r);
    CHECK(r.status == SECDETECT_E_DEPTH);
    CHECK(r.cls == SECDETECT_CLASS_REJECT);
    CHECK(r.decision == SECDETECT_DECISION_ERROR);
    CHECK(r.depth == SECDETECT_DEFAULT_DEPTH);
    CHECK(has_reason(&r, "depth_limit"));
    CHECK(r.layer_count <= SECDETECT_MAX_LAYERS);
    free(chain);

    /* Lower explicit cap: depth 4 stops a depth-10 chain. */
    secdetect_options_default(&opt);
    opt.max_depth = 4;
    make_b64_chain(PNG_BYTES, sizeof(PNG_BYTES), 10, &chain, &chain_len);
    detect(chain, chain_len, "deep10.png", &opt, &r);
    CHECK(r.status == SECDETECT_E_DEPTH);
    CHECK(r.depth == 4);
    free(chain);

    /* Cap of 1 rejects even a double chain at the second wrap. */
    secdetect_options_default(&opt);
    opt.max_depth = 1;
    make_b64_chain(PNG_BYTES, sizeof(PNG_BYTES), 2, &chain, &chain_len);
    detect(chain, chain_len, "d2.png", &opt, &r);
    CHECK(r.status == SECDETECT_E_DEPTH);
    CHECK(r.depth == 1);
    free(chain);

    /* Encoded but payload is unrecognisable corruption: observable reject,
     * never a crash. */
    elen = b64_encode(garbage, sizeof(garbage), encoded, sizeof(encoded));
    detect(encoded, elen, "broken.png", NULL, &r);
    CHECK(r.status == SECDETECT_OK);
    CHECK(r.decision == SECDETECT_DECISION_REJECT);
    CHECK(r.cls == SECDETECT_CLASS_REJECT);
    CHECK(r.inner_kind == SECDETECT_KIND_UNKNOWN);

    /* Invalid encoding alphabet is simply not a wrapper. */
    {
        const char *junk = "!!!!!!!!!!not-base64!!!";
        detect((const uint8_t *) junk, strlen(junk), "x.png", NULL, &r);
    }
    CHECK(r.decision == SECDETECT_DECISION_REJECT);

    /* Truncated slice of a deep chain: bounded return, no crash. */
    make_b64_chain(PNG_BYTES, sizeof(PNG_BYTES), 5, &chain, &chain_len);
    {
        size_t cut = chain_len < 37 ? chain_len : 37;
        for (depth = 0; depth < 3; depth++) {
            detect(chain, cut, "cut.png", NULL, &r);
            CHECK(r.status == SECDETECT_OK ||
                  r.status == SECDETECT_E_DEPTH ||
                  r.status == SECDETECT_E_CORRUPT ||
                  r.status == SECDETECT_E_BUFFER);
            cut = cut > 7 ? cut / 2 : cut;
        }
    }
    free(chain);
}

static void
test_buffer_caps(void)
{
    secdetect_result_t r;
    secdetect_options_t opt;
    uint8_t *big;
    size_t big_len = 100 * 1024;
    char encoded[9000];
    size_t elen;

    big = malloc(big_len);
    CHECK(big != NULL);
    memcpy(big, JPEG_BYTES, sizeof(JPEG_BYTES));
    memset(big + sizeof(JPEG_BYTES), 0x5A, big_len - sizeof(JPEG_BYTES));

    secdetect_options_default(&opt);
    opt.max_scan_bytes = 128;
    opt.max_layer_bytes = 128;
    detect(big, big_len, "big.jpg", &opt, &r);
    CHECK(r.scanned_bytes == 128);
    CHECK(r.inner_kind == SECDETECT_KIND_JPEG);
    CHECK(r.peak_buffer_bytes <= 128 + 128);
    free(big);

    /* Encoded stream far larger than the layer cap: decoder stops at the
     * cap, reports truncation and still reads the inner magic prefix. */
    {
        uint8_t payload[5000];
        memcpy(payload, PNG_BYTES, sizeof(PNG_BYTES));
        memset(payload + sizeof(PNG_BYTES), 0x77,
            sizeof(payload) - sizeof(PNG_BYTES));
        elen = b64_encode(payload, sizeof(payload), encoded, sizeof(encoded));
        secdetect_options_default(&opt);
        opt.max_scan_bytes = 2048;
        opt.max_layer_bytes = 512;
        detect(encoded, elen, "cap.png", &opt, &r);
        CHECK(r.scanned_bytes == 2048);
        CHECK(r.peak_buffer_bytes <= 2048 + 512);
        CHECK(r.inner_kind == SECDETECT_KIND_PNG);
        CHECK(has_reason(&r, "layer_truncated"));
    }

    /* Runtime caps can only lower, never raise past the compiled ceiling. */
    secdetect_options_default(&opt);
    opt.max_scan_bytes = SECDETECT_ABS_MAX_SCAN_BYTES * 10;
    opt.max_depth = SECDETECT_ABS_MAX_DEPTH * 10;
    detect(PNG_BYTES, sizeof(PNG_BYTES), "a.png", &opt, &r);
    CHECK(r.status == SECDETECT_OK);
    CHECK(r.depth == 0);
}

static void
test_large_file_and_file_api(void)
{
    char path[] = "/tmp/secdetect_test_XXXXXX";
    char path2[] = "/tmp/secdetect_test_d_XXXXXX";
    int fd;
    secdetect_result_t r;
    secdetect_status_t st;
    uint8_t prefix[512];
    char b64[256];
    size_t blen;
    const uint64_t four_gib = 4ULL * 1024 * 1024 * 1024;

    fd = mkstemp(path);
    CHECK_MSG(fd >= 0, "mkstemp failed");
    if (fd >= 0) {
        memcpy(prefix, JPEG_BYTES, sizeof(JPEG_BYTES));
        memset(prefix + sizeof(JPEG_BYTES), 0xAB,
            sizeof(prefix) - sizeof(JPEG_BYTES));
        CHECK(write(fd, prefix, sizeof(prefix)) == (ssize_t) sizeof(prefix));
        CHECK(ftruncate(fd, (off_t) four_gib) == 0);
        close(fd);

        st = secdetect_detect_file(path, NULL, &r);
        CHECK_MSG(st == SECDETECT_OK, "4GiB sparse jpg status");
        CHECK(r.input_bytes == four_gib);
        CHECK(r.scanned_bytes == SECDETECT_DEFAULT_SCAN_BYTES);
        CHECK(r.peak_buffer_bytes == SECDETECT_DEFAULT_SCAN_BYTES);
        CHECK(r.cls == SECDETECT_CLASS_SINGLE);
        CHECK(r.decision == SECDETECT_DECISION_ALLOW);
        unlink(path);
    }

    fd = mkstemp(path2);
    CHECK_MSG(fd >= 0, "mkstemp2 failed");
    if (fd >= 0) {
        blen = b64_encode(PNG_BYTES, sizeof(PNG_BYTES), b64, sizeof(b64));
        CHECK(write(fd, b64, blen) == (ssize_t) blen);
        CHECK(write(fd, "\n", 1) == 1);
        memset(prefix, 'Z', sizeof(prefix));
        CHECK(write(fd, prefix, sizeof(prefix)) == (ssize_t) sizeof(prefix));
        CHECK(ftruncate(fd, (off_t) four_gib) == 0);
        close(fd);

        st = secdetect_detect_file(path2, NULL, &r);
        CHECK_MSG(st == SECDETECT_OK, "4GiB sparse double status");
        CHECK(r.input_bytes == four_gib);
        CHECK(r.scanned_bytes == SECDETECT_DEFAULT_SCAN_BYTES);
        CHECK(r.cls == SECDETECT_CLASS_DOUBLE);
        CHECK(r.inner_kind == SECDETECT_KIND_PNG);
        CHECK(r.decision == SECDETECT_DECISION_ALLOW);
        unlink(path2);
    }

    /* Regular small file through the file API with extension cross-check. */
    {
        const char *tmp = "/tmp/secdetect_test_small.png";
        CHECK(write_file(tmp, PNG_BYTES, sizeof(PNG_BYTES)) == 0);
        st = secdetect_detect_file(tmp, NULL, &r);
        CHECK(st == SECDETECT_OK);
        CHECK(r.cls == SECDETECT_CLASS_SINGLE);
        CHECK(r.decision == SECDETECT_DECISION_ALLOW);
        unlink(tmp);

        st = secdetect_detect_file("/nonexistent/secdetect_missing_file",
            NULL, &r);
        CHECK(st == SECDETECT_E_IO);
        CHECK(r.decision == SECDETECT_DECISION_ERROR);
    }
}

static void
test_gate_json(void)
{
    char out[4096];
    int rc;
    char encoded[256];
    size_t len;

    rc = secdetect_gate_buffer(PNG_BYTES, sizeof(PNG_BYTES), "a.png",
        NULL, out, sizeof(out));
    CHECK(rc == 0);
    CHECK(strstr(out, "\"decision\":\"allow\"") != NULL);
    CHECK(strstr(out, "\"class\":\"single\"") != NULL);

    rc = secdetect_gate_buffer(PNG_BYTES, sizeof(PNG_BYTES), "a.jpg",
        NULL, out, sizeof(out));
    CHECK(rc == 1);
    CHECK(strstr(out, "\"decision\":\"reject\"") != NULL);

    len = b64_encode(PNG_BYTES, sizeof(PNG_BYTES), encoded, sizeof(encoded));
    rc = secdetect_gate_buffer(encoded, len, "a.png", NULL, out,
        sizeof(out));
    CHECK(rc == 0);
    CHECK(strstr(out, "\"depth\":1") != NULL);

    rc = secdetect_gate_buffer(PNG_BYTES, sizeof(PNG_BYTES), "a.png",
        NULL, out, 4);
    CHECK(rc == 3);

    rc = secdetect_gate_buffer(NULL, 0, NULL, NULL, NULL, 0);
    CHECK(rc == 3);
}

static uint32_t
xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

/* Deterministic mutation/fuzz sweep: must never crash or leave the result
 * with an out-of-range enum.  Run under ASan/UBSan in CI. */
static void
test_fuzz_sweep(void)
{
    static const uint8_t seeds[][64] = {
        { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A },
        { 0xFF, 0xD8, 0xFF, 0xE0 },
        { 'G', 'I', 'F', '8', '9', 'a' },
        { 'i', 'V', 'B', 'O', 'R', 'w', '0', 'K', 'G', 'g', 'o', '=' },
        { 0x7F, 'E', 'L', 'F' },
        { 'P', 'K', 0x03, 0x04 }
    };
    uint8_t buf[2048];
    uint32_t state = 0x12345678u;
    unsigned iteration;

    for (iteration = 0; iteration < 4000; iteration++) {
        const uint8_t *seed = seeds[iteration % 6];
        size_t seed_len = (size_t) (iteration % 6 == 3 ? 12 : 8);
        size_t len = (size_t) (xorshift32(&state) % sizeof(buf));
        secdetect_result_t r;
        secdetect_status_t st;

        memcpy(buf, seed, seed_len);
        if (len < seed_len)
            len = seed_len;
        {
            size_t i;
            for (i = seed_len; i < len; i++)
                buf[i] = (uint8_t) (xorshift32(&state) >> 16);
            /* Mutate a few seed bytes too. */
            for (i = 0; i < seed_len; i++)
                buf[i] ^= (uint8_t) (xorshift32(&state) & 0xFF);
        }
        st = detect(buf, len,
            (iteration & 1) ? "fuzz.png" : "fuzz.jpg", NULL, &r);
        CHECK_MSG(st >= SECDETECT_OK && st <= SECDETECT_E_NOMEM,
            "status in range");
        CHECK(r.cls <= SECDETECT_CLASS_REJECT);
        CHECK(r.decision <= SECDETECT_DECISION_ERROR);
        CHECK(r.inner_kind <= SECDETECT_KIND_DATA_URI);
        CHECK(r.layer_count <= SECDETECT_MAX_LAYERS);
        CHECK(r.reason_count <= SECDETECT_MAX_REASONS);
    }
}

int
main(void)
{
    test_api_contract();
    test_outer_formats();
    test_four_classes();
    test_other_codecs_and_data_uri();
    test_depth_and_corruption_limits();
    test_buffer_caps();
    test_large_file_and_file_api();
    test_gate_json();
    test_fuzz_sweep();

    printf("secdetect_test: %u checks, %u failures\n", g_checks,
        g_failures);
    return g_failures == 0 ? 0 : 1;
}
