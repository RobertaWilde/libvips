/*
 * secdetect.c - bounded recursive secondary-encoding detection.
 *
 * See secdetect.h for the contract.  This file is C11 with no external
 * dependencies beyond libc.  There is no mutable global state: all
 * tables are const and every working buffer is local to a call, which
 * makes concurrent invocation from upload threads race-free.
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static size_t
sd_min_size(size_t a, size_t b)
{
    return a < b ? a : b;
}

static unsigned
sd_min_uint(unsigned a, unsigned b)
{
    return a < b ? a : b;
}

static int
sd_is_ws(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
           c == '\v' || c == '\f';
}

static int
sd_ci_eq_n(const unsigned char *p, const char *lit, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned char a = p[i];
        unsigned char b = (unsigned char) lit[i];
        if (a >= 'A' && a <= 'Z')
            a = (unsigned char) (a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z')
            b = (unsigned char) (b + ('a' - 'A'));
        if (a != b)
            return 0;
    }
    return 1;
}

/* Case-insensitive substring search limited to the first @scan bytes. */
static int
sd_ci_find(const unsigned char *p, size_t n, const char *needle,
    size_t scan)
{
    size_t nl = strlen(needle);
    size_t limit = sd_min_size(n, scan);
    size_t i;

    if (nl == 0 || nl > limit)
        return 0;
    for (i = 0; i + nl <= limit; i++) {
        if (sd_ci_eq_n(p + i, needle, nl))
            return 1;
    }
    return 0;
}

static int
sd_has_prefix(const unsigned char *p, size_t n, const void *sig,
    size_t slen)
{
    return n >= slen && memcmp(p, sig, slen) == 0;
}

static void
sd_add_reason(secdetect_result_t *r, const char *code)
{
    unsigned i;

    for (i = 0; i < r->reason_count; i++) {
        if (strcmp(r->reasons[i], code) == 0)
            return;
    }
    if (r->reason_count < SECDETECT_MAX_REASONS)
        r->reasons[r->reason_count++] = code;
}

static void
sd_push_layer(secdetect_result_t *r, secdetect_kind_t presentation,
    secdetect_kind_t codec, uint64_t bytes, uint64_t decoded,
    int truncated)
{
    secdetect_layer_t *layer;

    if (r->layer_count >= SECDETECT_MAX_LAYERS)
        return;
    layer = &r->layers[r->layer_count++];
    layer->presentation = (uint32_t) presentation;
    layer->codec = (uint32_t) codec;
    layer->bytes = bytes;
    layer->decoded = decoded;
    layer->truncated = truncated ? 1u : 0u;
}

/* ------------------------------------------------------------------ */
/* Format metadata                                                     */
/* ------------------------------------------------------------------ */

SECDETECT_API const secdetect_format_info_t *
secdetect_format_info(secdetect_kind_t kind)
{
    static const secdetect_format_info_t infos[
        SECDETECT_KIND_DATA_URI + 1] = {
        [SECDETECT_KIND_UNKNOWN] = { SECDETECT_KIND_UNKNOWN, "unknown",
            "application/octet-stream", NULL, 0 },
        [SECDETECT_KIND_JPEG] = { SECDETECT_KIND_JPEG, "jpeg", "image/jpeg",
            "jpg", 1 },
        [SECDETECT_KIND_PNG] = { SECDETECT_KIND_PNG, "png", "image/png",
            "png", 1 },
        [SECDETECT_KIND_GIF] = { SECDETECT_KIND_GIF, "gif", "image/gif",
            "gif", 1 },
        [SECDETECT_KIND_WEBP] = { SECDETECT_KIND_WEBP, "webp", "image/webp",
            "webp", 1 },
        [SECDETECT_KIND_BMP] = { SECDETECT_KIND_BMP, "bmp", "image/bmp",
            "bmp", 1 },
        [SECDETECT_KIND_TIFF] = { SECDETECT_KIND_TIFF, "tiff", "image/tiff",
            "tiff", 1 },
        [SECDETECT_KIND_ICO] = { SECDETECT_KIND_ICO, "ico", "image/x-icon",
            "ico", 1 },
        [SECDETECT_KIND_AVIF] = { SECDETECT_KIND_AVIF, "avif", "image/avif",
            "avif", 1 },
        [SECDETECT_KIND_HEIF] = { SECDETECT_KIND_HEIF, "heif", "image/heif",
            "heic", 1 },
        [SECDETECT_KIND_JXL] = { SECDETECT_KIND_JXL, "jxl", "image/jxl",
            "jxl", 1 },
        [SECDETECT_KIND_PNM] = { SECDETECT_KIND_PNM, "pnm",
            "image/x-portable-anymap", "pnm", 1 },
        [SECDETECT_KIND_PSD] = { SECDETECT_KIND_PSD, "psd",
            "image/vnd.adobe.photoshop", "psd", 1 },
        [SECDETECT_KIND_SVG] = { SECDETECT_KIND_SVG, "svg", "image/svg+xml",
            "svg", 1 },
        [SECDETECT_KIND_PDF] = { SECDETECT_KIND_PDF, "pdf", "application/pdf",
            "pdf", 0 },
        [SECDETECT_KIND_HTML] = { SECDETECT_KIND_HTML, "html", "text/html",
            "html", 0 },
        [SECDETECT_KIND_XML] = { SECDETECT_KIND_XML, "xml", "application/xml",
            "xml", 0 },
        [SECDETECT_KIND_SCRIPT] = { SECDETECT_KIND_SCRIPT, "script",
            "application/x-script", NULL, 0 },
        [SECDETECT_KIND_TEXT] = { SECDETECT_KIND_TEXT, "text", "text/plain",
            "txt", 0 },
        [SECDETECT_KIND_ZIP] = { SECDETECT_KIND_ZIP, "zip", "application/zip",
            "zip", 0 },
        [SECDETECT_KIND_GZIP] = { SECDETECT_KIND_GZIP, "gzip",
            "application/gzip", "gz", 0 },
        [SECDETECT_KIND_BZIP2] = { SECDETECT_KIND_BZIP2, "bzip2",
            "application/x-bzip2", "bz2", 0 },
        [SECDETECT_KIND_XZ] = { SECDETECT_KIND_XZ, "xz", "application/x-xz",
            "xz", 0 },
        [SECDETECT_KIND_ELF] = { SECDETECT_KIND_ELF, "elf",
            "application/x-elf", "elf", 0 },
        [SECDETECT_KIND_PE] = { SECDETECT_KIND_PE, "pe",
            "application/x-dosexec", "exe", 0 },
        [SECDETECT_KIND_BASE64] = { SECDETECT_KIND_BASE64, "base64",
            "text/x-base64", NULL, 0 },
        [SECDETECT_KIND_BASE32] = { SECDETECT_KIND_BASE32, "base32",
            "text/x-base32", NULL, 0 },
        [SECDETECT_KIND_HEX] = { SECDETECT_KIND_HEX, "hex", "text/x-hex",
            NULL, 0 },
        [SECDETECT_KIND_PCTENC] = { SECDETECT_KIND_PCTENC, "percent-encoded",
            "text/x-percent", NULL, 0 },
        [SECDETECT_KIND_DATA_URI] = { SECDETECT_KIND_DATA_URI, "data-uri",
            "data uri", NULL, 0 }
    };

    if ((unsigned) kind <= SECDETECT_KIND_DATA_URI)
        return &infos[kind];
    return &infos[SECDETECT_KIND_UNKNOWN];
}

SECDETECT_API const char *
secdetect_kind_name(secdetect_kind_t kind)
{
    return secdetect_format_info(kind)->name;
}

SECDETECT_API const char *
secdetect_status_name(secdetect_status_t status)
{
    switch (status) {
    case SECDETECT_OK: return "ok";
    case SECDETECT_E_ARG: return "invalid_argument";
    case SECDETECT_E_TOO_LARGE: return "too_large";
    case SECDETECT_E_DEPTH: return "depth_limit";
    case SECDETECT_E_BUFFER: return "buffer_cap";
    case SECDETECT_E_CORRUPT: return "corrupt_embedded";
    case SECDETECT_E_UNKNOWN: return "unknown_format";
    case SECDETECT_E_IO: return "io_error";
    case SECDETECT_E_NOMEM: return "out_of_memory";
    default: return "error";
    }
}

SECDETECT_API const char *
secdetect_class_name(secdetect_class_t cls)
{
    switch (cls) {
    case SECDETECT_CLASS_SINGLE: return "single";
    case SECDETECT_CLASS_DOUBLE: return "double";
    case SECDETECT_CLASS_MULTI: return "multi";
    case SECDETECT_CLASS_SPOOF_EXT: return "spoof_ext";
    case SECDETECT_CLASS_REJECT: return "reject";
    default: return "unknown";
    }
}

SECDETECT_API const char *
secdetect_decision_name(secdetect_decision_t decision)
{
    switch (decision) {
    case SECDETECT_DECISION_ALLOW: return "allow";
    case SECDETECT_DECISION_REJECT: return "reject";
    case SECDETECT_DECISION_ERROR: return "error";
    default: return "unknown";
    }
}

/* ------------------------------------------------------------------ */
/* Extension handling                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *ext;
    secdetect_kind_t kind;
} sd_ext_entry;

static const sd_ext_entry sd_ext_table[] = {
    { "jpg", SECDETECT_KIND_JPEG },
    { "jpeg", SECDETECT_KIND_JPEG },
    { "png", SECDETECT_KIND_PNG },
    { "gif", SECDETECT_KIND_GIF },
    { "webp", SECDETECT_KIND_WEBP },
    { "bmp", SECDETECT_KIND_BMP },
    { "tif", SECDETECT_KIND_TIFF },
    { "tiff", SECDETECT_KIND_TIFF },
    { "ico", SECDETECT_KIND_ICO },
    { "avif", SECDETECT_KIND_AVIF },
    { "heif", SECDETECT_KIND_HEIF },
    { "heic", SECDETECT_KIND_HEIF },
    { "jxl", SECDETECT_KIND_JXL },
    { "pnm", SECDETECT_KIND_PNM },
    { "ppm", SECDETECT_KIND_PNM },
    { "pgm", SECDETECT_KIND_PNM },
    { "pbm", SECDETECT_KIND_PNM },
    { "psd", SECDETECT_KIND_PSD },
    { "svg", SECDETECT_KIND_SVG },
    { "pdf", SECDETECT_KIND_PDF },
    { "zip", SECDETECT_KIND_ZIP },
    { "gz", SECDETECT_KIND_GZIP },
    { "bz2", SECDETECT_KIND_BZIP2 },
    { "xz", SECDETECT_KIND_XZ },
    { "elf", SECDETECT_KIND_ELF },
    { "exe", SECDETECT_KIND_PE },
    { "dll", SECDETECT_KIND_PE },
    { "php", SECDETECT_KIND_SCRIPT },
    { "php3", SECDETECT_KIND_SCRIPT },
    { "php5", SECDETECT_KIND_SCRIPT },
    { "phtml", SECDETECT_KIND_SCRIPT },
    { "asp", SECDETECT_KIND_SCRIPT },
    { "aspx", SECDETECT_KIND_SCRIPT },
    { "jsp", SECDETECT_KIND_SCRIPT },
    { "sh", SECDETECT_KIND_SCRIPT },
    { "py", SECDETECT_KIND_SCRIPT },
    { "rb", SECDETECT_KIND_SCRIPT },
    { "cgi", SECDETECT_KIND_SCRIPT },
    { "html", SECDETECT_KIND_HTML },
    { "htm", SECDETECT_KIND_HTML },
    { "xml", SECDETECT_KIND_XML },
    { "txt", SECDETECT_KIND_TEXT }
};

static secdetect_kind_t
sd_ext_kind(const char *ext)
{
    size_t i;

    if (ext == NULL || ext[0] == '\0')
        return SECDETECT_KIND_UNKNOWN;
    for (i = 0; i < sizeof(sd_ext_table) / sizeof(sd_ext_table[0]); i++) {
        if (strcmp(ext, sd_ext_table[i].ext) == 0)
            return sd_ext_table[i].kind;
    }
    return SECDETECT_KIND_UNKNOWN;
}

static const char *
sd_basename(const char *filename)
{
    const char *base = strrchr(filename, '/');
#if defined(_WIN32)
    const char *win = strrchr(filename, '\\');
    if (win && (!base || win > base))
        base = win;
#endif
    return base ? base + 1 : filename;
}

static void
sd_normalize_ext(const char *filename, char *out, size_t out_size)
{
    const char *dot;
    size_t i = 0;

    if (out_size == 0)
        return;
    out[0] = '\0';
    if (filename == NULL)
        return;
    dot = strrchr(sd_basename(filename), '.');
    if (dot == NULL || dot[1] == '\0')
        return;
    dot++;
    while (dot[i] != '\0' && i + 1 < out_size) {
        char c = dot[i];
        out[i] = (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
        i++;
    }
    out[i] = '\0';
}

/* Returns 1 for a double-extension name with an executable/script
 * intermediate suffix such as "shell.php.jpg". */
static int
sd_has_dangerous_intermediate_ext(const char *filename)
{
    const char *base;
    const char *dot;
    const char *next_dot;
    char suffix[SECDETECT_EXT_SIZE];
    size_t len;

    if (filename == NULL)
        return 0;
    base = sd_basename(filename);
    dot = strchr(base, '.');
    while (dot != NULL) {
        next_dot = strchr(dot + 1, '.');
        if (next_dot == NULL)
            break; /* final extension */
        len = (size_t) (next_dot - (dot + 1));
        if (len > 0 && len < sizeof(suffix)) {
            size_t i;
            for (i = 0; i < len; i++) {
                char c = dot[1 + i];
                suffix[i] = (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
            }
            suffix[len] = '\0';
            if (sd_ext_kind(suffix) == SECDETECT_KIND_SCRIPT ||
                sd_ext_kind(suffix) == SECDETECT_KIND_PE ||
                sd_ext_kind(suffix) == SECDETECT_KIND_ELF)
                return 1;
        }
        dot = next_dot;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Text / binary format sniffing (outer-truth detection)              */
/* ------------------------------------------------------------------ */

static secdetect_kind_t
sd_detect_format(const unsigned char *p, size_t n)
{
    static const unsigned char png_sig[8] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A
    };
    static const unsigned char jxlc_sig[2] = { 0xFF, 0x0A };
    static const unsigned char jxl_container[12] = {
        0x00, 0x00, 0x00, 0x0C, 'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A
    };
    static const unsigned char elf_sig[4] = { 0x7F, 'E', 'L', 'F' };
    static const unsigned char xz_sig[6] = { 0xFD, '7', 'z', 'X', 'Z', 0x00 };
    static const unsigned char bz_sig[3] = { 'B', 'Z', 'h' };
    static const unsigned char pdf_sig[5] = { '%', 'P', 'D', 'F', '-' };
    static const unsigned char zip_sig1[4] = { 'P', 'K', 0x03, 0x04 };
    static const unsigned char zip_sig2[4] = { 'P', 'K', 0x05, 0x06 };
    static const unsigned char zip_sig3[4] = { 'P', 'K', 0x07, 0x08 };

    if (sd_has_prefix(p, n, (const unsigned char *) "\xFF\xD8\xFF", 3))
        return SECDETECT_KIND_JPEG;
    if (sd_has_prefix(p, n, jxlc_sig, sizeof(jxlc_sig)) ||
        sd_has_prefix(p, n, jxl_container, sizeof(jxl_container)))
        return SECDETECT_KIND_JXL;
    if (sd_has_prefix(p, n, png_sig, sizeof(png_sig)))
        return SECDETECT_KIND_PNG;
    if (sd_has_prefix(p, n, "GIF87a", 6) || sd_has_prefix(p, n, "GIF89a", 6))
        return SECDETECT_KIND_GIF;
    if (n >= 12 && memcmp(p, "RIFF", 4) == 0 && memcmp(p + 8, "WEBP", 4) == 0)
        return SECDETECT_KIND_WEBP;
    if (sd_has_prefix(p, n, "BM", 2))
        return SECDETECT_KIND_BMP;
    if (sd_has_prefix(p, n, "II\x2A\x00", 4) ||
        sd_has_prefix(p, n, "MM\x00\x2A", 4))
        return SECDETECT_KIND_TIFF;
    if (sd_has_prefix(p, n, "\x00\x00\x01\x00", 4))
        return SECDETECT_KIND_ICO;
    if (sd_has_prefix(p, n, "8BPS", 4))
        return SECDETECT_KIND_PSD;
    if (sd_has_prefix(p, n, pdf_sig, sizeof(pdf_sig)))
        return SECDETECT_KIND_PDF;
    if (sd_has_prefix(p, n, zip_sig1, 4) ||
        sd_has_prefix(p, n, zip_sig2, 4) ||
        sd_has_prefix(p, n, zip_sig3, 4))
        return SECDETECT_KIND_ZIP;
    if (sd_has_prefix(p, n, "\x1F\x8B", 2))
        return SECDETECT_KIND_GZIP;
    if (sd_has_prefix(p, n, bz_sig, sizeof(bz_sig)))
        return SECDETECT_KIND_BZIP2;
    if (sd_has_prefix(p, n, xz_sig, sizeof(xz_sig)))
        return SECDETECT_KIND_XZ;
    if (sd_has_prefix(p, n, elf_sig, sizeof(elf_sig)))
        return SECDETECT_KIND_ELF;
    if (sd_has_prefix(p, n, "MZ", 2))
        return SECDETECT_KIND_PE;

    /* ISO-BMFF family (AVIF/HEIF): magic lives at offset 4. */
    if (n >= 12 && memcmp(p + 4, "ftyp", 4) == 0) {
        if (memcmp(p + 8, "avif", 4) == 0 ||
            memcmp(p + 8, "avis", 4) == 0 ||
            memcmp(p + 8, "miaf", 4) == 0 ||
            memcmp(p + 8, "mif1", 4) == 0)
            return SECDETECT_KIND_AVIF;
        if (memcmp(p + 8, "heic", 4) == 0 ||
            memcmp(p + 8, "heix", 4) == 0 ||
            memcmp(p + 8, "hevc", 4) == 0 ||
            memcmp(p + 8, "hevx", 4) == 0)
            return SECDETECT_KIND_HEIF;
    }

    if (n >= 3 && (p[0] == 'P') && (p[1] >= '1' && p[1] <= '6') &&
        sd_is_ws(p[2]))
        return SECDETECT_KIND_PNM;

    /* ---- text-family heuristics, bounded to the prefix ---- */
    {
        size_t start = 0;
        size_t probe = sd_min_size(n, 1024);

        /* skip a UTF-8 BOM and leading whitespace for root-element checks */
        if (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF)
            start = 3;
        while (start < probe && sd_is_ws(p[start]))
            start++;

        if (sd_ci_find(p, n, "<!doctype svg", 1024))
            return SECDETECT_KIND_SVG;
        if ((start + 4 <= n && sd_ci_eq_n(p + start, "<svg", 4)) ||
            (sd_ci_find(p, n, "<?xml", 256) && sd_ci_find(p, n, "<svg", 1024)))
            return SECDETECT_KIND_SVG;
        if (sd_ci_find(p, n, "<!doctype html", 512) ||
            (start + 5 <= n && sd_ci_eq_n(p + start, "<html", 5)))
            return SECDETECT_KIND_HTML;
        if (start + 5 <= n && sd_ci_eq_n(p + start, "<?xml", 5))
            return SECDETECT_KIND_XML;
        if (n >= 2 && p[0] == '#' && p[1] == '!')
            return SECDETECT_KIND_SCRIPT;
        if (sd_ci_find(p, n, "<?php", 256) || sd_ci_find(p, n, "<?=", 256))
            return SECDETECT_KIND_SCRIPT;

        /* Generic printable-text gate over a bounded sample. */
        if (n > 0) {
            size_t sample = sd_min_size(n, 512);
            size_t printable = 0;
            size_t i;
            for (i = 0; i < sample; i++) {
                unsigned char c = p[i];
                if (sd_is_ws(c) || (c >= 0x20 && c <= 0x7E) || c >= 0x80)
                    printable++;
            }
            if (printable * 100 >= sample * 98)
                return SECDETECT_KIND_TEXT;
        }
    }

    return SECDETECT_KIND_UNKNOWN;
}

/* ------------------------------------------------------------------ */
/* Encoding wrappers                                                    */
/* ------------------------------------------------------------------ */

typedef enum sd_wrap {
    SD_WRAP_NONE = 0,
    SD_WRAP_HEX,
    SD_WRAP_BASE32,
    SD_WRAP_BASE64,
    SD_WRAP_DATA_URI
} sd_wrap;

static int
sd_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int
sd_b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+' || c == '-')
        return 62;
    if (c == '/' || c == '_')
        return 63;
    return -1;
}

static int
sd_b32_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= '2' && c <= '7')
        return c - '2' + 26;
    return -1;
}

/* Length of the leading hex run.  The run may contain whitespace
 * (wrapped lines) and stops at the first non-hex, non-whitespace byte;
 * this keeps detection working when an encoded prefix is followed by
 * trailing data or a sparse-file zero hole.  Returns 0 when the
 * leading run carries fewer than 8 hex digits. */
static size_t
sd_hex_span(const unsigned char *p, size_t n)
{
    size_t count = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        if (sd_is_ws(p[i]))
            continue;
        if (sd_hex_val(p[i]) < 0)
            break;
        count++;
    }
    return count >= 8 ? i : 0;
}

/* Generic leading run scanner for Base32/Base64.  @val maps a byte to
 * its 6/5-bit value or -1.  @group_size is 8 (Base32) or 4 (Base64);
 * @allowed_pads lists legal trailing '=' counts for canonical input.
 * Returns the span to decode (ending right after padding when present)
 * or 0 if the prefix is not a plausible encoded layer. */
static size_t
sd_alpha_span(const unsigned char *p, size_t n,
    int (*val)(unsigned char), unsigned group_size,
    const unsigned *allowed_pads, unsigned allowed_count)
{
    size_t total = 0;
    size_t pads = 0;
    size_t pad_end = 0;
    int seen_pad = 0;
    size_t i;
    unsigned a;

    for (i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (sd_is_ws(c))
            continue;
        if (c == '=') {
            seen_pad = 1;
            pads++;
            pad_end = i + 1;
            total++;
            continue;
        }
        if (seen_pad || val(c) < 0)
            break;
        total++;
    }
    if (total < 8)
        return 0;
    if (seen_pad) {
        if (total % group_size != 0)
            return 0;
        for (a = 0; a < allowed_count; a++) {
            if (pads == allowed_pads[a])
                return pad_end;
        }
        return 0;
    }
    return i;
}

static long
sd_find_comma(const unsigned char *p, size_t n)
{
    size_t i;
    for (i = 5; i < n; i++) {
        if (p[i] == ',')
            return (long) i;
    }
    return -1;
}

static sd_wrap
sd_syntax_identify(const unsigned char *p, size_t n, size_t *span_out)
{
    long comma;
    static const unsigned b32_pads[] = { 1, 3, 4, 6 };
    static const unsigned b64_pads[] = { 1, 2 };
    size_t span;

    *span_out = n;
    if (n >= 5 && sd_ci_eq_n(p, "data:", 5)) {
        comma = sd_find_comma(p, n);
        if (comma >= 0)
            return SD_WRAP_DATA_URI;
    }
    /* Strict/narrow codecs first to avoid cross-decoding ambiguity. */
    span = sd_hex_span(p, n);
    if (span != 0) {
        *span_out = span;
        return SD_WRAP_HEX;
    }
    span = sd_alpha_span(p, n, sd_b32_val, 8, b32_pads,
        sizeof(b32_pads) / sizeof(b32_pads[0]));
    if (span != 0) {
        *span_out = span;
        return SD_WRAP_BASE32;
    }
    span = sd_alpha_span(p, n, sd_b64_val, 4, b64_pads,
        sizeof(b64_pads) / sizeof(b64_pads[0]));
    if (span != 0) {
        *span_out = span;
        return SD_WRAP_BASE64;
    }
    return SD_WRAP_NONE;
}

static secdetect_kind_t
sd_wrap_kind(sd_wrap wrap)
{
    switch (wrap) {
    case SD_WRAP_HEX: return SECDETECT_KIND_HEX;
    case SD_WRAP_BASE32: return SECDETECT_KIND_BASE32;
    case SD_WRAP_BASE64: return SECDETECT_KIND_BASE64;
    case SD_WRAP_DATA_URI: return SECDETECT_KIND_DATA_URI;
    case SD_WRAP_NONE:
    default: return SECDETECT_KIND_UNKNOWN;
    }
}

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t len;
    int truncated;
} sd_decoded;

static int
sd_emit(uint8_t *buf, size_t cap, size_t *out_len, uint8_t byte,
    int *truncated)
{
    if (*out_len >= cap) {
        *truncated = 1;
        return -1;
    }
    buf[(*out_len)++] = byte;
    return 0;
}

static int
sd_decode_hex(const unsigned char *in, size_t in_len, size_t cap,
    sd_decoded *out)
{
    size_t max_out = in_len / 2 + 1;
    size_t alloc = sd_min_size(cap, max_out);
    int hi = -1;
    size_t i;

    out->data = malloc(alloc ? alloc : 1);
    if (out->data == NULL)
        return -2;
    out->cap = alloc;
    out->len = 0;
    out->truncated = 0;
    for (i = 0; i < in_len; i++) {
        int v = sd_hex_val(in[i]);
        if (v < 0) {
            if (sd_is_ws(in[i]))
                continue;
            free(out->data);
            out->data = NULL;
            return -1;
        }
        if (hi < 0) {
            hi = v;
        } else {
            if (sd_emit(out->data, out->cap, &out->len,
                    (uint8_t) ((hi << 4) | v), &out->truncated) < 0)
                break;
            hi = -1;
        }
    }
    if (hi >= 0)
        out->truncated = 1;
    return 0;
}

/* Decode one Base64 group.  @gv holds 0..63 values and -2 for '='
 * padding; @gn is the number of collected tokens (4 for a full group,
 * less for a cut tail).  Returns -1 when the output cap is reached. */
static int
sd_b64_emit_group(const int *gv, int gn, sd_decoded *out)
{
    int pads = 0;
    int vals[4];
    int d;
    int k;

    for (k = 0; k < gn; k++) {
        if (gv[k] == -2)
            pads++;
        else
            vals[k - pads] = gv[k];
    }
    d = gn - pads;
    if (d >= 2 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) ((vals[0] << 2) | (vals[1] >> 4)),
            &out->truncated) < 0)
        return -1;
    if (d >= 3 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) (((vals[1] & 0x0F) << 4) | (vals[2] >> 2)),
            &out->truncated) < 0)
        return -1;
    if (d >= 4 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) (((vals[2] & 0x03) << 6) | vals[3]),
            &out->truncated) < 0)
        return -1;
    return 0;
}

static int
sd_decode_base64(const unsigned char *in, size_t in_len, size_t cap,
    sd_decoded *out)
{
    size_t max_out = in_len * 3 / 4 + 4;
    size_t alloc = sd_min_size(cap, max_out);
    int gv[4];
    int gn = 0;
    size_t i;

    out->data = malloc(alloc ? alloc : 1);
    if (out->data == NULL)
        return -2;
    out->cap = alloc;
    out->len = 0;
    out->truncated = 0;

    for (i = 0; i < in_len; i++) {
        unsigned char c = in[i];
        int token;

        if (sd_is_ws(c))
            continue;
        if (c == '=')
            token = -2;
        else {
            token = sd_b64_val(c);
            if (token < 0) {
                free(out->data);
                out->data = NULL;
                return -1;
            }
        }
        if (gn >= 4)
            break;
        gv[gn++] = token;
        if (gn == 4) {
            if (sd_b64_emit_group(gv, 4, out) < 0)
                return 0;
            gn = 0;
        }
    }
    if (gn > 0) {
        (void) sd_b64_emit_group(gv, gn, out);
        out->truncated = 1;
    }
    return 0;
}

/* Decode one Base32 group (8 tokens -> up to 5 bytes). */
static int
sd_b32_emit_group(const int *gv, int gn, sd_decoded *out)
{
    int pads = 0;
    int vals[8];
    int d;
    int k;

    for (k = 0; k < gn; k++) {
        if (gv[k] == -2)
            pads++;
        else
            vals[k - pads] = gv[k];
    }
    d = gn - pads;
    if (d >= 2 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) ((vals[0] << 3) | (vals[1] >> 2)),
            &out->truncated) < 0)
        return -1;
    if (d >= 4 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) (((vals[1] & 0x03) << 6) | (vals[2] << 1) |
                (vals[3] >> 4)),
            &out->truncated) < 0)
        return -1;
    if (d >= 5 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) (((vals[3] & 0x0F) << 4) | (vals[4] >> 1)),
            &out->truncated) < 0)
        return -1;
    if (d >= 7 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) (((vals[4] & 0x01) << 7) | (vals[5] << 2) |
                (vals[6] >> 3)),
            &out->truncated) < 0)
        return -1;
    if (d >= 8 && sd_emit(out->data, out->cap, &out->len,
            (uint8_t) (((vals[6] & 0x07) << 5) | vals[7]),
            &out->truncated) < 0)
        return -1;
    return 0;
}

static int
sd_decode_base32(const unsigned char *in, size_t in_len, size_t cap,
    sd_decoded *out)
{
    size_t max_out = in_len * 5 / 8 + 5;
    size_t alloc = sd_min_size(cap, max_out);
    int gv[8];
    int gn = 0;
    size_t i;

    out->data = malloc(alloc ? alloc : 1);
    if (out->data == NULL)
        return -2;
    out->cap = alloc;
    out->len = 0;
    out->truncated = 0;

    for (i = 0; i < in_len; i++) {
        unsigned char c = in[i];
        int token;

        if (sd_is_ws(c))
            continue;
        if (c == '=')
            token = -2;
        else {
            token = sd_b32_val(c);
            if (token < 0) {
                free(out->data);
                out->data = NULL;
                return -1;
            }
        }
        if (gn >= 8)
            break;
        gv[gn++] = token;
        if (gn == 8) {
            if (sd_b32_emit_group(gv, 8, out) < 0)
                return 0;
            gn = 0;
        }
    }
    if (gn > 0) {
        (void) sd_b32_emit_group(gv, gn, out);
        out->truncated = 1;
    }
    return 0;
}

static int
sd_decode_percent(const unsigned char *in, size_t in_len, size_t cap,
    sd_decoded *out)
{
    size_t alloc = sd_min_size(cap, in_len + 1);
    size_t i;

    out->data = malloc(alloc ? alloc : 1);
    if (out->data == NULL)
        return -2;
    out->cap = alloc;
    out->len = 0;
    out->truncated = 0;
    i = 0;
    while (i < in_len) {
        if (in[i] == '%' && i + 2 < in_len) {
            int hi = sd_hex_val(in[i + 1]);
            int lo = sd_hex_val(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                if (sd_emit(out->data, out->cap, &out->len,
                        (uint8_t) ((hi << 4) | lo),
                        &out->truncated) < 0)
                    break;
                i += 3;
                continue;
            }
        }
        if (sd_emit(out->data, out->cap, &out->len, in[i],
                &out->truncated) < 0)
            break;
        i++;
    }
    return 0;
}

static int
sd_peel_wrapper(sd_wrap wrap, const unsigned char *p, size_t n,
    size_t layer_cap, sd_decoded *decoded)
{
    if (wrap == SD_WRAP_HEX)
        return sd_decode_hex(p, n, layer_cap, decoded);
    if (wrap == SD_WRAP_BASE32)
        return sd_decode_base32(p, n, layer_cap, decoded);
    if (wrap == SD_WRAP_BASE64)
        return sd_decode_base64(p, n, layer_cap, decoded);
    if (wrap == SD_WRAP_DATA_URI) {
        long comma = sd_find_comma(p, n);
        const unsigned char *meta;
        const unsigned char *payload;
        size_t meta_len;
        size_t payload_len;

        if (comma < 0)
            return -1;
        meta = p + 5;
        meta_len = (size_t) comma - 5;
        payload = p + comma + 1;
        payload_len = n - (size_t) comma - 1;
        if (sd_ci_find(meta, meta_len, ";base64", meta_len))
            return sd_decode_base64(payload, payload_len, layer_cap, decoded);
        return sd_decode_percent(payload, payload_len, layer_cap, decoded);
    }
    return -1;
}

typedef struct {
    sd_wrap wrap;
    size_t span;
} sd_candidate;

/* A decoded layer makes progress when it contains another encoding or a
 * recognized terminal format. */
static int
sd_decoded_is_meaningful(const sd_decoded *decoded)
{
    size_t sub_span = 0;

    if (decoded->len == 0 || decoded->data == NULL)
        return 0;
    if (sd_syntax_identify(decoded->data, decoded->len, &sub_span) !=
        SD_WRAP_NONE)
        return 1;
    return sd_detect_format(decoded->data, decoded->len) !=
        SECDETECT_KIND_UNKNOWN;
}

/* Select and decode the best wrapper for @cur.  The Base32/Base64/Hex
 * alphabets overlap, so when several syntactic candidates exist the
 * component speculatively decodes each and keeps the one whose output
 * is a recognizable next layer.  With a single candidate the decode is
 * direct (no extra work on the common path).
 *
 * Returns 1 with @decoded filled (caller owns decoded->data), 0 when
 * @cur is not an encoding layer, or a negative decoder status. */
static int
sd_peel_best(const unsigned char *cur, size_t cur_len, size_t layer_cap,
    sd_wrap *chosen, size_t *used_span, sd_decoded *decoded)
{
    sd_candidate candidates[4];
    unsigned nc = 0;
    long comma;
    static const unsigned b32_pads[] = { 1, 3, 4, 6 };
    static const unsigned b64_pads[] = { 1, 2 };
    size_t span;
    unsigned i;

    if (cur_len >= 5 && sd_ci_eq_n(cur, "data:", 5)) {
        comma = sd_find_comma(cur, cur_len);
        if (comma >= 0) {
            candidates[nc].wrap = SD_WRAP_DATA_URI;
            candidates[nc].span = cur_len;
            nc++;
        }
    }
    span = sd_hex_span(cur, cur_len);
    if (span != 0 && nc < 4) {
        candidates[nc].wrap = SD_WRAP_HEX;
        candidates[nc].span = span;
        nc++;
    }
    span = sd_alpha_span(cur, cur_len, sd_b32_val, 8, b32_pads,
        sizeof(b32_pads) / sizeof(b32_pads[0]));
    if (span != 0 && nc < 4) {
        candidates[nc].wrap = SD_WRAP_BASE32;
        candidates[nc].span = span;
        nc++;
    }
    span = sd_alpha_span(cur, cur_len, sd_b64_val, 4, b64_pads,
        sizeof(b64_pads) / sizeof(b64_pads[0]));
    if (span != 0 && nc < 4) {
        candidates[nc].wrap = SD_WRAP_BASE64;
        candidates[nc].span = span;
        nc++;
    }
    if (nc == 0)
        return 0;

    if (nc == 1) {
        int rc = sd_peel_wrapper(candidates[0].wrap, cur,
            candidates[0].span, layer_cap, decoded);
        if (rc != 0)
            return rc;
        *chosen = candidates[0].wrap;
        *used_span = candidates[0].span;
        return 1;
    }

    for (i = 0; i < nc; i++) {
        sd_decoded tmp;
        int rc;

        memset(&tmp, 0, sizeof(tmp));
        rc = sd_peel_wrapper(candidates[i].wrap, cur, candidates[i].span,
            layer_cap, &tmp);
        if (rc == 0 && tmp.data != NULL && sd_decoded_is_meaningful(&tmp)) {
            *decoded = tmp;
            *chosen = candidates[i].wrap;
            *used_span = candidates[i].span;
            return 1;
        }
        free(tmp.data);
    }

    /* Ambiguous input with no recognizable decode: keep the first
     * syntactic candidate (narrowest alphabet priority). */
    {
        int rc = sd_peel_wrapper(candidates[0].wrap, cur,
            candidates[0].span, layer_cap, decoded);
        if (rc != 0)
            return rc;
        *chosen = candidates[0].wrap;
        *used_span = candidates[0].span;
        return 1;
    }
}

/* ------------------------------------------------------------------ */
/* Options                                                             */
/* ------------------------------------------------------------------ */

SECDETECT_API void
secdetect_options_default(secdetect_options_t *opt)
{
    if (opt == NULL)
        return;
    opt->max_scan_bytes = SECDETECT_DEFAULT_SCAN_BYTES;
    opt->max_layer_bytes = SECDETECT_DEFAULT_LAYER_BYTES;
    opt->max_depth = SECDETECT_DEFAULT_DEPTH;
    opt->check_extension = 1;
}

static void
sd_normalize_options(const secdetect_options_t *in,
    secdetect_options_t *out)
{
    secdetect_options_default(out);
    if (in == NULL)
        return;
    if (in->max_scan_bytes != 0)
        out->max_scan_bytes = sd_min_size(in->max_scan_bytes,
            SECDETECT_ABS_MAX_SCAN_BYTES);
    if (in->max_layer_bytes != 0)
        out->max_layer_bytes = sd_min_size(in->max_layer_bytes,
            SECDETECT_ABS_MAX_LAYER_BYTES);
    if (in->max_depth != 0)
        out->max_depth = sd_min_uint(in->max_depth,
            SECDETECT_ABS_MAX_DEPTH);
    out->check_extension = in->check_extension ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* Verdict policy                                                      */
/* ------------------------------------------------------------------ */

static void
sd_finalize(secdetect_result_t *r, const secdetect_options_t *opt,
    unsigned depth, secdetect_kind_t terminal, secdetect_status_t st,
    const char *filename)
{
    const secdetect_format_info_t *info = secdetect_format_info(terminal);
    int dangerous_double_ext = 0;
    int ext_match = -1;

    r->inner_kind = terminal;
    r->inner_name = info->name;
    r->expected_ext = info->ext;
    if (r->layer_count > 0)
        r->outer_kind = (secdetect_kind_t) r->layers[0].presentation;
    else
        r->outer_kind = terminal;
    r->outer_name = secdetect_kind_name(r->outer_kind);

    if (opt->check_extension && r->declared_ext_buf[0] != '\0') {
        secdetect_kind_t declared = sd_ext_kind(r->declared_ext_buf);
        if (declared != SECDETECT_KIND_UNKNOWN)
            ext_match = (declared == terminal) ? 1 : 0;
        if (ext_match == 0)
            sd_add_reason(r, "extension_mismatch");
        dangerous_double_ext = sd_has_dangerous_intermediate_ext(filename);
        if (dangerous_double_ext)
            sd_add_reason(r, "double_extension");
    }
    r->ext_match = ext_match;

    if (st == SECDETECT_E_ARG || st == SECDETECT_E_IO ||
        st == SECDETECT_E_NOMEM) {
        r->cls = SECDETECT_CLASS_REJECT;
        r->decision = SECDETECT_DECISION_ERROR;
        return;
    }
    if (st == SECDETECT_E_DEPTH || st == SECDETECT_E_BUFFER) {
        r->cls = SECDETECT_CLASS_REJECT;
        r->decision = SECDETECT_DECISION_ERROR;
        return;
    }
    if (st == SECDETECT_E_CORRUPT) {
        r->cls = SECDETECT_CLASS_REJECT;
        r->decision = SECDETECT_DECISION_REJECT;
        return;
    }

    if (terminal == SECDETECT_KIND_UNKNOWN) {
        r->cls = SECDETECT_CLASS_REJECT;
        r->decision = SECDETECT_DECISION_REJECT;
        sd_add_reason(r, "unknown_format");
        return;
    }

    if (depth >= 2) {
        r->cls = SECDETECT_CLASS_MULTI;
        sd_add_reason(r, "multi_layer_nesting");
    } else if (depth == 1) {
        r->cls = SECDETECT_CLASS_DOUBLE;
        sd_add_reason(r, "double_encoding");
    } else if (ext_match == 0 || dangerous_double_ext) {
        r->cls = SECDETECT_CLASS_SPOOF_EXT;
    } else {
        r->cls = SECDETECT_CLASS_SINGLE;
    }

    if (dangerous_double_ext) {
        r->decision = SECDETECT_DECISION_REJECT;
        sd_add_reason(r, "extension_mismatch");
        return;
    }
    if (!info->is_image) {
        r->decision = SECDETECT_DECISION_REJECT;
        sd_add_reason(r, "content_not_image");
        return;
    }
    if (ext_match == 0) {
        r->decision = SECDETECT_DECISION_REJECT;
        sd_add_reason(r, "extension_mismatch");
        return;
    }
    r->decision = SECDETECT_DECISION_ALLOW;
}

/* ------------------------------------------------------------------ */
/* Core entry point                                                    */
/* ------------------------------------------------------------------ */

static secdetect_status_t
sd_detect_core(const void *data, size_t size, const char *filename,
    const secdetect_options_t *opt_in, uint64_t known_input_bytes,
    secdetect_result_t *r)
{
    secdetect_options_t opt;
    const unsigned char *cur;
    size_t cur_len;
    uint8_t *owned = NULL;
    size_t peak;
    unsigned depth = 0;
    int any_layer_truncated = 0;
    secdetect_kind_t terminal = SECDETECT_KIND_UNKNOWN;
    secdetect_status_t st = SECDETECT_OK;

    /* Explicit field initialization instead of zeroing the whole
     * ~1 KiB result on the hot upload path; arrays are guarded by the
     * layer/reason counts below. */
    r->status = SECDETECT_OK;
    r->cls = SECDETECT_CLASS_UNKNOWN;
    r->decision = SECDETECT_DECISION_ERROR;
    r->outer_kind = SECDETECT_KIND_UNKNOWN;
    r->inner_kind = SECDETECT_KIND_UNKNOWN;
    r->ext_match = -1;
    r->depth = 0;
    r->layer_count = 0;
    r->reason_count = 0;
    r->input_bytes = 0;
    r->scanned_bytes = 0;
    r->peak_buffer_bytes = 0;
    r->input_truncated = 0;
    r->outer_name = secdetect_kind_name(SECDETECT_KIND_UNKNOWN);
    r->inner_name = r->outer_name;
    r->expected_ext = NULL;
    r->declared_ext = r->declared_ext_buf;
    r->message[0] = '\0';

    sd_normalize_options(opt_in, &opt);
    sd_normalize_ext(filename, r->declared_ext_buf,
        sizeof(r->declared_ext_buf));

    if (data == NULL && size != 0) {
        r->status = SECDETECT_E_ARG;
        snprintf(r->message, sizeof(r->message),
            "null data with non-zero size");
        sd_finalize(r, &opt, 0, SECDETECT_KIND_UNKNOWN,
            SECDETECT_E_ARG, filename);
        return SECDETECT_E_ARG;
    }

    cur = (const unsigned char *) data;
    cur_len = sd_min_size(size, opt.max_scan_bytes);
    peak = cur_len;
    r->input_bytes = known_input_bytes;
    r->scanned_bytes = cur_len;
    r->input_truncated = size > opt.max_scan_bytes ? 1 : 0;
    if (r->input_truncated)
        sd_add_reason(r, "input_truncated");

    for (;;) {
        if (r->layer_count >= SECDETECT_MAX_LAYERS) {
            st = SECDETECT_E_BUFFER;
            sd_add_reason(r, "buffer_cap");
            snprintf(r->message, sizeof(r->message),
                "layer trace limit %u reached", SECDETECT_MAX_LAYERS);
            break;
        }

        {
            secdetect_kind_t fmt = sd_detect_format(cur, cur_len);

            /* Supported encoding wrappers are textual; a concrete
             * binary/structured signature is the terminal layer and
             * needs no unwrapping.  This keeps the common upload path
             * to one magic scan, matching the outer-only gate cost. */
            if (fmt != SECDETECT_KIND_UNKNOWN &&
                fmt != SECDETECT_KIND_TEXT &&
                fmt != SECDETECT_KIND_HTML &&
                fmt != SECDETECT_KIND_XML &&
                fmt != SECDETECT_KIND_SCRIPT) {
                terminal = fmt;
                sd_push_layer(r, terminal, SECDETECT_KIND_UNKNOWN,
                    (uint64_t) cur_len, 0, 0);
                break;
            }

            size_t probe_span = cur_len;
            sd_wrap probe = sd_syntax_identify(cur, cur_len, &probe_span);
            if (probe == SD_WRAP_NONE) {
                terminal = fmt;
                sd_push_layer(r, fmt, SECDETECT_KIND_UNKNOWN,
                    (uint64_t) cur_len, 0, 0);
                break;
            }
            {
                if (depth >= opt.max_depth) {
                    st = SECDETECT_E_DEPTH;
                    sd_add_reason(r, "depth_limit");
                    snprintf(r->message, sizeof(r->message),
                        "nesting depth exceeds limit %u", opt.max_depth);
                    sd_push_layer(r, sd_wrap_kind(probe), sd_wrap_kind(probe),
                        (uint64_t) probe_span, 0, 1);
                    break;
                }

                {
                    sd_wrap chosen = SD_WRAP_NONE;
                    size_t used_span = 0;
                    secdetect_kind_t codec;
                    sd_decoded decoded;
                    int rc;

                    memset(&decoded, 0, sizeof(decoded));
                    rc = sd_peel_best(cur, cur_len, opt.max_layer_bytes,
                        &chosen, &used_span, &decoded);
                    codec = sd_wrap_kind(chosen);

                    if (rc == -2) {
                        st = SECDETECT_E_NOMEM;
                        snprintf(r->message, sizeof(r->message),
                            "out of memory while decoding %s layer",
                            secdetect_kind_name(codec));
                        sd_push_layer(r, codec, codec,
                            (uint64_t) used_span, 0, 0);
                        free(decoded.data);
                        break;
                    }
                    if (rc != 1 || decoded.data == NULL) {
                        st = SECDETECT_E_CORRUPT;
                        sd_add_reason(r, "corrupt_embedded");
                        snprintf(r->message, sizeof(r->message),
                            "malformed %s encoded layer",
                            secdetect_kind_name(codec));
                        sd_push_layer(r, codec, codec,
                            (uint64_t) used_span, 0, 1);
                        free(decoded.data);
                        break;
                    }

                    sd_push_layer(r, codec, codec, (uint64_t) used_span,
                        (uint64_t) decoded.len, decoded.truncated);
                    if (decoded.truncated)
                        any_layer_truncated = 1;

                    if (cur_len + decoded.cap > peak)
                        peak = cur_len + decoded.cap;

                    free(owned);
                    owned = decoded.data;
                    cur = decoded.data;
                    cur_len = decoded.len;
                    depth++;
                    r->depth = depth;
                    continue;
                }
            }
        }
    }

    free(owned);

    r->status = st;
    r->peak_buffer_bytes = peak;
    if (any_layer_truncated)
        sd_add_reason(r, "layer_truncated");

    sd_finalize(r, &opt, depth, terminal, st, filename);
    return st;
}

SECDETECT_API secdetect_status_t
secdetect_detect_buffer(const void *data, size_t size,
    const char *filename, const secdetect_options_t *opt,
    secdetect_result_t *result)
{
    if (result == NULL)
        return SECDETECT_E_ARG;
    return sd_detect_core(data, size, filename, opt, (uint64_t) size,
        result);
}

SECDETECT_API secdetect_status_t
secdetect_detect_file_named(const char *path, const char *declared_name,
    const secdetect_options_t *opt,
    secdetect_result_t *result)
{
    secdetect_options_t normalized;
    FILE *fp;
    struct stat st;
    size_t cap;
    size_t want;
    size_t got = 0;
    uint8_t *buf;
    secdetect_status_t st_ret;
    uint64_t total;

    if (result == NULL)
        return SECDETECT_E_ARG;
    memset(result, 0, sizeof(*result));
    result->status = SECDETECT_E_IO;
    result->decision = SECDETECT_DECISION_ERROR;
    result->ext_match = -1;
    result->declared_ext = result->declared_ext_buf;

    if (path == NULL) {
        result->status = SECDETECT_E_ARG;
        snprintf(result->message, sizeof(result->message), "null path");
        return SECDETECT_E_ARG;
    }

    sd_normalize_options(opt, &normalized);
    cap = normalized.max_scan_bytes;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        snprintf(result->message, sizeof(result->message),
            "cannot open '%s'", path);
        return SECDETECT_E_IO;
    }
    if (fstat(fileno(fp), &st) != 0) {
        snprintf(result->message, sizeof(result->message),
            "cannot stat '%s'", path);
        fclose(fp);
        return SECDETECT_E_IO;
    }
    total = (st.st_size > 0) ? (uint64_t) st.st_size : 0;
    want = total > (uint64_t) cap ? cap : (size_t) total;
    if (want == 0)
        want = 0;

    buf = malloc(want ? want : 1);
    if (buf == NULL) {
        fclose(fp);
        result->status = SECDETECT_E_NOMEM;
        snprintf(result->message, sizeof(result->message),
            "out of memory allocating %zu-byte scan buffer", want);
        return SECDETECT_E_NOMEM;
    }

    while (got < want) {
        size_t rd = fread(buf + got, 1, want - got, fp);
        if (rd == 0)
            break;
        got += rd;
    }
    if (ferror(fp)) {
        free(buf);
        fclose(fp);
        result->status = SECDETECT_E_IO;
        snprintf(result->message, sizeof(result->message),
            "read error on '%s'", path);
        return SECDETECT_E_IO;
    }
    if (fclose(fp) != 0) {
        free(buf);
        result->status = SECDETECT_E_IO;
        snprintf(result->message, sizeof(result->message),
            "close error on '%s'", path);
        return SECDETECT_E_IO;
    }

    st_ret = sd_detect_core(buf, got,
        declared_name != NULL ? declared_name : path,
        &normalized, total, result);
    free(buf);
    return st_ret;
}

SECDETECT_API secdetect_status_t
secdetect_detect_file(const char *path, const secdetect_options_t *opt,
    secdetect_result_t *result)
{
    return secdetect_detect_file_named(path, NULL, opt, result);
}

/* ------------------------------------------------------------------ */
/* Convenience JSON gate                                               */
/* ------------------------------------------------------------------ */

static void
sd_json_escape(const char *src, char *dst, size_t dst_size)
{
    size_t o = 0;
    size_t i;

    if (dst_size == 0)
        return;
    dst[0] = '\0';
    for (i = 0; src != NULL && src[i] != '\0' && o + 2 < dst_size; i++) {
        unsigned char c = (unsigned char) src[i];
        const char *esc = NULL;
        switch (c) {
        case '"': esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n"; break;
        case '\r': esc = "\\r"; break;
        case '\t': esc = "\\t"; break;
        default:
            if (c < 0x20) {
                int n = snprintf(dst + o, dst_size - o, "\\u%04x", c);
                if (n < 0 || (size_t) n >= dst_size - o)
                    return;
                o += (size_t) n;
                continue;
            }
            dst[o++] = (char) c;
            continue;
        }
        while (*esc != '\0' && o + 1 < dst_size)
            dst[o++] = *esc++;
    }
    dst[o] = '\0';
}

SECDETECT_API int
secdetect_gate_buffer(const void *data, size_t size,
    const char *filename, const secdetect_options_t *opt,
    char *out, size_t out_size)
{
    secdetect_result_t result;
    char msg[SECDETECT_MESSAGE_SIZE + 8];
    char ext[SECDETECT_EXT_SIZE + 8];
    secdetect_status_t st;
    int rc;
    int n;

    if (out == NULL || out_size == 0)
        return 3;
    out[0] = '\0';
    st = secdetect_detect_buffer(data, size, filename, opt, &result);
    sd_json_escape(result.message, msg, sizeof(msg));
    sd_json_escape(result.declared_ext, ext, sizeof(ext));

    n = snprintf(out, out_size,
        "{\"status\":\"%s\",\"class\":\"%s\",\"decision\":\"%s\","
        "\"outer\":\"%s\",\"inner\":\"%s\",\"declared_ext\":\"%s\","
        "\"ext_match\":%d,\"depth\":%u,\"input_bytes\":%llu,"
        "\"scanned_bytes\":%zu,\"peak_buffer_bytes\":%zu,"
        "\"reasons\":[",
        secdetect_status_name(st),
        secdetect_class_name(result.cls),
        secdetect_decision_name(result.decision),
        result.outer_name != NULL ? result.outer_name : "unknown",
        result.inner_name != NULL ? result.inner_name : "unknown",
        ext, result.ext_match, result.depth,
        (unsigned long long) result.input_bytes,
        result.scanned_bytes, result.peak_buffer_bytes);
    if (n < 0 || (size_t) n >= out_size)
        return 3;

    {
        size_t used = (size_t) n;
        unsigned i;
        for (i = 0; i < result.reason_count; i++) {
            char code[64];
            char piece[96];
            int m;
            sd_json_escape(result.reasons[i], code, sizeof(code));
            m = snprintf(piece, sizeof(piece), "%s\"%s\"",
                i == 0 ? "" : ",", code);
            if (m < 0 || used + (size_t) m + 3 >= out_size)
                return 3;
            memcpy(out + used, piece, (size_t) m);
            used += (size_t) m;
        }
        n = snprintf(out + used, out_size - used, "],\"message\":\"%s\"}",
            msg);
        if (n < 0 || used + (size_t) n >= out_size)
            return 3;
    }

    if (st != SECDETECT_OK)
        rc = 2;
    else if (result.decision == SECDETECT_DECISION_ALLOW)
        rc = 0;
    else
        rc = 1;
    return rc;
}
