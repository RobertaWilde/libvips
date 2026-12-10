/*
 * outer_baseline.c - faithful model of the pre-existing upload gate.
 *
 * This is the "existing implementation" used as the overhead baseline in
 * bench_secdetect.  It mirrors libvips' current format discovery
 * (vips_foreign_find_load_buffer / vips_foreign_find_load in
 * libvips/foreign/foreign.c):
 *   1. inspect only the outermost bytes with loader magic signatures
 *      (is_a_buffer);
 *   2. when no magic matches and a filename is available, fall back to
 *      the filename suffix (the `suffs` path in find_load_sub).
 * It never decodes encoding layers, which is precisely the gap the
 * secdetect component closes.  It is compiled as a separate translation
 * unit so the benchmark measures a real call boundary for both sides.
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include "outer_baseline.h"

#include <string.h>

static int
prefix_eq(const uint8_t *p, size_t n, const void *sig, size_t len)
{
    return n >= len && memcmp(p, sig, len) == 0;
}

static secdetect_kind_t
suffix_kind(const char *filename)
{
    static const struct {
        const char *ext;
        secdetect_kind_t kind;
    } table[] = {
        { "jpg", SECDETECT_KIND_JPEG }, { "jpeg", SECDETECT_KIND_JPEG },
        { "png", SECDETECT_KIND_PNG }, { "gif", SECDETECT_KIND_GIF },
        { "webp", SECDETECT_KIND_WEBP }, { "bmp", SECDETECT_KIND_BMP },
        { "tif", SECDETECT_KIND_TIFF }, { "tiff", SECDETECT_KIND_TIFF },
        { "ico", SECDETECT_KIND_ICO }, { "avif", SECDETECT_KIND_AVIF },
        { "jxl", SECDETECT_KIND_JXL }, { "psd", SECDETECT_KIND_PSD },
        { "svg", SECDETECT_KIND_SVG }, { "pdf", SECDETECT_KIND_PDF },
        { "zip", SECDETECT_KIND_ZIP }, { "gz", SECDETECT_KIND_GZIP },
        { "elf", SECDETECT_KIND_ELF }, { "exe", SECDETECT_KIND_PE },
        { "php", SECDETECT_KIND_SCRIPT }, { "html", SECDETECT_KIND_HTML },
        { "txt", SECDETECT_KIND_TEXT }
    };
    const char *base = filename;
    const char *slash;
    const char *dot;
    char ext[32];
    size_t i;

    if (filename == NULL)
        return SECDETECT_KIND_UNKNOWN;
    slash = strrchr(filename, '/');
    if (slash != NULL)
        base = slash + 1;
    dot = strrchr(base, '.');
    if (dot == NULL || dot[1] == '\0')
        return SECDETECT_KIND_UNKNOWN;
    dot++;
    for (i = 0; dot[i] != '\0' && i + 1 < sizeof(ext); i++) {
        char c = dot[i];
        ext[i] = (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
    }
    ext[i] = '\0';
    for (i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strcmp(ext, table[i].ext) == 0)
            return table[i].kind;
    }
    return SECDETECT_KIND_UNKNOWN;
}

secdetect_kind_t
outer_existing_detect(const uint8_t *data, size_t len,
    const char *filename)
{
    secdetect_kind_t kind = SECDETECT_KIND_UNKNOWN;

    if (data != NULL) {
        if (prefix_eq(data, len, (const uint8_t *) "\xFF\xD8\xFF", 3))
            kind = SECDETECT_KIND_JPEG;
        else if (prefix_eq(data, len,
                (const uint8_t *) "\x89PNG\r\n\x1a\n", 8))
            kind = SECDETECT_KIND_PNG;
        else if (prefix_eq(data, len, "GIF87a", 6) ||
                 prefix_eq(data, len, "GIF89a", 6))
            kind = SECDETECT_KIND_GIF;
        else if (len >= 12 && memcmp(data, "RIFF", 4) == 0 &&
                 memcmp(data + 8, "WEBP", 4) == 0)
            kind = SECDETECT_KIND_WEBP;
        else if (prefix_eq(data, len, "BM", 2))
            kind = SECDETECT_KIND_BMP;
        else if (prefix_eq(data, len, "II\x2A\x00", 4) ||
                 prefix_eq(data, len, "MM\x00\x2A", 4))
            kind = SECDETECT_KIND_TIFF;
        else if (prefix_eq(data, len, "\x00\x00\x01\x00", 4))
            kind = SECDETECT_KIND_ICO;
        else if (len >= 12 && memcmp(data + 4, "ftyp", 4) == 0 &&
                 (memcmp(data + 8, "avif", 4) == 0 ||
                  memcmp(data + 8, "mif1", 4) == 0))
            kind = SECDETECT_KIND_AVIF;
        else if (prefix_eq(data, len, "%PDF-", 5))
            kind = SECDETECT_KIND_PDF;
        else if (prefix_eq(data, len, "PK\x03\x04", 4))
            kind = SECDETECT_KIND_ZIP;
        else if (prefix_eq(data, len, "\x1F\x8B", 2))
            kind = SECDETECT_KIND_GZIP;
        else if (prefix_eq(data, len, "\x7f" "ELF", 4))
            kind = SECDETECT_KIND_ELF;
        else if (prefix_eq(data, len, "MZ", 2))
            kind = SECDETECT_KIND_PE;
    }

    if (kind == SECDETECT_KIND_UNKNOWN)
        kind = suffix_kind(filename);
    return kind;
}
