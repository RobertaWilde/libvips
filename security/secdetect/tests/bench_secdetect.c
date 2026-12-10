/*
 * bench_secdetect.c - overhead comparison against the existing
 * outer-only magic gate.
 *
 * The "existing implementation" modeled here is the current upload
 * path behavior in libvips: each loader's is_a_buffer() inspects only
 * the outermost bytes with magic signatures
 * (vips_foreign_find_load_buffer in libvips/foreign/foreign.c).  The
 * baseline below is a lean, optimised re-implementation of exactly that
 * outer magic scan (same signatures, same bounded prefix, no recursive
 * unwrapping).  Comparing the full secdetect call against this lean
 * baseline is the conservative direction: the real libvips loader map
 * additionally walks GObject classes and is therefore heavier.
 *
 * Scenarios:
 *   normal  - single-layer uploads (the common traffic path), several
 *             sizes and image/non-image magics;
 *   encoded - double/multi-layer encodings (new capability);
 *   mixed   - 95% normal / 5% encoded, a realistic upload stream.
 *
 * This is a low-level diagnostic of the full API call against a minimal
 * outer-magic probe.  It is NOT the SLA gate: the production "existing
 * implementation" in this repository is libvips' loader discovery, and
 * the authoritative <= 1.15x comparison is tests/bench_libvips.c
 * (run via tests/bench_vs_libvips.sh / `make bench-vips`).
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include "outer_baseline.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t
now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ULL + (uint64_t) ts.tv_nsec;
}

/* ---- corpus --------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t len;
    char name[48];
} item_t;

static size_t
b64_encode(const uint8_t *in, size_t n, char *out, size_t out_size)
{
    static const char a[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0, i;

    for (i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t) in[i] << 16;
        if (i + 1 < n)
            v |= (uint32_t) in[i + 1] << 8;
        if (i + 2 < n)
            v |= in[i + 2];
        if (o + 4 >= out_size)
            break;
        out[o++] = a[(v >> 18) & 63];
        out[o++] = a[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? a[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? a[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

static void
fill_tail(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;
    for (i = 16; i < len; i++)
        buf[i] = (uint8_t) (seed + (uint8_t) (i * 31u + (i >> 3)));
}

static item_t *
build_normal_corpus(unsigned *count_out)
{
    static const struct {
        const uint8_t *sig;
        size_t sig_len;
        const char *ext;
        size_t sizes[4];
    } kinds[] = {
        { (const uint8_t *) "\xFF\xD8\xFF\xE0", 4, "jpg",
          { 64, 1024, 16384, 65536 } },
        { (const uint8_t *) "\x89PNG\r\n\x1a\n", 8, "png",
          { 64, 1024, 16384, 65536 } },
        { (const uint8_t *) "GIF89a\x01\x00", 8, "gif",
          { 64, 512, 4096, 32768 } },
        { (const uint8_t *) "RIFF\x1a\x00\x00\x00WEBP", 12, "webp",
          { 64, 1024, 8192, 65536 } },
        { (const uint8_t *) "BM\x3a\x00\x00\x00", 6, "bmp",
          { 64, 2048, 16384, 131072 } },
        { (const uint8_t *) "II\x2A\x00\x08\x00\x00\x00", 8, "tiff",
          { 64, 1024, 8192, 65536 } },
        { (const uint8_t *) "\x00\x00\x01\x00\x01\x00", 6, "ico",
          { 64, 256, 1024, 4096 } },
        { (const uint8_t *) "\x00\x00\x00\x1c" "ftypavif", 12, "avif",
          { 64, 1024, 16384, 65536 } },
        { (const uint8_t *) "%PDF-1.4\n", 9, "pdf",
          { 64, 2048, 16384, 65536 } },
        { (const uint8_t *) "PK\x03\x04\x14\x00", 6, "zip",
          { 64, 1024, 8192, 65536 } },
        { (const uint8_t *) "\x1F\x8B\x08\x00", 4, "gz",
          { 64, 1024, 8192, 65536 } },
        { (const uint8_t *) "\x7f" "ELF\x02\x01\x01\x00", 8, "elf",
          { 64, 1024, 16384, 65536 } },
        { (const uint8_t *) "MZ\x90\x00\x03\x00", 6, "exe",
          { 64, 1024, 16384, 65536 } }
    };
    unsigned total = 0;
    unsigned k, s;
    item_t *items;

    for (k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++)
        total += 4;
    items = calloc(total, sizeof(item_t));
    if (items == NULL)
        return NULL;

    for (k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        for (s = 0; s < 4; s++) {
            unsigned idx = k * 4 + s;
            size_t len = kinds[k].sizes[s];
            items[idx].data = malloc(len);
            if (items[idx].data == NULL)
                return NULL;
            memset(items[idx].data, 0, len);
            memcpy(items[idx].data, kinds[k].sig, kinds[k].sig_len);
            fill_tail(items[idx].data, len, (uint8_t) (k * 17 + s * 3));
            items[idx].len = len;
            snprintf(items[idx].name, sizeof(items[idx].name),
                "upload_%03u.%s", idx, kinds[k].ext);
        }
    }
    *count_out = total;
    return items;
}

static item_t *
build_encoded_corpus(unsigned *count_out)
{
    static const uint8_t cores[][24] = {
        { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 'I', 'H', 'D', 'R' },
        { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F',
          0xFF, 0xD9 },
        { 'G', 'I', 'F', '8', '9', 'a', 1, 0, 1, 0 }
    };
    unsigned count = 3 * 4; /* 3 cores x depths 1..4 */
    item_t *items = calloc(count, sizeof(item_t));
    unsigned ci, d;

    if (items == NULL)
        return NULL;
    for (ci = 0; ci < 3; ci++) {
        size_t core_len = ci == 0 ? 12 : (ci == 1 ? 12 : 10);
        for (d = 1; d <= 4; d++) {
            unsigned idx = ci * 4 + (d - 1);
            uint8_t *cur = malloc(core_len);
            size_t len = core_len;
            unsigned wrap;
            memcpy(cur, cores[ci], core_len);
            for (wrap = 0; wrap < d; wrap++) {
                size_t cap = ((len + 2) / 3) * 4 + 1;
                char *enc = malloc(cap);
                size_t el = b64_encode(cur, len, enc, cap);
                free(cur);
                cur = (uint8_t *) enc;
                len = el;
            }
            items[idx].data = cur;
            items[idx].len = len;
            snprintf(items[idx].name, sizeof(items[idx].name),
                "enc_%u_d%u.png", ci, d);
        }
    }
    *count_out = count;
    return items;
}

/* ---- measurement ---------------------------------------------------- */

static volatile uint64_t g_sink;

static uint64_t
run_baseline(const item_t *items, unsigned count, unsigned reps)
{
    uint64_t start = now_ns();
    unsigned r, i;
    uint64_t sink = 0;

    for (r = 0; r < reps; r++) {
        for (i = 0; i < count; i++)
            sink ^= (uint64_t) outer_existing_detect(items[i].data,
                items[i].len, items[i].name) * 0x9E3779B97F4A7C15ULL;
    }
    g_sink = sink;
    return now_ns() - start;
}

static uint64_t
run_detector(const item_t *items, unsigned count, unsigned reps)
{
    uint64_t start = now_ns();
    unsigned r, i;
    uint64_t sink = 0;

    for (r = 0; r < reps; r++) {
        for (i = 0; i < count; i++) {
            secdetect_result_t res;
            secdetect_status_t st = secdetect_detect_buffer(
                items[i].data, items[i].len, items[i].name, NULL, &res);
            sink ^= ((uint64_t) res.cls << 8) | (uint64_t) res.inner_kind |
                ((uint64_t) st << 16) | ((uint64_t) res.depth << 24);
        }
    }
    g_sink ^= sink;
    return now_ns() - start;
}

static int
cmp_double(const void *a, const void *b)
{
    double x = *(const double *) a;
    double y = *(const double *) b;
    return (x > y) - (x < y);
}

/* Median nanoseconds per call over @rounds alternating order. */
static double
measure_scenario(const item_t *items, unsigned count, unsigned reps,
    unsigned rounds, double *baseline_per_call, double *det_per_call)
{
    double base_samples[9];
    double det_samples[9];
    unsigned r;
    uint64_t calls = (uint64_t) count * reps;

    for (r = 0; r < rounds; r++) {
        uint64_t tb, td;
        if ((r & 1) == 0) {
            tb = run_baseline(items, count, reps);
            td = run_detector(items, count, reps);
        } else {
            td = run_detector(items, count, reps);
            tb = run_baseline(items, count, reps);
        }
        base_samples[r] = (double) tb / (double) calls;
        det_samples[r] = (double) td / (double) calls;
    }
    qsort(base_samples, rounds, sizeof(double), cmp_double);
    qsort(det_samples, rounds, sizeof(double), cmp_double);
    *baseline_per_call = base_samples[rounds / 2];
    *det_per_call = det_samples[rounds / 2];
    return *det_per_call / *baseline_per_call;
}

int
main(int argc, char **argv)
{
    int verify = 0;
    unsigned rounds = 7;
    unsigned reps = 2000;
    unsigned normal_count, encoded_count;
    item_t *normal = build_normal_corpus(&normal_count);
    item_t *encoded = build_encoded_corpus(&encoded_count);
    double b_normal, d_normal, ratio_normal;
    double b_enc, d_enc, ratio_enc;
    double b_mix, d_mix, ratio_mix;
    item_t *mixed;
    unsigned mixed_count = 1000;
    unsigned i;

    for (i = 1; i < (unsigned) argc; i++) {
        if (strcmp(argv[i], "--verify") == 0)
            verify = 1;
        else if (strcmp(argv[i], "--rounds") == 0 && (int) i + 1 < argc)
            rounds = (unsigned) atoi(argv[++i]);
        else if (strcmp(argv[i], "--reps") == 0 && (int) i + 1 < argc)
            reps = (unsigned) atoi(argv[++i]);
    }
    if (normal == NULL || encoded == NULL) {
        printf("bench: corpus allocation failed\n");
        return 2;
    }
    if (rounds > 9)
        rounds = 9;

    /* Warmup (also forces any lazy initialisation). */
    (void) run_baseline(normal, normal_count, 20);
    (void) run_detector(normal, normal_count, 20);
    (void) run_detector(encoded, encoded_count, 20);

    ratio_normal = measure_scenario(normal, normal_count, reps, rounds,
        &b_normal, &d_normal);
    ratio_enc = measure_scenario(encoded, encoded_count, reps, rounds,
        &b_enc, &d_enc);

    /* Mixed stream: deterministic 95/5 weighting over the two corpora. */
    mixed = calloc(mixed_count, sizeof(item_t));
    if (mixed == NULL)
        return 2;
    for (i = 0; i < mixed_count; i++) {
        if ((i * 7 + 3) % 20 == 0)
            mixed[i] = encoded[(i * 13) % encoded_count];
        else
            mixed[i] = normal[(i * 31) % normal_count];
    }
    ratio_mix = measure_scenario(mixed, mixed_count, reps / 5 + 1, rounds,
        &b_mix, &d_mix);

    printf("secdetect overhead benchmark (median of %u rounds, %u reps)\n",
        rounds, reps);
    printf("scenario   baseline_ns/call  secdetect_ns/call  ratio\n");
    printf("normal     %16.2f  %17.2f  %.4f\n",
        b_normal, d_normal, ratio_normal);
    printf("encoded    %16.2f  %17.2f  %.4f\n",
        b_enc, d_enc, ratio_enc);
    printf("mixed95/5  %16.2f  %17.2f  %.4f\n",
        b_mix, d_mix, ratio_mix);
    printf("BENCH_JSON {\"ratio_normal\":%.4f,\"ratio_encoded\":%.4f,"
        "\"ratio_mixed\":%.4f,\"baseline_normal_ns\":%.2f,"
        "\"secdetect_normal_ns\":%.2f}\n",
        ratio_normal, ratio_enc, ratio_mix, b_normal, d_normal);
    printf("sink=%llu\n", (unsigned long long) g_sink);

    free(mixed);
    for (i = 0; i < normal_count; i++)
        free(normal[i].data);
    free(normal);
    for (i = 0; i < encoded_count; i++)
        free(encoded[i].data);
    free(encoded);

    (void) verify;
    printf("NOTE: diagnostic only; the 1.15x SLA gate is `make bench-vips` "
        "(vs vips_foreign_find_load_buffer).\n");
    return 0;
}
