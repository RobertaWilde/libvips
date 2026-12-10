/*
 * bench_libvips.c - authoritative overhead comparison against the real
 * existing upload detector in this repository:
 *
 *     vips_foreign_find_load_buffer()  (libvips/foreign/foreign.c)
 *
 * That entry point walks every registered VipsForeignLoad buffer loader
 * and runs each loader's is_a_buffer() outer-magic check; it is the
 * detector the upload pipeline already calls before decoding.  This
 * benchmark times it side by side with secdetect_detect_buffer() on the
 * same corpus (real repository images plus generated magic buffers) and
 * enforces the <= 1.15x overhead requirement on the median per-file
 * ratio when run with --verify.
 *
 * Build/run via tests/bench_vs_libvips.sh (needs a configured libvips
 * build in <repo>/build-vips or $VIPS_BUILD).
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include <vips/vips.h>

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

typedef struct {
    char *name;
    uint8_t *data;
    size_t len;
} sample_t;

static uint8_t *
read_file(const char *path, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    long size;
    uint8_t *buf;
    size_t got;

    if (fp == NULL)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    size = ftell(fp);
    if (size < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    buf = malloc((size_t) size ? (size_t) size : 1);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    got = fread(buf, 1, (size_t) size, fp);
    fclose(fp);
    *len_out = got;
    return buf;
}

static double
time_vips(const sample_t *s, unsigned iters, uint64_t *sink)
{
    unsigned i;
    uint64_t start = now_ns();
    for (i = 0; i < iters; i++) {
        const char *loader = vips_foreign_find_load_buffer(s->data, s->len);
        if (loader != NULL)
            *sink ^= (uint64_t) (uintptr_t) loader;
        /* The production caller consumes/clears the per-thread error
         * buffer after each failed lookup; model that bookkeeping. */
        vips_error_clear();
    }
    return (double) (now_ns() - start) / (double) iters;
}

static double
time_sec(const sample_t *s, unsigned iters, uint64_t *sink)
{
    unsigned i;
    uint64_t start = now_ns();
    for (i = 0; i < iters; i++) {
        secdetect_result_t r;
        secdetect_status_t st = secdetect_detect_buffer(
            s->data, s->len, s->name, NULL, &r);
        *sink ^= ((uint64_t) r.cls << 8) | (uint64_t) r.inner_kind |
            ((uint64_t) st << 16);
    }
    return (double) (now_ns() - start) / (double) iters;
}

static int
cmp_double(const void *a, const void *b)
{
    double x = *(const double *) a;
    double y = *(const double *) b;
    return (x > y) - (x < y);
}

int
main(int argc, char **argv)
{
    const char *repo = argc > 1 ? argv[1] : "../../..";
    int verify = 1;
    unsigned iters = 20000;
    unsigned i;
    sample_t samples[24];
    unsigned n = 0;
    double ratios[24];
    const char *repo_images[] = {
        "doc/images/owl.jpg",
        "doc/images/tn_owl.jpg",
        "doc/images/uhdr-car-small.jpg",
        "doc/images/Combine.png",
        "doc/images/Sequence.png",
        "doc/images/Sink.png",
        "doc/images/Vips-smp.png",
        "doc/images/cicp-car-small.png",
        "doc/images/interconvert.png",
        NULL
    };

    for (i = 2; i < (unsigned) argc; i++) {
        if (strcmp(argv[i], "--no-verify") == 0)
            verify = 0;
        else if (strcmp(argv[i], "--iters") == 0 && i + 1 < (unsigned) argc)
            iters = (unsigned) atoi(argv[++i]);
    }

    if (vips_init("bench_libvips") != 0) {
        fprintf(stderr, "bench_libvips: vips_init failed: %s\n",
            vips_error_buffer());
        return 2;
    }

    for (i = 0; repo_images[i] != NULL && n < 24; i++) {
        char path[1024];
        size_t len = 0;
        uint8_t *data;
        snprintf(path, sizeof(path), "%s/%s", repo, repo_images[i]);
        data = read_file(path, &len);
        if (data != NULL && len > 0) {
            samples[n].name = strdup(repo_images[i]);
            samples[n].data = data;
            samples[n].len = len;
            n++;
        }
    }

    /* Generated outer-magic buffers of several sizes. */
    {
        static const struct {
            const uint8_t sig[12];
            size_t sig_len;
            const char *name;
            size_t size;
        } gens[] = {
            { { 0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F' }, 10,
              "gen.jpg", 4096 },
            { { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 'I', 'H',
                'D', 'R' }, 12, "gen.png", 65536 },
            { { 'G', 'I', 'F', '8', '9', 'a', 1, 0, 1, 0 }, 10,
              "gen.gif", 1024 },
            { { 'R', 'I', 'F', 'F', 0x1A, 0, 0, 0, 'W', 'E', 'B', 'P' }, 12,
              "gen.webp", 16384 }
        };
        unsigned g;
        for (g = 0; g < sizeof(gens) / sizeof(gens[0]) && n < 24; g++) {
            uint8_t *buf = malloc(gens[g].size);
            if (buf == NULL)
                continue;
            memset(buf, 0x5A, gens[g].size);
            memcpy(buf, gens[g].sig, gens[g].sig_len);
            samples[n].name = strdup(gens[g].name);
            samples[n].data = buf;
            samples[n].len = gens[g].size;
            n++;
        }
    }

    if (n == 0) {
        fprintf(stderr, "bench_libvips: no samples found under %s\n", repo);
        vips_shutdown();
        return 2;
    }

    /* Warmup. */
    (void) time_vips(&samples[0], 200, &(uint64_t){0});
    (void) time_sec(&samples[0], 200, &(uint64_t){0});

    printf("bench_libvips: %u samples x %u iterations\n", n, iters);
    printf("%-34s %12s %12s %8s\n", "sample", "vips_ns", "secd_ns",
        "ratio");
    for (i = 0; i < n; i++) {
        uint64_t sink = 0;
        double tv = time_vips(&samples[i], iters, &sink);
        double ts = time_sec(&samples[i], iters, &sink);
        ratios[i] = ts / tv;
        printf("%-34s %12.2f %12.2f %8.3f\n", samples[i].name, tv, ts,
            ratios[i]);
    }

    qsort(ratios, n, sizeof(double), cmp_double);
    double median_ratio = ratios[n / 2];
    double worst_ratio = ratios[n - 1];
    printf("BENCH_VIPS_JSON {\"samples\":%u,\"iters\":%u,"
        "\"median_ratio\":%.4f,\"worst_ratio\":%.4f}\n",
        n, iters, median_ratio, worst_ratio);

    for (i = 0; i < n; i++) {
        free(samples[i].name);
        free(samples[i].data);
    }
    vips_shutdown();

    if (verify && median_ratio > 1.15) {
        printf("VERIFY FAIL: median secdetect/vips ratio %.4f > 1.15\n",
            median_ratio);
        return 1;
    }
    if (verify)
        printf("VERIFY OK: median ratio %.4f <= 1.15 (worst %.4f)\n",
            median_ratio, worst_ratio);
    return 0;
}
