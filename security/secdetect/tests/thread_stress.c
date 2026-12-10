/*
 * thread_stress.c - concurrency / data-race stress for secdetect.
 *
 * Many upload threads invoke the same entry points concurrently against
 * shared read-only fixtures and per-call result storage.  Every call is
 * also checked against its deterministic expected verdict, so a race that
 * corrupts results fails the run.  Run under ThreadSanitizer for the
 * authoritative race check (make tsan).
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned g_failures;
static pthread_mutex_t g_print_lock = PTHREAD_MUTEX_INITIALIZER;

static void
fail(const char *what, int thread_id, const secdetect_result_t *r)
{
    pthread_mutex_lock(&g_print_lock);
    g_failures++;
    printf("RACE/RESULT FAIL thread=%d what=%s status=%s class=%s "
        "decision=%s inner=%s depth=%u\n",
        thread_id, what,
        secdetect_status_name(r->status),
        secdetect_class_name(r->cls),
        secdetect_decision_name(r->decision),
        secdetect_kind_name(r->inner_kind), r->depth);
    pthread_mutex_unlock(&g_print_lock);
}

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

typedef struct {
    const char *label;
    const uint8_t *data;
    size_t len;
    const char *filename;
    secdetect_class_t expect_class;
    secdetect_decision_t expect_decision;
    secdetect_kind_t expect_inner;
    secdetect_status_t expect_status;
    unsigned expect_depth;
} fixture_t;

typedef struct {
    int id;
    int iterations;
    const fixture_t *fixtures;
    unsigned fixture_count;
    const char *file_png;
    const char *file_double;
    const char *file_deep;
} worker_arg_t;

static void
check_fixture(const fixture_t *fx, int tid)
{
    secdetect_result_t r;
    secdetect_status_t st;

    st = secdetect_detect_buffer(fx->data, fx->len, fx->filename, NULL, &r);
    if (st != fx->expect_status)
        fail(fx->label, tid, &r);
    if (r.cls != fx->expect_class)
        fail(fx->label, tid, &r);
    if (r.decision != fx->expect_decision)
        fail(fx->label, tid, &r);
    if (r.inner_kind != fx->expect_inner)
        fail(fx->label, tid, &r);
    if (r.depth != fx->expect_depth)
        fail(fx->label, tid, &r);

    /* Gate helper on the same bytes into a thread-local buffer. */
    {
        char json[4096];
        int rc = secdetect_gate_buffer(fx->data, fx->len, fx->filename,
            NULL, json, sizeof(json));
        int expected_rc;

        if (fx->expect_status != SECDETECT_OK)
            expected_rc = 2;
        else if (fx->expect_decision == SECDETECT_DECISION_ALLOW)
            expected_rc = 0;
        else
            expected_rc = 1;
        if (rc != expected_rc || strstr(json, "\"status\"") == NULL) {
            pthread_mutex_lock(&g_print_lock);
            g_failures++;
            printf("GATE FAIL tid=%d %s rc=%d expected=%d json=%.120s\n",
                tid, fx->label, rc, expected_rc, json);
            pthread_mutex_unlock(&g_print_lock);
        }
    }
}

static void *
worker(void *arg)
{
    worker_arg_t *wa = (worker_arg_t *) arg;
    secdetect_options_t opt;
    int iter;

    secdetect_options_default(&opt);

    for (iter = 0; iter < wa->iterations; iter++) {
        unsigned fi = (unsigned) ((unsigned) iter % wa->fixture_count);
        const fixture_t *fx = &wa->fixtures[fi];
        secdetect_result_t r;

        check_fixture(fx, wa->id);

        /* Bounded custom options exercise per-call option handling. */
        if ((iter & 3) == 0) {
            secdetect_options_t small = opt;
            small.max_scan_bytes = 4096;
            small.max_layer_bytes = 4096;
            small.max_depth = 8;
            memset(&r, 0, sizeof(r));
            (void) secdetect_detect_buffer(fx->data, fx->len, fx->filename,
                &small, &r);
            if (r.layer_count > SECDETECT_MAX_LAYERS)
                fail("caps", wa->id, &r);
        }

        /* Concurrent file API on shared read-only paths. */
        if ((iter & 1) == 0) {
            const char *path = (fi % 3 == 0) ? wa->file_png :
                (fi % 3 == 1) ? wa->file_double : wa->file_deep;
            memset(&r, 0, sizeof(r));
            (void) secdetect_detect_file(path, NULL, &r);
            if (r.layer_count > SECDETECT_MAX_LAYERS ||
                r.reason_count > SECDETECT_MAX_REASONS)
                fail("file", wa->id, &r);
        }
    }
    return NULL;
}

static int
write_temp(const char *path, const void *data, size_t len)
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

int
main(void)
{
    static const uint8_t png[] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 'I', 'H', 'D', 'R'
    };
    static const uint8_t jpg[] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F',
        0xFF, 0xD9
    };
    static const uint8_t elf[] = { 0x7F, 'E', 'L', 'F', 0x02, 0x01 };
    static const uint8_t junk[64] = { 0, 1, 2, 3, 4, 5, 6, 7 };

    char b64_png[256], b64_jpg[256], b64_elf[256], b64_junk[256];
    char chain_buf[8192];
    size_t l_png = b64_encode(png, sizeof(png), b64_png, sizeof(b64_png));
    size_t l_jpg = b64_encode(jpg, sizeof(jpg), b64_jpg, sizeof(b64_jpg));
    size_t l_elf = b64_encode(elf, sizeof(elf), b64_elf, sizeof(b64_elf));
    size_t l_junk = b64_encode(junk, sizeof(junk), b64_junk,
        sizeof(b64_junk));
    size_t chain_len = 0;
    {
        /* Build a 6-deep chain in chain_buf via repeated encoding into a
         * heap chain to keep the stack frame small. */
        uint8_t *cur = malloc(sizeof(png));
        size_t len = sizeof(png);
        unsigned d;
        memcpy(cur, png, sizeof(png));
        for (d = 0; d < 6; d++) {
            size_t cap = ((len + 2) / 3) * 4 + 1;
            char *enc = malloc(cap);
            size_t el = b64_encode(cur, len, enc, cap);
            free(cur);
            cur = (uint8_t *) enc;
            len = el;
        }
        memcpy(chain_buf, cur, len);
        chain_len = len;
        free(cur);
    }

    fixture_t fixtures[] = {
        { "single-png", png, sizeof(png), "a.png",
          SECDETECT_CLASS_SINGLE, SECDETECT_DECISION_ALLOW,
          SECDETECT_KIND_PNG, SECDETECT_OK, 0 },
        { "single-jpg", jpg, sizeof(jpg), "a.jpg",
          SECDETECT_CLASS_SINGLE, SECDETECT_DECISION_ALLOW,
          SECDETECT_KIND_JPEG, SECDETECT_OK, 0 },
        { "double-jpg", (const uint8_t *) b64_jpg, l_jpg, "a.jpg",
          SECDETECT_CLASS_DOUBLE, SECDETECT_DECISION_ALLOW,
          SECDETECT_KIND_JPEG, SECDETECT_OK, 1 },
        { "double-png", (const uint8_t *) b64_png, l_png, "a.png",
          SECDETECT_CLASS_DOUBLE, SECDETECT_DECISION_ALLOW,
          SECDETECT_KIND_PNG, SECDETECT_OK, 1 },
        { "double-mismatch", (const uint8_t *) b64_png, l_png, "a.jpg",
          SECDETECT_CLASS_DOUBLE, SECDETECT_DECISION_REJECT,
          SECDETECT_KIND_PNG, SECDETECT_OK, 1 },
        { "double-elf", (const uint8_t *) b64_elf, l_elf, "a.png",
          SECDETECT_CLASS_DOUBLE, SECDETECT_DECISION_REJECT,
          SECDETECT_KIND_ELF, SECDETECT_OK, 1 },
        { "multi6", (const uint8_t *) chain_buf, chain_len, "c.png",
          SECDETECT_CLASS_MULTI, SECDETECT_DECISION_ALLOW,
          SECDETECT_KIND_PNG, SECDETECT_OK, 6 },
        { "corrupt", (const uint8_t *) b64_junk, l_junk, "b.png",
          SECDETECT_CLASS_REJECT, SECDETECT_DECISION_REJECT,
          SECDETECT_KIND_UNKNOWN, SECDETECT_OK, 1 },
        { "raw-elf", elf, sizeof(elf), "a.elf",
          SECDETECT_CLASS_SINGLE, SECDETECT_DECISION_REJECT,
          SECDETECT_KIND_ELF, SECDETECT_OK, 0 }
    };
    unsigned fixture_count = sizeof(fixtures) / sizeof(fixtures[0]);

    char dir[] = "/tmp/secdetect_thread_XXXXXX";
    char file_png[] = "/tmp/secdetect_thread_XXXXXX/a.png";
    char file_double[] = "/tmp/secdetect_thread_XXXXXX/d.png";
    char file_deep[] = "/tmp/secdetect_thread_XXXXXX/c.png";
    /* mkdtemp replaces the last six X in the directory template. */
    if (mkdtemp(dir) == NULL) {
        printf("thread_stress: mkdtemp failed\n");
        return 2;
    }
    snprintf(file_png, sizeof(file_png), "%s/a.png", dir);
    snprintf(file_double, sizeof(file_double), "%s/d.png", dir);
    snprintf(file_deep, sizeof(file_deep), "%s/c.png", dir);
    if (write_temp(file_png, png, sizeof(png)) != 0 ||
        write_temp(file_double, b64_png, l_png) != 0 ||
        write_temp(file_deep, chain_buf, chain_len) != 0) {
        printf("thread_stress: fixture write failed\n");
        return 2;
    }

    int thread_count = 12;
    int iterations = 200;
    const char *env_t = getenv("SD_THREADS");
    const char *env_i = getenv("SD_THREAD_ITERS");
    if (env_t != NULL)
        thread_count = atoi(env_t);
    if (env_i != NULL)
        iterations = atoi(env_i);
    if (thread_count < 1 || thread_count > 128)
        thread_count = 12;
    if (iterations < 1 || iterations > 100000)
        iterations = 200;

    pthread_t *threads = calloc((size_t) thread_count, sizeof(pthread_t));
    worker_arg_t *args = calloc((size_t) thread_count, sizeof(worker_arg_t));
    int t;

    for (t = 0; t < thread_count; t++) {
        args[t].id = t;
        args[t].iterations = iterations;
        args[t].fixtures = fixtures;
        args[t].fixture_count = fixture_count;
        args[t].file_png = file_png;
        args[t].file_double = file_double;
        args[t].file_deep = file_deep;
        if (pthread_create(&threads[t], NULL, worker, &args[t]) != 0) {
            printf("thread_stress: pthread_create failed at %d\n", t);
            return 2;
        }
    }
    for (t = 0; t < thread_count; t++)
        pthread_join(threads[t], NULL);

    unlink(file_png);
    unlink(file_double);
    unlink(file_deep);
    rmdir(dir);
    free(threads);
    free(args);

    printf("thread_stress: %d threads x %d iterations x %u fixtures, "
        "failures=%u\n", thread_count, iterations, fixture_count,
        g_failures);
    return g_failures == 0 ? 0 : 1;
}
