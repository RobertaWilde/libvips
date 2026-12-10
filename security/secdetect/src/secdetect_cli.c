/*
 * secdetect_cli.c - command line front-end for the secondary encoding
 * detector.  The `gate` subcommand is the process-boundary integration
 * point for upload pipelines: it exits 0 on allow, 1 on reject and 2 on
 * a detector error (fail closed).  `detect` reports full details for
 * one or more files and is intended for diagnostics and test harnesses.
 */

#define _POSIX_C_SOURCE 200809L

#include "secdetect.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
print_usage(FILE *out)
{
    fputs(
        "Usage:\n"
        "  secdetect detect [--json] [options] <file>...\n"
        "  secdetect gate   [--json] [options] <file|->\n"
        "  secdetect version\n"
        "\n"
        "Options:\n"
        "  --json                     emit one JSON object per input\n"
        "  --max-depth <n>            max encoding wraps (default 16)\n"
        "  --max-scan-bytes <n>[k|m|g]  outer prefix cap (default 1m)\n"
        "  --max-layer-bytes <n>[k|m|g]  per-layer buffer cap (default 1m)\n"
        "  --ignore-extension         content-only classification\n"
        "  --filename <name>          declared name for stdin ('-')\n"
        "  -h, --help                 show this help\n"
        "\n"
        "gate exit codes: 0 allow, 1 reject, 2 detector error (fail closed).\n",
        out);
}

static int
arg_key_is(const char *arg, size_t key_len, const char *name)
{
    return key_len == strlen(name) && strncmp(arg, name, key_len) == 0;
}

/* Resolve a value for an option, supporting both "--opt value" and
 * "--opt=value".  Advances @i when the value is the next argv token. */
static const char *
arg_value(int argc, char **argv, int *i, const char *inline_value)
{
    if (inline_value != NULL)
        return inline_value;
    if (*i + 1 >= argc)
        return NULL;
    (*i)++;
    return argv[*i];
}

static int
parse_size(const char *text, size_t *out)
{
    char *end = NULL;
    unsigned long long value;
    size_t mult = 1;

    if (text == NULL || *text == '\0')
        return -1;
    value = strtoull(text, &end, 10);
    if (end == text)
        return -1;
    while (*end != '\0') {
        char suffix = (char) tolower((unsigned char) *end);
        if (suffix == 'k' && end[1] == '\0')
            mult = 1024;
        else if (suffix == 'm' && end[1] == '\0')
            mult = 1024 * 1024;
        else if (suffix == 'g' && end[1] == '\0')
            mult = 1024 * 1024 * 1024;
        else
            return -1;
        end++;
    }
    if (value > (unsigned long long) SIZE_MAX / mult)
        return -1;
    *out = (size_t) (value * mult);
    return 0;
}

static void
json_write_string(FILE *fp, const char *s)
{
    const unsigned char *p = (const unsigned char *) (s != NULL ? s : "");

    fputc('"', fp);
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
        case '"': fputs("\\\"", fp); break;
        case '\\': fputs("\\\\", fp); break;
        case '\n': fputs("\\n", fp); break;
        case '\r': fputs("\\r", fp); break;
        case '\t': fputs("\\t", fp); break;
        default:
            if (c < 0x20)
                fprintf(fp, "\\u%04x", c);
            else
                fputc((int) c, fp);
            break;
        }
    }
    fputc('"', fp);
}

static void
print_json(FILE *fp, const char *label, const secdetect_result_t *r)
{
    unsigned i;
    int layer_truncated = 0;

    for (i = 0; i < r->layer_count; i++) {
        if (r->layers[i].truncated) {
            layer_truncated = 1;
            break;
        }
    }

    fputs("{\"file\":", fp);
    json_write_string(fp, label);
    fprintf(fp,
        ",\"status\":\"%s\",\"class\":\"%s\",\"decision\":\"%s\","
        "\"outer\":\"%s\",\"inner\":\"%s\","
        "\"declared_ext\":\"%s\",\"expected_ext\":",
        secdetect_status_name(r->status),
        secdetect_class_name(r->cls),
        secdetect_decision_name(r->decision),
        r->outer_name, r->inner_name,
        r->declared_ext != NULL ? r->declared_ext : "");
    if (r->expected_ext != NULL)
        json_write_string(fp, r->expected_ext);
    else
        fputs("null", fp);
    fprintf(fp,
        ",\"ext_match\":%d,\"depth\":%u,\"input_bytes\":%llu,"
        "\"scanned_bytes\":%zu,\"peak_buffer_bytes\":%zu,"
        "\"input_truncated\":%d,\"layer_truncated\":%d,"
        "\"layers\":[",
        r->ext_match, r->depth, (unsigned long long) r->input_bytes,
        r->scanned_bytes, r->peak_buffer_bytes, r->input_truncated,
        layer_truncated);

    for (i = 0; i < r->layer_count; i++) {
        const secdetect_layer_t *layer = &r->layers[i];
        if (i != 0)
            fputc(',', fp);
        fprintf(fp,
            "{\"index\":%u,\"presentation\":\"%s\",\"codec\":\"%s\","
            "\"bytes\":%llu,\"decoded\":%llu,\"truncated\":%u}",
            i,
            secdetect_kind_name((secdetect_kind_t) layer->presentation),
            secdetect_kind_name((secdetect_kind_t) layer->codec),
            (unsigned long long) layer->bytes,
            (unsigned long long) layer->decoded, layer->truncated);
    }
    fputs("],\"reasons\":[", fp);
    for (i = 0; i < r->reason_count; i++) {
        if (i != 0)
            fputc(',', fp);
        json_write_string(fp, r->reasons[i]);
    }
    fputs("],\"message\":", fp);
    json_write_string(fp, r->message);
    fputs("}\n", fp);
}

static void
print_human(FILE *fp, const char *label, const secdetect_result_t *r)
{
    unsigned i;

    fprintf(fp,
        "%s: class=%s decision=%s status=%s outer=%s inner=%s "
        "declared_ext=%s expected_ext=%s ext_match=%d depth=%u "
        "scanned=%zu/%llu peak=%zu\n",
        label,
        secdetect_class_name(r->cls),
        secdetect_decision_name(r->decision),
        secdetect_status_name(r->status),
        r->outer_name, r->inner_name,
        r->declared_ext != NULL && r->declared_ext[0] != '\0'
            ? r->declared_ext : "-",
        r->expected_ext != NULL ? r->expected_ext : "-",
        r->ext_match, r->depth, r->scanned_bytes,
        (unsigned long long) r->input_bytes, r->peak_buffer_bytes);
    if (r->reason_count > 0) {
        fputs("  reasons:", fp);
        for (i = 0; i < r->reason_count; i++)
            fprintf(fp, " %s", r->reasons[i]);
        fputc('\n', fp);
    }
    if (r->message[0] != '\0')
        fprintf(fp, "  message: %s\n", r->message);
}

/* Read stdin bounded by the scan cap; returns a malloc'd buffer. */
static int
read_stdin_bounded(size_t cap, uint8_t **out_buf, size_t *out_len)
{
    size_t alloc = cap + 1;
    uint8_t *buf = malloc(alloc);
    size_t got = 0;

    if (buf == NULL)
        return -1;
    while (got < cap) {
        size_t rd = fread(buf + got, 1, cap - got, stdin);
        got += rd;
        if (rd == 0)
            break;
    }
    /* Probe one extra byte so an over-cap pipe is observable via
     * input_bytes; the detector itself still clamps to @cap. */
    if (got == cap) {
        int ch = fgetc(stdin);
        if (ch != EOF) {
            buf[cap] = (uint8_t) ch;
            got = cap + 1;
        }
    }
    *out_buf = buf;
    *out_len = got;
    return 0;
}

int
main(int argc, char **argv)
{
    enum mode { MODE_DETECT, MODE_GATE } mode = MODE_DETECT;
    secdetect_options_t opt;
    int json = 0;
    const char *stdin_name = NULL;
    const char *files[256];
    int file_count = 0;
    int i;
    int rc_detect = 0;
    int gate_rc = 0;
    int gate_seen = 0;

    secdetect_options_default(&opt);

    if (argc >= 2 && (strcmp(argv[1], "version") == 0 ||
                      strcmp(argv[1], "--version") == 0 ||
                      strcmp(argv[1], "-V") == 0)) {
        printf("secdetect %d.%d.%d\n",
            SECDETECT_VERSION_MAJOR, SECDETECT_VERSION_MINOR,
            SECDETECT_VERSION_PATCH);
        return 0;
    }
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 ||
                      strcmp(argv[1], "--help") == 0)) {
        print_usage(stdout);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "gate") == 0) {
        mode = MODE_GATE;
        i = 2;
    } else if (argc >= 2 && strcmp(argv[1], "detect") == 0) {
        mode = MODE_DETECT;
        i = 2;
    } else {
        i = 1;
    }

    for (; i < argc; i++) {
        const char *arg = argv[i];
        const char *eq = strchr(arg, '=');
        size_t key_len = eq != NULL ? (size_t) (eq - arg) : strlen(arg);
        const char *inline_value = eq != NULL ? eq + 1 : NULL;

        if (arg_key_is(arg, key_len, "--json")) {
            json = 1;
        } else if (arg_key_is(arg, key_len, "--ignore-extension")) {
            opt.check_extension = 0;
        } else if (arg_key_is(arg, key_len, "--max-depth")) {
            const char *value = arg_value(argc, argv, &i, inline_value);
            if (value == NULL) {
                fprintf(stderr, "secdetect: --max-depth needs a value\n");
                return 3;
            }
            opt.max_depth = (unsigned) strtoul(value, NULL, 10);
            if (opt.max_depth == 0 || opt.max_depth > SECDETECT_ABS_MAX_DEPTH) {
                fprintf(stderr, "secdetect: --max-depth out of range\n");
                return 3;
            }
        } else if (arg_key_is(arg, key_len, "--max-scan-bytes") ||
                   arg_key_is(arg, key_len, "--max-layer-bytes")) {
            size_t value;
            const char *text = arg_value(argc, argv, &i, inline_value);
            if (text == NULL || parse_size(text, &value) != 0) {
                fprintf(stderr, "secdetect: %s needs a size\n", arg);
                return 3;
            }
            if (arg_key_is(arg, key_len, "--max-scan-bytes"))
                opt.max_scan_bytes = value;
            else
                opt.max_layer_bytes = value;
        } else if (arg_key_is(arg, key_len, "--filename")) {
            stdin_name = arg_value(argc, argv, &i, inline_value);
            if (stdin_name == NULL) {
                fprintf(stderr, "secdetect: --filename needs a value\n");
                return 3;
            }
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else if (arg[0] == '-' && arg[1] == '\0') {
            if (file_count < (int) (sizeof(files) / sizeof(files[0])))
                files[file_count++] = arg;
        } else if (arg[0] == '-') {
            fprintf(stderr, "secdetect: unknown option '%s'\n", arg);
            print_usage(stderr);
            return 3;
        } else {
            if (file_count < (int) (sizeof(files) / sizeof(files[0])))
                files[file_count++] = arg;
            else {
                fprintf(stderr, "secdetect: too many files\n");
                return 3;
            }
        }
    }

    if (file_count == 0) {
        print_usage(stderr);
        return 3;
    }
    if (mode == MODE_GATE && file_count != 1) {
        fprintf(stderr, "secdetect gate accepts exactly one input\n");
        return 3;
    }

    for (i = 0; i < file_count; i++) {
        const char *path = files[i];
        secdetect_result_t result;
        secdetect_status_t st;
        const char *label = path;
        int is_stdin = (strcmp(path, "-") == 0);
        uint8_t *stdin_buf = NULL;
        size_t stdin_len = 0;
        const char *name_for_check = is_stdin ? stdin_name : path;

        if (is_stdin) {
            size_t stdin_cap = opt.max_scan_bytes != 0
                ? opt.max_scan_bytes : SECDETECT_DEFAULT_SCAN_BYTES;
            if (read_stdin_bounded(stdin_cap, &stdin_buf,
                    &stdin_len) != 0) {
                fprintf(stderr, "secdetect: out of memory reading stdin\n");
                return 2;
            }
            st = secdetect_detect_buffer(stdin_buf, stdin_len,
                name_for_check, &opt, &result);
            label = stdin_name != NULL ? stdin_name : "<stdin>";
        } else {
            st = secdetect_detect_file(path, &opt, &result);
        }

        if (json)
            print_json(stdout, label, &result);
        else
            print_human(stdout, label, &result);

        if (mode == MODE_GATE) {
            gate_seen = 1;
            if (st != SECDETECT_OK)
                gate_rc = 2;
            else if (result.decision == SECDETECT_DECISION_ALLOW)
                gate_rc = 0;
            else
                gate_rc = 1;
        } else if (st != SECDETECT_OK) {
            rc_detect = 2;
        }

        free(stdin_buf);
    }

    if (mode == MODE_GATE)
        return gate_seen ? gate_rc : 3;
    return rc_detect;
}
