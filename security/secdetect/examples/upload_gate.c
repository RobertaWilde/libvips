/*
 * upload_gate.c - minimal upload-pipeline integration example.
 *
 * Shows how an image upload service calls the secdetect component in
 * process: after the upload has been spooled to a temporary path and the
 * client-supplied filename is known, run the bounded detector and map
 * the verdict to the pipeline's allow/deny/fail-closed decision.
 *
 * Build (from security/secdetect):
 *   cc -std=c11 -O2 -Wall -Iinclude examples/upload_gate.c \
 *      build/libsecdetect.a -o build/upload_gate
 *
 * Exit codes: 0 allow, 1 reject (policy/classification), 2 detector error
 * (caller must fail closed), 3 usage.
 */

#include "secdetect.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    GATE_ALLOW = 0,
    GATE_REJECT = 1,
    GATE_ERROR = 2
} gate_result_t;

/* Evaluate one spooled upload.  The detector never reads more than the
 * configured scan cap and never allocates proportional to file size. */
static gate_result_t
check_upload(const char *spool_path, const char *client_filename,
    const secdetect_options_t *options)
{
    secdetect_result_t result;
    secdetect_status_t status;

    status = secdetect_detect_file_named(spool_path, client_filename,
        options, &result);

    printf("upload=%s client_name=%s class=%s decision=%s status=%s "
           "outer=%s inner=%s ext_match=%d depth=%u scanned=%zu/%llu\n",
        spool_path,
        client_filename != NULL ? client_filename : "-",
        secdetect_class_name(result.cls),
        secdetect_decision_name(result.decision),
        secdetect_status_name(status),
        result.outer_name != NULL ? result.outer_name : "unknown",
        result.inner_name != NULL ? result.inner_name : "unknown",
        result.ext_match, result.depth, result.scanned_bytes,
        (unsigned long long) result.input_bytes);

    for (unsigned i = 0; i < result.reason_count; i++)
        printf("  reason: %s\n", result.reasons[i]);
    if (result.message[0] != '\0')
        printf("  detail: %s\n", result.message);

    if (status != SECDETECT_OK ||
        result.decision == SECDETECT_DECISION_ERROR)
        return GATE_ERROR;
    if (result.decision == SECDETECT_DECISION_ALLOW)
        return GATE_ALLOW;
    return GATE_REJECT;
}

int
main(int argc, char **argv)
{
    const char *spool_path;
    const char *client_filename = NULL;
    secdetect_options_t options;
    gate_result_t verdict;
    int i;

    secdetect_options_default(&options);

    if (argc < 2) {
        fprintf(stderr,
            "usage: %s <spooled-file> [client-filename] "
            "[--max-depth N] [--max-scan-bytes N]\n", argv[0]);
        return 3;
    }
    spool_path = argv[1];
    if (argc >= 3 && argv[2][0] != '-')
        client_filename = argv[2];

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--max-depth") == 0 && i + 1 < argc)
            options.max_depth = (unsigned) strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--max-scan-bytes") == 0 && i + 1 < argc)
            options.max_scan_bytes = (size_t) strtoull(argv[++i], NULL, 10);
    }

    verdict = check_upload(spool_path, client_filename, &options);

    /* A real service would, for GATE_REJECT, delete/quarantine the spool
     * and return 415/400; for GATE_ERROR it must fail closed (5xx or
     * reject) rather than admit the file. */
    if (verdict == GATE_ALLOW)
        printf("GATE: allow (pipeline may hand the bytes to libvips)\n");
    else if (verdict == GATE_REJECT)
        printf("GATE: reject\n");
    else
        printf("GATE: detector error - fail closed\n");
    return (int) verdict;
}
