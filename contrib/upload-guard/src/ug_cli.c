#include "upload_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char shared_key_text[] = "0123456789abcdef0123456789abcdef";

static uint8_t *read_file(const char *path, size_t *length_out) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        return NULL;
    }
    rewind(file);
    uint8_t *buffer = malloc((size_t) size + 1);
    if (buffer == NULL) {
        fclose(file);
        return NULL;
    }
    size_t read_count = fread(buffer, 1, (size_t) size, file);
    fclose(file);
    buffer[read_count] = '\0';
    *length_out = read_count;
    return buffer;
}

static void print_json(const ug_verdict *verdict) {
    printf("{\"format\":\"%s\",\"media_type\":\"%s\",\"decision\":\"%s\","
           "\"reason_code\":\"%s\",\"reason\":\"%s\","
           "\"width\":%u,\"height\":%u,\"size\":%zu}\n",
           verdict->format_name ? verdict->format_name : "unknown",
           verdict->media_type ? verdict->media_type : "application/octet-stream",
           verdict->decision == UG_DECISION_ACCEPT ? "accept" : "reject",
           verdict->reason_code ? verdict->reason_code : "unknown",
           verdict->reason ? verdict->reason : "",
           verdict->width, verdict->height, verdict->size);
}

static int usage(const char *program) {
    fprintf(stderr,
            "Usage: %s check FILE [--json] [--chain]\n"
            "  Content-only upload type guard. Exit 0 for accepted, 2 for rejected, 1 for usage/IO errors.\n",
            program);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 3 || strcmp(argv[1], "check") != 0) {
        return usage(argv[0]);
    }

    const char *path = argv[2];
    int as_json = 0;
    int run_chain = 0;
    for (int index = 3; index < argc; ++index) {
        if (strcmp(argv[index], "--json") == 0) {
            as_json = 1;
        } else if (strcmp(argv[index], "--chain") == 0) {
            run_chain = 1;
        } else {
            return usage(argv[0]);
        }
    }

    size_t length = 0;
    uint8_t *data = read_file(path, &length);
    if (data == NULL) {
        fprintf(stderr, "cannot read %s\n", path);
        return 1;
    }

    ug_verdict verdict;
    if (ug_classify(data, length, &verdict) != 0) {
        free(data);
        return 1;
    }

    if (run_chain) {
        ug_layer_result layers[UG_LAYER_COUNT];
        if (ug_pipeline_inspect(data, length, (const uint8_t *) shared_key_text, layers) != 0) {
            free(data);
            return 1;
        }
        int consistent = 1;
        for (int layer = 0; layer < UG_LAYER_COUNT; ++layer) {
            consistent &= layers[layer].envelope_verified && layers[layer].canonical_match;
        }
        if (as_json) {
            print_json(&layers[UG_LAYER_STORAGE].verdict);
            printf("{\"chain_consistent\":%s}\n", consistent ? "true" : "false");
        } else {
            for (int layer = 0; layer < UG_LAYER_COUNT; ++layer) {
                const ug_verdict *current = &layers[layer].verdict;
                printf("%s: %s %s %s (%ux%u) envelope=%d match=%d\n",
                       ug_layer_name((ug_layer) layer), current->format_name,
                       current->decision == UG_DECISION_ACCEPT ? "ACCEPT" : "REJECT",
                       current->reason_code, current->width, current->height,
                       layers[layer].envelope_verified, layers[layer].canonical_match);
            }
        }
        free(data);
        if (!consistent || verdict.decision != UG_DECISION_ACCEPT) {
            return 2;
        }
        return 0;
    }

    if (as_json) {
        print_json(&verdict);
    } else {
        printf("%s %s %s (%ux%u, %zu bytes)\n", verdict.format_name,
               verdict.decision == UG_DECISION_ACCEPT ? "ACCEPT" : "REJECT",
               verdict.reason_code, verdict.width, verdict.height, verdict.size);
    }
    free(data);
    return verdict.decision == UG_DECISION_ACCEPT ? 0 : 2;
}
