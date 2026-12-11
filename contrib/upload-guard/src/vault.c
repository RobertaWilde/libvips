#include "upload_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void sanitize_upload_id(const char *upload_id, char *output, size_t output_size) {
    size_t position = 0;
    if (output_size == 0) {
        return;
    }
    output[0] = '\0';
    for (size_t index = 0; upload_id != NULL && upload_id[index] != '\0' &&
                        position + 1 < output_size; ++index) {
        char character = upload_id[index];
        int allowed = (character >= 'a' && character <= 'z') ||
                      (character >= 'A' && character <= 'Z') ||
                      (character >= '0' && character <= '9') ||
                      character == '.' || character == '_' || character == '-';
        output[position++] = allowed ? character : '_';
    }
    if (position == 0) {
        snprintf(output, output_size, "upload");
    } else {
        output[position] = '\0';
    }
}

static int make_directories(const char *path) {
    char buffer[4096];
    size_t length = strlen(path);
    if (length == 0 || length >= sizeof(buffer)) {
        return -1;
    }
    memcpy(buffer, path, length + 1);

    for (size_t index = 1; buffer[index] != '\0'; ++index) {
        if (buffer[index] != '/') {
            continue;
        }
        buffer[index] = '\0';
        if (mkdir(buffer, 0755) != 0 && errno != EEXIST) {
            return -1;
        }
        buffer[index] = '/';
    }
    if (mkdir(buffer, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int write_atomic(const char *path, const uint8_t *data, size_t length) {
    size_t template_size = strlen(path) + 16;
    char *temporary_path = malloc(template_size);
    if (temporary_path == NULL) {
        return -1;
    }
    snprintf(temporary_path, template_size, "%s.tmp-XXXXXX", path);

    int descriptor = mkstemp(temporary_path);
    if (descriptor < 0) {
        free(temporary_path);
        return -1;
    }

    size_t written_total = 0;
    while (written_total < length) {
        ssize_t written = write(descriptor, data + written_total, length - written_total);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(descriptor);
            unlink(temporary_path);
            free(temporary_path);
            return -1;
        }
        written_total += (size_t) written;
    }
    if (fsync(descriptor) != 0) {
        close(descriptor);
        unlink(temporary_path);
        free(temporary_path);
        return -1;
    }
    if (close(descriptor) != 0) {
        unlink(temporary_path);
        free(temporary_path);
        return -1;
    }
    if (rename(temporary_path, path) != 0) {
        unlink(temporary_path);
        free(temporary_path);
        return -1;
    }
    free(temporary_path);
    return 0;
}

static void hex_encode(const uint8_t digest[UG_SHA256_SIZE], char output[UG_SHA256_SIZE * 2 + 1]) {
    static const char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < UG_SHA256_SIZE; ++index) {
        output[index * 2] = digits[digest[index] >> 4];
        output[index * 2 + 1] = digits[digest[index] & 0x0fU];
    }
    output[UG_SHA256_SIZE * 2] = '\0';
}

int ug_vault_store_accepted(const char *root, const ug_verdict *verdict,
                            const uint8_t *data, size_t length,
                            const char *upload_id, char *object_path,
                            size_t object_path_size) {
    if (root == NULL || verdict == NULL || data == NULL || upload_id == NULL ||
        verdict->decision != UG_DECISION_ACCEPT || verdict->format == UG_FORMAT_UNKNOWN) {
        return -1;
    }

    char safe_id[128];
    sanitize_upload_id(upload_id, safe_id, sizeof(safe_id));

    uint8_t digest[UG_SHA256_SIZE];
    char hex[UG_SHA256_SIZE * 2 + 1];
    ug_sha256(data, length, digest);
    hex_encode(digest, hex);

    char object_directory[4096];
    if (snprintf(object_directory, sizeof(object_directory), "%s/objects/%c%c",
                 root, hex[0], hex[1]) >= (int) sizeof(object_directory)) {
        return -1;
    }
    if (make_directories(object_directory) != 0) {
        return -1;
    }

    const char *extension = ug_format_extension(verdict->format);
    char final_object_path[4096];
    if (snprintf(final_object_path, sizeof(final_object_path), "%s/%s.%s",
                 object_directory, hex, extension) >= (int) sizeof(final_object_path)) {
        return -1;
    }
    if (write_atomic(final_object_path, data, length) != 0) {
        return -1;
    }

    char receipts_directory[4096];
    if (snprintf(receipts_directory, sizeof(receipts_directory), "%s/receipts", root) >=
        (int) sizeof(receipts_directory)) {
        return -1;
    }
    if (make_directories(receipts_directory) != 0) {
        return -1;
    }

    char receipt_path[4096];
    if (snprintf(receipt_path, sizeof(receipt_path), "%s/%s.json",
                 receipts_directory, safe_id) >= (int) sizeof(receipt_path)) {
        return -1;
    }
    char receipt[4096];
    int receipt_length = snprintf(receipt, sizeof(receipt),
                                 "{"
                                 "\"upload_id\":\"%s\","
                                 "\"sha256\":\"%s\","
                                 "\"format\":\"%s\","
                                 "\"media_type\":\"%s\","
                                 "\"width\":%u,"
                                 "\"height\":%u,"
                                 "\"size\":%zu,"
                                 "\"object\":\"objects/%c%c/%s.%s\""
                                 "}\n",
                                 safe_id, hex, verdict->format_name,
                                 verdict->media_type, verdict->width, verdict->height,
                                 verdict->size, hex[0], hex[1], hex, extension);
    if (receipt_length < 0 || (size_t) receipt_length >= sizeof(receipt)) {
        return -1;
    }
    if (write_atomic(receipt_path, (const uint8_t *) receipt, (size_t) receipt_length) != 0) {
        return -1;
    }

    if (object_path != NULL && object_path_size > 0) {
        snprintf(object_path, object_path_size, "%s", final_object_path);
    }
    return 0;
}

int ug_vault_write_quarantine_receipt(const char *root, const ug_verdict *verdict,
                                     const uint8_t digest[UG_SHA256_SIZE],
                                     const char *upload_id) {
    if (root == NULL || verdict == NULL || digest == NULL || upload_id == NULL) {
        return -1;
    }

    char safe_id[128];
    sanitize_upload_id(upload_id, safe_id, sizeof(safe_id));
    char quarantine_directory[4096];
    if (snprintf(quarantine_directory, sizeof(quarantine_directory), "%s/quarantine", root) >=
        (int) sizeof(quarantine_directory)) {
        return -1;
    }
    if (make_directories(quarantine_directory) != 0) {
        return -1;
    }

    char path[4096];
    if (snprintf(path, sizeof(path), "%s/%s.json", quarantine_directory, safe_id) >=
        (int) sizeof(path)) {
        return -1;
    }
    char hex[UG_SHA256_SIZE * 2 + 1];
    hex_encode(digest, hex);
    char receipt[2048];
    int length = snprintf(receipt, sizeof(receipt),
                          "{"
                          "\"upload_id\":\"%s\","
                          "\"sha256\":\"%s\","
                          "\"format\":\"%s\","
                          "\"decision\":\"reject\","
                          "\"reason_code\":\"%s\","
                          "\"width\":%u,"
                          "\"height\":%u,"
                          "\"size\":%zu"
                          "}\n",
                          safe_id, hex, verdict->format_name ? verdict->format_name : "unknown",
                          verdict->reason_code ? verdict->reason_code : "unknown",
                          verdict->width, verdict->height, verdict->size);
    if (length < 0 || (size_t) length >= sizeof(receipt)) {
        return -1;
    }
    return write_atomic(path, (const uint8_t *) receipt, (size_t) length);
}
