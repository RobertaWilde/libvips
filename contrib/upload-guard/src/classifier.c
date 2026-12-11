#include "upload_guard.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define UG_MAX_DIMENSION 100000U
#define UG_MAX_PIXELS 256000000ULL

typedef struct ug_context {
    const uint8_t *data;
    size_t length;
    ug_verdict *verdict;
} ug_context;

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t) ((uint16_t) p[0] | ((uint16_t) p[1] << 8));
}

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t) (((uint16_t) p[0] << 8) | (uint16_t) p[1]);
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) |
           ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static uint16_t read_u16_any(const uint8_t *p, int little_endian) {
    return little_endian ? read_u16_le(p) : read_u16_be(p);
}

static uint32_t read_u32_any(const uint8_t *p, int little_endian) {
    return little_endian ? read_u32_le(p) : read_u32_be(p);
}

static int dimensions_valid(uint32_t width, uint32_t height) {
    return width > 0 && height > 0 &&
           width <= UG_MAX_DIMENSION && height <= UG_MAX_DIMENSION &&
           (uint64_t) width * (uint64_t) height <= UG_MAX_PIXELS;
}

static void reject_with(ug_context *context, const char *code, const char *message) {
    context->verdict->decision = UG_DECISION_REJECT;
    context->verdict->reason_code = code;
    context->verdict->reason = message;
}

static int range_available(const ug_context *context, size_t offset, size_t length) {
    return offset <= context->length && length <= context->length - offset;
}

static uint32_t crc32_table[256];
static pthread_once_t crc32_once = PTHREAD_ONCE_INIT;

static void crc32_init(void) {
    for (uint32_t index = 0; index < 256; ++index) {
        uint32_t value = index;
        for (unsigned bit = 0; bit < 8; ++bit) {
            value = (value & 1U) ? (0xedb88320U ^ (value >> 1)) : (value >> 1);
        }
        crc32_table[index] = value;
    }
}

static uint32_t crc32_buffer(const uint8_t *data, size_t length) {
    pthread_once(&crc32_once, crc32_init);
    uint32_t crc = 0xffffffffU;
    for (size_t index = 0; index < length; ++index) {
        crc = crc32_table[(crc ^ data[index]) & 0xffU] ^ (crc >> 8);
    }
    return crc ^ 0xffffffffU;
}

static int has_prefix(const uint8_t *data, size_t length, const char *prefix) {
    size_t prefix_length = strlen(prefix);
    return length >= prefix_length && memcmp(data, prefix, prefix_length) == 0;
}

static int has_prefix_ci(const uint8_t *data, size_t length, const char *prefix) {
    size_t prefix_length = strlen(prefix);
    if (length < prefix_length) {
        return 0;
    }
    for (size_t index = 0; index < prefix_length; ++index) {
        unsigned char actual = data[index];
        unsigned char expected = (unsigned char) prefix[index];
        if (actual >= 'A' && actual <= 'Z') {
            actual = (unsigned char) (actual + ('a' - 'A'));
        }
        if (actual != expected) {
            return 0;
        }
    }
    return 1;
}

static int detect_dangerous_signature(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    const char *code = "dangerous_signature";
    const char *message = "payload has an executable or active-content signature";

    if (has_prefix(data, length, "MZ") || has_prefix(data, length, "\x7f""ELF") ||
        has_prefix(data, length, "#!") || has_prefix(data, length, "<?php") ||
        has_prefix(data, length, "<?=") || has_prefix(data, length, "PK\x03\x04") ||
        has_prefix(data, length, "%PDF") || has_prefix(data, length, "\x1f\x8b") ||
        has_prefix(data, length, "BZh") || has_prefix(data, length, "7z\xbc\xaf\x27\x1c") ||
        has_prefix(data, length, "Rar!") || has_prefix_ci(data, length, "<!doctype html") ||
        has_prefix_ci(data, length, "<html") || has_prefix_ci(data, length, "<script") ||
        has_prefix(data, length, "<?xml") || has_prefix_ci(data, length, "<svg")) {
        reject_with(context, code, message);
        return 1;
    }
    return 0;
}

static size_t skip_jpeg_entropy(const uint8_t *data, size_t length, size_t position) {
    while (position < length) {
        if (data[position] != 0xff) {
            ++position;
            continue;
        }
        size_t marker_position = position;
        while (position < length && data[position] == 0xff) {
            ++position;
        }
        if (position >= length) {
            return length;
        }
        uint8_t marker = data[position++];
        if (marker == 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
            continue;
        }
        return marker_position;
    }
    return length;
}

static int validate_jpeg(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    context->verdict->format = UG_FORMAT_JPEG;

    if (length < 4 || data[0] != 0xff || data[1] != 0xd8) {
        reject_with(context, "bad_jpeg_signature", "JPEG SOI marker is missing");
        return 0;
    }

    size_t position = 2;
    int saw_frame = 0;
    int saw_scan = 0;
    uint32_t width = 0;
    uint32_t height = 0;

    while (position < length) {
        if (data[position] != 0xff) {
            reject_with(context, "invalid_jpeg_marker", "JPEG marker prefix is missing");
            return 0;
        }
        while (position < length && data[position] == 0xff) {
            ++position;
        }
        if (position >= length) {
            reject_with(context, "truncated_jpeg", "JPEG marker is truncated");
            return 0;
        }

        uint8_t marker = data[position++];
        if (marker == 0xd8 || marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
            continue;
        }
        if (marker == 0xd9) {
            if (!saw_frame || !saw_scan) {
                reject_with(context, "incomplete_jpeg", "JPEG lacks a frame or scan");
                return 0;
            }
            context->verdict->width = width;
            context->verdict->height = height;
            if (position == length) {
                return 1;
            }
            if (position + 1 < length && data[position] == 0xff && data[position + 1] == 0xd8) {
                ug_context concatenated = {data + position, length - position, context->verdict};
                return validate_jpeg(&concatenated);
            }
            reject_with(context, "trailing_data", "bytes follow JPEG EOI");
            return 0;
        }

        if (position + 2 > length) {
            reject_with(context, "truncated_jpeg_segment", "JPEG segment length is truncated");
            return 0;
        }
        uint16_t segment_length = read_u16_be(data + position);
        if (segment_length < 2 || !range_available(context, position, segment_length)) {
            reject_with(context, "bad_jpeg_segment_length", "JPEG segment length is out of range");
            return 0;
        }
        size_t segment_end = position + segment_length;

        if ((marker >= 0xc0 && marker <= 0xcf) && marker != 0xc4 &&
            marker != 0xc8 && marker != 0xcc) {
            if (segment_length < 8 || position + 7 >= length) {
                reject_with(context, "invalid_jpeg_frame", "SOF segment is too short");
                return 0;
            }
            uint8_t components = data[position + 7];
            height = read_u16_be(data + position + 3);
            width = read_u16_be(data + position + 5);
            if (components < 1 || components > 4 ||
                segment_length != (uint16_t) (8 + 3 * components) ||
                !dimensions_valid(width, height)) {
                reject_with(context, "invalid_jpeg_frame", "SOF dimensions or component count are invalid");
                return 0;
            }
            saw_frame = 1;
        }

        if (marker == 0xda) {
            saw_scan = 1;
            position = skip_jpeg_entropy(data, length, segment_end);
            if (position == length) {
                reject_with(context, "truncated_jpeg_scan", "JPEG scan data or EOI is missing");
                return 0;
            }
        } else {
            position = segment_end;
        }
    }

    reject_with(context, "truncated_jpeg", "JPEG ends without EOI");
    return 0;
}

static int validate_png(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    static const uint8_t signature[8] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
    context->verdict->format = UG_FORMAT_PNG;

    if (length < 8 || memcmp(data, signature, sizeof(signature)) != 0) {
        reject_with(context, "bad_png_signature", "PNG signature is missing");
        return 0;
    }

    size_t position = 8;
    int saw_ihdr = 0;
    int saw_idat = 0;
    uint32_t width = 0;
    uint32_t height = 0;

    while (position + 8 <= length) {
        uint32_t chunk_length = read_u32_be(data + position);
        if (length - position < 12 || chunk_length > length - position - 12) {
            reject_with(context, "truncated_png_chunk", "PNG chunk extends past end of file");
            return 0;
        }
        const uint8_t *type = data + position + 4;
        size_t data_position = position + 8;
        uint32_t stored_crc = read_u32_be(data + data_position + chunk_length);
        uint32_t calculated_crc = crc32_buffer(data + position + 4, 4 + chunk_length);
        if (stored_crc != calculated_crc) {
            reject_with(context, "bad_png_crc", "PNG chunk CRC mismatch");
            return 0;
        }

        if (memcmp(type, "IHDR", 4) == 0) {
            uint8_t bit_depth;
            uint8_t color_type;
            if (saw_ihdr || chunk_length != 13) {
                reject_with(context, "invalid_png_ihdr", "IHDR must be the first 13-byte chunk");
                return 0;
            }
            width = read_u32_be(data + data_position);
            height = read_u32_be(data + data_position + 4);
            bit_depth = data[data_position + 8];
            color_type = data[data_position + 9];
            if (data[data_position + 10] != 0 || data[data_position + 11] != 0 ||
                data[data_position + 12] > 1 || !dimensions_valid(width, height) ||
                !(bit_depth == 1 || bit_depth == 2 || bit_depth == 4 ||
                  bit_depth == 8 || bit_depth == 16) ||
                !(color_type == 0 || color_type == 2 || color_type == 3 ||
                  color_type == 4 || color_type == 6) ||
                (color_type == 3 && bit_depth > 8)) {
                reject_with(context, "invalid_png_ihdr", "PNG dimensions or color parameters are invalid");
                return 0;
            }
            saw_ihdr = 1;
        } else if (memcmp(type, "IDAT", 4) == 0) {
            if (!saw_ihdr) {
                reject_with(context, "invalid_png_order", "IDAT appears before IHDR");
                return 0;
            }
            saw_idat = 1;
        } else if (memcmp(type, "IEND", 4) == 0) {
            if (chunk_length != 0 || !saw_ihdr || !saw_idat) {
                reject_with(context, "invalid_png_iend", "IEND is missing required preceding chunks");
                return 0;
            }
            position += 12 + chunk_length;
            if (position != length) {
                reject_with(context, "trailing_data", "bytes follow PNG IEND");
                return 0;
            }
            context->verdict->width = width;
            context->verdict->height = height;
            return 1;
        }

        position += 12 + chunk_length;
    }

    reject_with(context, "truncated_png", "PNG ends before IEND");
    return 0;
}

static int skip_gif_subblocks(const uint8_t *data, size_t length, size_t *position) {
    while (*position < length) {
        uint8_t block_size = data[(*position)++];
        if (block_size == 0) {
            return 1;
        }
        if (block_size > length - *position) {
            return 0;
        }
        *position += block_size;
    }
    return 0;
}

static int validate_gif(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    context->verdict->format = UG_FORMAT_GIF;

    if (length < 13 || memcmp(data, "GIF8", 4) != 0 ||
        (data[4] != '7' && data[4] != '9') || data[5] != 'a') {
        reject_with(context, "bad_gif_signature", "GIF87a/GIF89a signature is missing");
        return 0;
    }

    uint32_t screen_width = read_u16_le(data + 6);
    uint32_t screen_height = read_u16_le(data + 8);
    uint8_t packed = data[10];
    if (!dimensions_valid(screen_width, screen_height)) {
        reject_with(context, "invalid_gif_dimensions", "GIF screen dimensions are invalid");
        return 0;
    }

    size_t position = 13;
    if (packed & 0x80U) {
        size_t table_size = (size_t) 3U << ((packed & 0x07U) + 1U);
        if (!range_available(context, position, table_size)) {
            reject_with(context, "truncated_gif_color_table", "GIF global color table is truncated");
            return 0;
        }
        position += table_size;
    }

    int image_count = 0;
    while (position < length) {
        if (data[position] == 0x00) {
            ++position;
            continue;
        }
        uint8_t introducer = data[position++];
        if (introducer == 0x3b) {
            if (image_count == 0) {
                reject_with(context, "incomplete_gif", "GIF has no image descriptor");
                return 0;
            }
            if (position != length) {
                reject_with(context, "trailing_data", "bytes follow GIF trailer");
                return 0;
            }
            context->verdict->width = screen_width;
            context->verdict->height = screen_height;
            return 1;
        }

        if (introducer == 0x21) {
            if (position >= length) {
                reject_with(context, "truncated_gif_extension", "GIF extension label is truncated");
                return 0;
            }
            ++position;
            if (!skip_gif_subblocks(data, length, &position)) {
                reject_with(context, "truncated_gif_extension", "GIF extension blocks are incomplete");
                return 0;
            }
            continue;
        }

        if (introducer == 0x2c) {
            if (position + 9 > length) {
                reject_with(context, "truncated_gif_image", "GIF image descriptor is truncated");
                return 0;
            }
            uint32_t image_width = read_u16_le(data + position + 4);
            uint32_t image_height = read_u16_le(data + position + 6);
            uint8_t image_packed = data[position + 8];
            position += 9;
            if (!dimensions_valid(image_width, image_height)) {
                reject_with(context, "invalid_gif_dimensions", "GIF image dimensions are invalid");
                return 0;
            }
            if (image_packed & 0x80U) {
                size_t table_size = (size_t) 3U << ((image_packed & 0x07U) + 1U);
                if (!range_available(context, position, table_size)) {
                    reject_with(context, "truncated_gif_color_table", "GIF local color table is truncated");
                    return 0;
                }
                position += table_size;
            }
            if (position >= length || data[position] < 2 || data[position] > 8) {
                reject_with(context, "invalid_gif_lzw", "GIF LZW minimum code size is invalid");
                return 0;
            }
            ++position;
            if (!skip_gif_subblocks(data, length, &position)) {
                reject_with(context, "truncated_gif_image_data", "GIF image data blocks are incomplete");
                return 0;
            }
            ++image_count;
            continue;
        }

        reject_with(context, "invalid_gif_block", "GIF contains an unknown block introducer");
        return 0;
    }

    reject_with(context, "truncated_gif", "GIF ends without trailer");
    return 0;
}

static int validate_webp(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    context->verdict->format = UG_FORMAT_WEBP;

    if (length < 12 || memcmp(data, "RIFF", 4) != 0 || memcmp(data + 8, "WEBP", 4) != 0) {
        reject_with(context, "bad_webp_signature", "RIFF/WEBP signature is missing");
        return 0;
    }

    uint32_t riff_size = read_u32_le(data + 4);
    if ((uint64_t) riff_size + 8U != length) {
        reject_with(context, "bad_riff_size", "RIFF declared size does not match file length");
        return 0;
    }

    size_t position = 12;
    int has_raster = 0;
    int has_animation = 0;
    int animation_frames = 0;
    uint32_t width = 0;
    uint32_t height = 0;

    while (position + 8 <= length) {
        char chunk_type[5] = {0};
        memcpy(chunk_type, data + position, 4);
        uint32_t chunk_size = read_u32_le(data + position + 4);
        size_t chunk_data = position + 8;
        if (chunk_size > length - chunk_data) {
            reject_with(context, "truncated_webp_chunk", "WebP chunk extends past end of file");
            return 0;
        }
        size_t next_position = chunk_data + chunk_size + (chunk_size & 1U);
        if (next_position > length) {
            reject_with(context, "truncated_webp_chunk", "WebP chunk padding is truncated");
            return 0;
        }

        if (memcmp(chunk_type, "VP8 ", 4) == 0) {
            if (chunk_size < 10 || memcmp(data + chunk_data + 3, "\x9d\x01\x2a", 3) != 0) {
                reject_with(context, "invalid_vp8_bitstream", "VP8 frame start code is missing");
                return 0;
            }
            width = read_u16_le(data + chunk_data + 6) & 0x3fffU;
            height = read_u16_le(data + chunk_data + 8) & 0x3fffU;
            if (!dimensions_valid(width, height)) {
                reject_with(context, "invalid_webp_dimensions", "VP8 dimensions are invalid");
                return 0;
            }
            has_raster = 1;
        } else if (memcmp(chunk_type, "VP8L", 4) == 0) {
            if (chunk_size < 5 || data[chunk_data] != 0x2fU) {
                reject_with(context, "invalid_vp8l_bitstream", "VP8L signature is missing");
                return 0;
            }
            uint32_t bits = read_u32_le(data + chunk_data + 1);
            width = (bits & 0x3fffU) + 1U;
            height = ((bits >> 14) & 0x3fffU) + 1U;
            if (!dimensions_valid(width, height)) {
                reject_with(context, "invalid_webp_dimensions", "VP8L dimensions are invalid");
                return 0;
            }
            has_raster = 1;
        } else if (memcmp(chunk_type, "VP8X", 4) == 0) {
            if (chunk_size < 10) {
                reject_with(context, "invalid_vp8x_header", "VP8X chunk is too short");
                return 0;
            }
            width = 1U + ((uint32_t) data[chunk_data + 4] |
                          ((uint32_t) data[chunk_data + 5] << 8) |
                          ((uint32_t) data[chunk_data + 6] << 16));
            height = 1U + ((uint32_t) data[chunk_data + 7] |
                           ((uint32_t) data[chunk_data + 8] << 8) |
                           ((uint32_t) data[chunk_data + 9] << 16));
            if (!dimensions_valid(width, height)) {
                reject_with(context, "invalid_webp_dimensions", "VP8X canvas dimensions are invalid");
                return 0;
            }
        } else if (memcmp(chunk_type, "ANIM", 4) == 0) {
            if (chunk_size < 6) {
                reject_with(context, "invalid_anim_chunk", "ANIM chunk is too short");
                return 0;
            }
            has_animation = 1;
        } else if (memcmp(chunk_type, "ANMF", 4) == 0) {
            ++animation_frames;
        }

        position = next_position;
    }

    if (position != length) {
        reject_with(context, "truncated_webp", "WebP chunks do not cover the RIFF file");
        return 0;
    }
    if (!has_raster && !(has_animation && animation_frames > 0)) {
        reject_with(context, "missing_webp_image", "WebP has no raster or animation frame");
        return 0;
    }
    if (has_animation && animation_frames == 0) {
        reject_with(context, "invalid_webp_animation", "ANIM has no ANMF frames");
        return 0;
    }
    context->verdict->width = width;
    context->verdict->height = height;
    return 1;
}

static int validate_bitmap_dib(const uint8_t *data, size_t length, size_t dib_offset,
                              size_t pixel_offset, uint32_t *width_out, uint32_t *height_out) {
    if (dib_offset + 40 > length) {
        return 0;
    }
    uint32_t header_size = read_u32_le(data + dib_offset);
    if (header_size < 40 || header_size > 124 || dib_offset + header_size > length) {
        return 0;
    }
    int32_t signed_width = (int32_t) read_u32_le(data + dib_offset + 4);
    int32_t signed_height = (int32_t) read_u32_le(data + dib_offset + 8);
    uint16_t planes = read_u16_le(data + dib_offset + 12);
    uint16_t bpp = read_u16_le(data + dib_offset + 14);
    uint32_t compression = read_u32_le(data + dib_offset + 16);
    if (signed_width <= 0 || signed_height == 0 || planes != 1) {
        return 0;
    }
    uint32_t width = (uint32_t) signed_width;
    uint32_t absolute_height = (uint32_t) (signed_height < 0 ? -signed_height : signed_height);
    if (!dimensions_valid(width, absolute_height)) {
        return 0;
    }
    if (!(bpp == 1 || bpp == 4 || bpp == 8 || bpp == 16 || bpp == 24 || bpp == 32)) {
        return 0;
    }
    if (compression > 5) {
        return 0;
    }

    size_t computed_pixel_offset = dib_offset + header_size;
    if (bpp <= 8) {
        uint32_t colors_used = 0;
        if (dib_offset + 36 + 4 <= length) {
            colors_used = read_u32_le(data + dib_offset + 32);
        }
        uint64_t palette_count = colors_used ? colors_used : (1ULL << bpp);
        if (palette_count > 65536ULL) {
            return 0;
        }
        computed_pixel_offset += (size_t) (palette_count * 4U);
    }
    if (compression == 3 && bpp >= 16) {
        computed_pixel_offset += (bpp == 32 ? 16U : 12U);
    }
    if (pixel_offset != 0 && pixel_offset < computed_pixel_offset) {
        return 0;
    }
    size_t actual_pixel_offset = pixel_offset != 0 ? pixel_offset : computed_pixel_offset;
    if (actual_pixel_offset > length) {
        return 0;
    }

    if (compression == 0 || compression == 3) {
        size_t row_size = ((size_t) bpp * width + 31U) / 32U * 4U;
        uint64_t pixel_bytes = (uint64_t) row_size * absolute_height;
        if ((uint64_t) actual_pixel_offset + pixel_bytes > (uint64_t) length) {
            return 0;
        }
    }
    *width_out = width;
    *height_out = absolute_height;
    return 1;
}

static int validate_bmp(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    context->verdict->format = UG_FORMAT_BMP;

    if (length < 14 || data[0] != 'B' || data[1] != 'M') {
        reject_with(context, "bad_bmp_signature", "BMP signature is missing");
        return 0;
    }
    uint32_t declared_file_size = read_u32_le(data + 2);
    uint32_t pixel_offset = read_u32_le(data + 10);
    if (declared_file_size != 0 && (size_t) declared_file_size != length) {
        reject_with(context, "bad_bmp_size", "BMP file size field does not match bytes");
        return 0;
    }
    if (pixel_offset < 14 || pixel_offset > length) {
        reject_with(context, "bad_bmp_offset", "BMP pixel offset is invalid");
        return 0;
    }

    uint32_t width = 0;
    uint32_t height = 0;
    if (!validate_bitmap_dib(data, length, 14, pixel_offset, &width, &height)) {
        reject_with(context, "invalid_bmp_structure", "BMP DIB, palette or pixel range is invalid");
        return 0;
    }
    context->verdict->width = width;
    context->verdict->height = height;
    return 1;
}

static int validate_ico(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    context->verdict->format = UG_FORMAT_ICO;

    if (length < 6 || read_u16_le(data) != 0 ||
        (read_u16_le(data + 2) != 1 && read_u16_le(data + 2) != 2)) {
        reject_with(context, "bad_ico_signature", "ICO/CUR header is invalid");
        return 0;
    }
    uint16_t count = read_u16_le(data + 4);
    if (count == 0 || count > 256 || 6U + (size_t) count * 16U > length) {
        reject_with(context, "invalid_ico_directory", "ICO image count or directory is invalid");
        return 0;
    }

    int image_count = 0;
    uint32_t last_width = 0;
    uint32_t last_height = 0;
    for (uint16_t index = 0; index < count; ++index) {
        size_t entry = 6U + (size_t) index * 16U;
        uint32_t expected_width = data[entry] ? data[entry] : 256U;
        uint32_t expected_height = data[entry + 1] ? data[entry + 1] : 256U;
        uint32_t image_size = read_u32_le(data + entry + 8);
        uint32_t image_offset = read_u32_le(data + entry + 12);
        size_t directory_end = 6U + (size_t) count * 16U;
        if (image_size == 0 || image_offset < directory_end ||
            !range_available(context, image_offset, image_size)) {
            reject_with(context, "truncated_ico_image", "ICO image entry is outside the file");
            return 0;
        }

        const uint8_t *image = data + image_offset;
        if (image_size >= 8 && memcmp(image, "\x89PNG\r\n\x1a\n", 8) == 0) {
            ug_context nested = {image, image_size, context->verdict};
            if (!validate_png(&nested)) {
                context->verdict->format = UG_FORMAT_ICO;
                return 0;
            }
            context->verdict->format = UG_FORMAT_ICO;
            last_width = context->verdict->width;
            last_height = context->verdict->height;
        } else if (image_size >= 40 && read_u32_le(image) == 40) {
            uint32_t dib_width = read_u32_le(image + 4);
            uint32_t dib_height = read_u32_le(image + 8);
            uint16_t bpp = read_u16_le(image + 14);
            if (dib_width != expected_width || dib_height != expected_height * 2U ||
                !(bpp == 1 || bpp == 4 || bpp == 8 || bpp == 16 || bpp == 24 || bpp == 32)) {
                reject_with(context, "invalid_ico_bitmap", "ICO embedded DIB dimensions are invalid");
                return 0;
            }
            uint32_t colors_used = read_u32_le(image + 32);
            uint64_t palette_count = colors_used ? colors_used : (1ULL << (bpp <= 8 ? bpp : 0));
            size_t palette_bytes = bpp <= 8 ? (size_t) palette_count * 4U : 0;
            size_t color_row = ((size_t) bpp * dib_width + 31U) / 32U * 4U;
            size_t mask_row = ((size_t) dib_width + 31U) / 32U * 4U;
            uint64_t required = 40U + palette_bytes +
                                (uint64_t) color_row * expected_height +
                                (uint64_t) mask_row * expected_height;
            if (required > image_size) {
                reject_with(context, "truncated_ico_bitmap", "ICO bitmap pixel data is incomplete");
                return 0;
            }
            last_width = expected_width;
            last_height = expected_height;
        } else {
            reject_with(context, "unsupported_ico_image", "ICO entry is neither PNG nor BMP DIB");
            return 0;
        }
        ++image_count;
    }

    if (image_count == 0) {
        reject_with(context, "invalid_ico_directory", "ICO contains no images");
        return 0;
    }
    context->verdict->width = last_width;
    context->verdict->height = last_height;
    return 1;
}

static size_t tiff_type_size(uint16_t type) {
    switch (type) {
        case 1: case 2: case 6: case 7: return 1;
        case 3: case 8: return 2;
        case 4: case 9: case 11: case 13: return 4;
        case 5: case 10: case 12: return 8;
        default: return 0;
    }
}

static uint32_t tiff_read_value(const uint8_t *pointer, uint16_t type, int little_endian) {
    if (type == 3 || type == 8) {
        return read_u16_any(pointer, little_endian);
    }
    return read_u32_any(pointer, little_endian);
}

typedef struct tiff_entry {
    uint16_t tag;
    uint16_t type;
    uint32_t count;
    const uint8_t *value;
} tiff_entry;

static int validate_tiff(ug_context *context) {
    const uint8_t *data = context->data;
    size_t length = context->length;
    context->verdict->format = UG_FORMAT_TIFF;

    if (length < 8 || (memcmp(data, "II", 2) != 0 && memcmp(data, "MM", 2) != 0)) {
        reject_with(context, "bad_tiff_signature", "TIFF byte-order signature is missing");
        return 0;
    }
    int little_endian = memcmp(data, "II", 2) == 0;
    if (read_u16_any(data + 2, little_endian) != 42) {
        reject_with(context, "bad_tiff_magic", "TIFF magic 42 is missing");
        return 0;
    }

    uint32_t ifd_offset = read_u32_any(data + 4, little_endian);
    int ifd_pages = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    int saw_dimensions = 0;
    int saw_image_data = 0;

    while (ifd_offset != 0) {
        if (++ifd_pages > 64 || ifd_offset + 2 > length) {
            reject_with(context, "invalid_tiff_ifd", "TIFF IFD chain is invalid");
            return 0;
        }
        uint16_t entry_count = read_u16_any(data + ifd_offset, little_endian);
        size_t entries_start = (size_t) ifd_offset + 2;
        size_t ifd_end = entries_start + (size_t) entry_count * 12U + 4U;
        if (entry_count == 0 || entry_count > 4096 || ifd_end > length) {
            reject_with(context, "invalid_tiff_ifd", "TIFF IFD entry table is out of range");
            return 0;
        }

        tiff_entry *entries = calloc(entry_count, sizeof(*entries));
        if (entries == NULL) {
            reject_with(context, "out_of_memory", "TIFF parser allocation failed");
            return 0;
        }

        for (uint16_t index = 0; index < entry_count; ++index) {
            size_t entry = entries_start + (size_t) index * 12U;
            uint16_t tag = read_u16_any(data + entry, little_endian);
            uint16_t type = read_u16_any(data + entry + 2, little_endian);
            uint32_t count = read_u32_any(data + entry + 4, little_endian);
            size_t type_size = tiff_type_size(type);
            if (type_size == 0) {
                free(entries);
                reject_with(context, "unsupported_tiff_type", "TIFF entry uses an unsupported type");
                return 0;
            }
            uint64_t value_bytes = (uint64_t) type_size * count;
            if (value_bytes > length) {
                free(entries);
                reject_with(context, "truncated_tiff_value", "TIFF value count exceeds file");
                return 0;
            }
            const uint8_t *value_pointer;
            if (value_bytes <= 4) {
                value_pointer = data + entry + 8;
            } else {
                uint32_t value_offset = read_u32_any(data + entry + 8, little_endian);
                if (value_offset < 8 || (uint64_t) value_offset + value_bytes > length) {
                    free(entries);
                    reject_with(context, "truncated_tiff_value", "TIFF offset value is out of range");
                    return 0;
                }
                value_pointer = data + value_offset;
            }
            entries[index].tag = tag;
            entries[index].type = type;
            entries[index].count = count;
            entries[index].value = value_pointer;

            if (tag == 256 && count == 1 && (type == 3 || type == 4)) {
                width = tiff_read_value(value_pointer, type, little_endian);
                saw_dimensions |= 1;
            } else if (tag == 257 && count == 1 && (type == 3 || type == 4)) {
                height = tiff_read_value(value_pointer, type, little_endian);
                saw_dimensions |= 2;
            }
        }

        for (uint16_t index = 0; index < entry_count; ++index) {
            uint16_t offset_tag = entries[index].tag;
            if (offset_tag != 273 && offset_tag != 324) {
                continue;
            }
            uint16_t count_tag = offset_tag == 273 ? 279 : 325;
            const tiff_entry *count_entry = NULL;
            for (uint16_t other = 0; other < entry_count; ++other) {
                if (entries[other].tag == count_tag) {
                    count_entry = &entries[other];
                    break;
                }
            }
            if (count_entry == NULL || count_entry->count != entries[index].count ||
                !(entries[index].type == 3 || entries[index].type == 4) ||
                !(count_entry->type == 3 || count_entry->type == 4)) {
                free(entries);
                reject_with(context, "invalid_tiff_strips", "Strip/tile offset and count tags do not match");
                return 0;
            }
            for (uint32_t item = 0; item < entries[index].count; ++item) {
                size_t offset_size = entries[index].type == 3 ? 2 : 4;
                size_t count_size = count_entry->type == 3 ? 2 : 4;
                uint32_t strip_offset = tiff_read_value(entries[index].value + item * offset_size,
                                                       entries[index].type, little_endian);
                uint32_t strip_count = tiff_read_value(count_entry->value + item * count_size,
                                                      count_entry->type, little_endian);
                if (strip_offset < 8 || strip_count == 0 ||
                    (uint64_t) strip_offset + strip_count > length) {
                    free(entries);
                    reject_with(context, "truncated_tiff_strip", "TIFF strip or tile data is incomplete");
                    return 0;
                }
            }
            saw_image_data = 1;
        }

        if (!(saw_dimensions & 1) || !(saw_dimensions & 2) || !dimensions_valid(width, height)) {
            free(entries);
            reject_with(context, "invalid_tiff_dimensions", "TIFF ImageWidth/Length are missing or invalid");
            return 0;
        }
        if (!saw_image_data) {
            free(entries);
            reject_with(context, "missing_tiff_image_data", "TIFF has no strip or tile offsets");
            return 0;
        }

        ifd_offset = read_u32_any(data + entries_start + (size_t) entry_count * 12U, little_endian);
        free(entries);
    }

    context->verdict->width = width;
    context->verdict->height = height;
    return 1;
}

const char *ug_format_media_type(ug_format format) {
    switch (format) {
        case UG_FORMAT_JPEG: return "image/jpeg";
        case UG_FORMAT_PNG: return "image/png";
        case UG_FORMAT_GIF: return "image/gif";
        case UG_FORMAT_WEBP: return "image/webp";
        case UG_FORMAT_BMP: return "image/bmp";
        case UG_FORMAT_ICO: return "image/x-icon";
        case UG_FORMAT_TIFF: return "image/tiff";
        case UG_FORMAT_UNKNOWN:
        case UG_FORMAT_COUNT:
        default: return "application/octet-stream";
    }
}

const char *ug_format_extension(ug_format format) {
    switch (format) {
        case UG_FORMAT_JPEG: return "jpg";
        case UG_FORMAT_PNG: return "png";
        case UG_FORMAT_GIF: return "gif";
        case UG_FORMAT_WEBP: return "webp";
        case UG_FORMAT_BMP: return "bmp";
        case UG_FORMAT_ICO: return "ico";
        case UG_FORMAT_TIFF: return "tif";
        case UG_FORMAT_UNKNOWN:
        case UG_FORMAT_COUNT:
        default: return "bin";
    }
}

const char *ug_layer_name(ug_layer layer) {
    switch (layer) {
        case UG_LAYER_EDGE: return "edge";
        case UG_LAYER_RELAY: return "relay";
        case UG_LAYER_STORAGE: return "storage";
        default: return "unknown";
    }
}

int ug_classify(const uint8_t *data, size_t length, ug_verdict *verdict) {
    if (verdict == NULL || (data == NULL && length != 0)) {
        return -1;
    }

    memset(verdict, 0, sizeof(*verdict));
    verdict->size = length;
    verdict->decision = UG_DECISION_REJECT;
    verdict->reason_code = "not_classified";
    verdict->reason = "content was not inspected";

    ug_context context = {data, length, verdict};
    int valid = 0;

    if (length == 0) {
        reject_with(&context, "empty_file", "upload payload is empty");
    } else if (detect_dangerous_signature(&context)) {
        /* The dangerous-signature path already recorded the rejection. */
    } else if (has_prefix(data, length, "\xff\xd8\xff")) {
        valid = validate_jpeg(&context);
    } else if (length >= 8 && memcmp(data, "\x89PNG\r\n\x1a\n", 8) == 0) {
        valid = validate_png(&context);
    } else if (has_prefix(data, length, "GIF87a") || has_prefix(data, length, "GIF89a")) {
        valid = validate_gif(&context);
    } else if (length >= 12 && memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WEBP", 4) == 0) {
        valid = validate_webp(&context);
    } else if (has_prefix(data, length, "BM")) {
        valid = validate_bmp(&context);
    } else if (length >= 4 && read_u16_le(data) == 0 &&
               (read_u16_le(data + 2) == 1 || read_u16_le(data + 2) == 2)) {
        valid = validate_ico(&context);
    } else if (length >= 4 && (memcmp(data, "II\x2a\x00", 4) == 0 ||
                               memcmp(data, "MM\x00\x2a", 4) == 0)) {
        valid = validate_tiff(&context);
    } else {
        reject_with(&context, "unknown_content", "no supported image signature or structural container");
    }

    if (valid) {
        verdict->decision = UG_DECISION_ACCEPT;
        verdict->reason_code = "accepted";
        verdict->reason = "canonical content validation passed";
    }
    verdict->media_type = ug_format_media_type(verdict->format);
    verdict->format_name = ug_format_extension(verdict->format);
    return 0;
}
