#ifndef SECDETECT_OUTER_BASELINE_H
#define SECDETECT_OUTER_BASELINE_H

#include <stddef.h>
#include <stdint.h>

#include "secdetect.h"

/* Faithful model of the pre-existing outer-only upload gate
 * (outer magic signatures plus filename suffix fallback).  Defined in
 * outer_baseline.c and linked into bench_secdetect. */
secdetect_kind_t outer_existing_detect(const uint8_t *data, size_t len,
    const char *filename);

#endif
