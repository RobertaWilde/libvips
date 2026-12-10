# secdetect — secondary encoding detection for upload gates

`secdetect` is a small, dependency-free C11 component that looks **past the
outermost representation** of an uploaded file.  A naive upload detector
checks only the first bytes (or the extension) and therefore passes a file
whose outer layer is a harmless image while the bytes underneath are a
different format, possibly behind one or more encoding wraps.  `secdetect`
repeatedly recognises and removes encoding layers and reports the true
terminal format together with a structural classification and a
fail-closed gate decision.

It is designed to be called directly by an upload pipeline:

- link the C library (`secdetect.h` / `libsecdetect.a` / `libsecdetect.so`);
- invoke the `secdetect` CLI (`detect` for diagnostics, `gate` for exit-code
  enforcement, JSONL output);
- use the ctypes Python binding (`python/secdetect.py`) from a Python
  upload service;
- copy the integration pattern from `examples/upload_gate.c` (server spool
  path plus the client-supplied filename).

The component is also wired into the libvips meson build
(`meson.build` at the repository root does `subdir('security/secdetect')`),
so `meson test` runs its unit and concurrency suites.

## What it detects

Encoding wrappers that are peeled iteratively (each layer is bounded and
capacity-checked):

- Base64 (RFC 4648 standard and URL-safe alphabets, optional `=` padding,
  embedded whitespace / MIME line wraps, bounded prefixes);
- Base32 (RFC 4648 uppercase alphabet with canonical padding rules);
- Hexadecimal (pairs, whitespace tolerant);
- `data:` URIs (`data:[mediatype][;base64],payload`, including
  percent-encoded payloads).

Terminal formats recognised by magic / structural signatures:

- images: JPEG, PNG, GIF, WebP, BMP, TIFF, ICO, AVIF/ISOBMFF (`ftyp`
  brands), HEIF, JPEG XL (codestream + container), PNM, PSD, SVG;
- other content the gate must not admit as an image: PDF, ZIP, gzip,
  bzip2, xz, ELF, PE/DOS (`MZ`), HTML/XML, scripts (`#!`, `<?php`, `<?=`),
  and generic text.

Extension handling normalises the declared suffix (case-insensitive),
maps it to the expected format, compares it with the detected truth, and
flags double-extension attack names such as `shell.php.jpg` / `x.php.png`
(a script/executable intermediate suffix).

## Classification model

`secdetect_result_t.cls` is one of the four required file classes plus an
explicit reject bucket:

| class | meaning |
| --- | --- |
| `single` | one physical format, no encoding wrap, extension consistent |
| `double` | exactly one encoding wrap peeled |
| `multi` | two or more encoding wraps peeled (deep nesting) |
| `spoof_ext` | no nesting but the declared extension/name contradicts the detected format (or a dangerous double extension) |
| `reject` | corrupt / unrecognisable / capped / unsafe input |

`decision` is the upload-gate policy: `allow` only when the terminal
payload is a recognised image and the (known) declared extension matches
it; `reject` for a definite policy violation (non-image truth, extension
mismatch, dangerous double extension, corrupt/unknown embedded payload);
`error` when the detector could not reach a trustworthy answer because a
hard limit was hit (depth/buffer/IO/OOM) — callers must fail closed.

Every anomaly is also emitted as a stable reason code
(`depth_limit`, `buffer_cap`, `corrupt_embedded`, `unknown_format`,
`double_encoding`, `multi_layer_nesting`, `extension_mismatch`,
`double_extension`, `content_not_image`, `input_truncated`,
`layer_truncated`) and a bounded human-readable `message`.  The JSON
output includes the full layer trace (presentation codec, byte counts,
decoded length, truncation flags).

## Safety limits (hard caps)

All bounds are compile-time constants in `include/secdetect.h` and may be
lowered per call through `secdetect_options_t`; runtime values can never
raise the compiled ceilings.

| limit | default | absolute ceiling | effect |
| --- | --- | --- | --- |
| outer input prefix scanned (`max_scan_bytes`) | 1 MiB | 64 MiB | file inputs read at most this many bytes; a 5 GiB sparse file costs one bounded read |
| bytes retained per decoded layer (`max_layer_bytes`) | 1 MiB | 64 MiB | decoders stop at the cap and report truncation |
| encoding wraps (`max_depth`) | 16 | 256 | traversal stops with `SECDETECT_E_DEPTH` / `depth_limit` |
| trace entries (`SECDETECT_MAX_LAYERS`) | 24 | — | guards the fixed result arrays |
| reasons (`SECDETECT_MAX_REASONS`) | 8 | — | bounded reason array |

Additional robustness properties:

- the traversal is **iterative**, never recursive, so pathological nesting
  cannot overflow the stack;
- every decoder writes only into capacity-checked buffers with overflow-safe
  length arithmetic;
- wrapper recognition works on a leading encoded *span*, so an encoded
  prefix followed by trailing bytes or a sparse zero hole is still handled;
- ambiguous Base32/Base64/Hex alphabets are resolved by decoding candidates
  and preferring the one whose output is a recognisable next layer;
- the core has no mutable global state (only `const` tables); every call
  owns its result and working buffers, so concurrent upload threads are
  race-free.

The component is a *format/encoding gate*, not an image decoder: once the
true format is identified and allowed, the pipeline still hands the bytes
to libvips (or another decoder) for full structural validation.  Magic
prefixes are intentionally checked from a bounded prefix, matching the
trust level of the existing sniff path.

## Building and testing

The component is standalone C11 + libc (pthread only for the stress
binary).  From `security/secdetect/`:

```sh
make all            # static + shared libs, CLI, unit, threads, benchmark, example
make check          # unit tests + thread stress + Python e2e + libvips SLA bench (if build-vips exists)
make unit           # 24,209 assertions (four classes, adversarial, caps, 4 GiB sparse files, 4000-case fuzz sweep)
make threads        # 12 threads x 200 iterations x 9 fixtures + concurrent file/gate calls
make e2e            # generates 41 deterministic fixtures and drives the CLI + ctypes binding + 16 Python threads
make asan           # unit + threads under AddressSanitizer + UndefinedBehaviorSanitizer
make tsan           # unit + threads under ThreadSanitizer (race evidence)
make bench          # diagnostic lean microbenchmark vs an outer-only probe
make bench-vips     # authoritative <=1.15x comparison vs real vips_foreign_find_load_buffer
```

The Python end-to-end suite needs only the standard library plus the built
`build/libsecdetect.so`; it creates sparse multi-gigabyte fixtures
in `.fixtures/` (instant, no disk blocks) and removes/recreates that
directory.

### Authoritative overhead benchmark against libvips

The repository already contains the “existing implementation” the upload
flow uses: `vips_foreign_find_load_buffer()` in
`libvips/foreign/foreign.c`, which walks the registered loader classes
and runs outer `is_a_buffer()` magic checks.  Build a minimal libvips once
(the harness environment needed the user-site meson on `PYTHONPATH`):

```sh
cd <repo-root>
PYTHONPATH=$HOME/.local/lib/python3.14/site-packages \
  meson setup build-vips --buildtype=release \
    -Dmodules=disabled -Dintrospection=disabled -Dexamples=false \
    -Dtools=false -Dtests=false -Ddocs=false -Dcplusplus=false -Dman=false -Dpo=false
PYTHONPATH=$HOME/.local/lib/python3.14/site-packages ninja -C build-vips -j$(nproc)
cd security/secdetect && make bench-vips
```

Measured in the delivery environment (Ubuntu 26.04, gcc 15, 16 cores,
minimal libvips with only bundled/built-in loaders; 13 real/generated
samples x 20,000 iterations, median of per-sample ratios):

```
vips_foreign_find_load_buffer:  6.3 - 18.4 µs/call
secdetect_detect_buffer:         15.3 - 34.5 ns/call
BENCH_VIPS_JSON {"median_ratio":0.0018,"worst_ratio":0.0028}
VERIFY OK: median ratio 0.0018 <= 1.15
```

The common single-layer path of `secdetect` is itself ~16 ns/call and
reads only the magic prefix (cost independent of file size for raw
formats).  The separate `make bench` microbenchmark compares the full API
against a 3-instruction outer probe (~2 ns) and is intentionally labelled
diagnostic: that yardstick excludes the orchestration the real production
detector performs (GObject loader-map walk, per-loader probes, error
buffer handling), which is why `bench_libvips` is the SLA gate.

Validation recorded for this delivery:

- `secdetect_test`: **24,209 checks, 0 failures** (normal and ASan+UBSan);
- `e2e_check.py`: **340 checks, 0 failures** over 41 fixtures;
- `thread_stress`: **0 failures** under normal build and under
  ThreadSanitizer (`libtsan` confirmed, `halt_on_error=1`);
- ASan+UBSan run clean (including leak detection);
- strict clang/gcc `-Wall -Wextra -Wshadow -Wformat=2
  -Wstrict-prototypes -Wmissing-prototypes -Wpedantic -Werror` builds of
  every component translation unit;
- `meson test -C build-vips secdetect` → `secdetect-unit` and
  `secdetect-threads` OK.

## CLI contract

```sh
secdetect detect [--json] [--max-depth N] [--max-scan-bytes SIZE]
                 [--max-layer-bytes SIZE] [--ignore-extension]
                 [--filename NAME] <file>...
secdetect gate   [--json] [options] <file|->
secdetect version
```

`SIZE` accepts `12`, `4k`, `2m`, `1g`.  `--opt=value` and
`--opt value` forms are both accepted.  For `gate`:

- exit `0` — `decision=allow`;
- exit `1` — `decision=reject` (classification/policy);
- exit `2` — detector error / unverifiable limit (`decision=error`,
  fail closed);
- exit `3` — usage error.

`detect` prints details for one or more files and exits `2` only when a
detector status error occurred.  With `--json` each input emits one JSON
object (JSONL).  `-` reads stdin bounded by the scan cap; `--filename`
supplies the declared name used for extension checks.

## C API quick start

```c
#include "secdetect.h"

secdetect_options_t opt;
secdetect_result_t r;
secdetect_options_default(&opt);
/* upload spool path on disk; client-supplied name for the extension claim */
secdetect_status_t st =
    secdetect_detect_file_named("/var/spool/up/abc123.tmp",
                                client_filename, &opt, &r);
if (st != SECDETECT_OK || r.decision == SECDETECT_DECISION_ERROR) {
    /* fail closed: reject / quarantine / 5xx */
} else if (r.decision == SECDETECT_DECISION_ALLOW) {
    /* hand the (already truth-classified) bytes to libvips */
} else {
    /* reject and log r.class / r.inner_name / r.reasons / r.message */
}
```

For in-memory upload buffers use `secdetect_detect_buffer(data, size,
filename, &opt, &r)`; the call never retains or writes through `data`.
`secdetect_gate_buffer()` is a convenience that returns the same
0/1/2/3 gate code and serialises a compact JSON object.

Python:

```python
from secdetect import detect_file, is_allowed
verdict = detect_file("/var/spool/up/abc123.tmp", filename="photo.jpg")
if not is_allowed(verdict):
    raise SecurityReject(verdict["class_name"], verdict["reasons"])
```

## Layout

```
security/secdetect/
├── include/secdetect.h          # public C11 API + stable enums/limits
├── src/secdetect.c             # bounded decoder chain, magic DB, policy
├── src/secdetect_cli.c         # detect/gate CLI + JSON
├── python/secdetect.py         # ctypes binding (thread-safe handle)
├── examples/upload_gate.c      # upload-pipeline integration example
├── tests/secdetect_test.c      # 24k-check unit/contract/fuzz suite
├── tests/thread_stress.c       # pthreads race/result stress
├── tests/bench_secdetect.c     # diagnostic microbenchmark
├── tests/outer_baseline.c/.h  # lean outer-only baseline model
├── tests/bench_libvips.c       # authoritative vs real libvips finder
├── tests/bench_vs_libvips.sh   # build/run the libvips benchmark
├── tests/e2e_check.py         # fixtures + CLI + binding + Python threads
├── Makefile                    # standalone build/test/sanitizer/bench
└── meson.build                 # wired into the libvips meson build
```
