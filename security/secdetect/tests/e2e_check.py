#!/usr/bin/env python3
"""End-to-end checks for the secdetect component.

Generates deterministic fixtures covering the four required file classes
(single / double / multi / spoofed extension) plus the adversarial
cases (super-long nesting, corrupt embedded payload, multi-gigabyte
sparse file), drives the `secdetect` CLI as the upload pipeline would,
and exercises the ctypes Python binding including a threaded race
smoke.  Exits non-zero on any mismatch.

Usage: python3 tests/e2e_check.py [--bin-dir build]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import threading
import zlib

COMPONENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.abspath(os.path.join(COMPONENT_DIR, "..", ".."))
FIXTURE_DIR = os.path.join(COMPONENT_DIR, ".fixtures")

failures: list[str] = []
checks = 0


def check(cond: bool, message: str) -> None:
    global checks
    checks += 1
    if not cond:
        failures.append(message)
        print(f"  FAIL: {message}")


def write_fixture(name: str, data: bytes) -> str:
    path = os.path.join(FIXTURE_DIR, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def make_png_1x1() -> bytes:
    """A structurally valid minimal 1x1 RGB PNG (zlib + CRC chunks)."""
    def chunk(tag: bytes, payload: bytes) -> bytes:
        raw = tag + payload
        return struct.pack(">I", len(payload)) + raw + \
            struct.pack(">I", zlib.crc32(raw) & 0xFFFFFFFF)

    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)  # 8-bit RGB
    scanline = b"\x00\xff\x00\x00"  # filter 0 + red pixel
    idat = zlib.compress(scanline, 9)
    return signature + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + \
        chunk(b"IEND", b"")


PNG_SIG = bytes.fromhex("89504e470d0a1a0a")
JPEG_MAGIC = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
GIF_MAGIC = b"GIF89a\x01\x00\x01\x00\x80\x00\x00"
WEBP_MAGIC = b"RIFF\x1a\x00\x00\x00WEBPVP8 "
BMP_MAGIC = b"BM:\x00\x00\x00\x00\x00"
TIFF_MAGIC = b"II\x2a\x00\x08\x00\x00\x00"
ICO_MAGIC = b"\x00\x00\x01\x00\x01\x00"
AVIF_MAGIC = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00"
ELF_MAGIC = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16
PHP_BYTES = b"<?php echo 'secret'; ?>\n"
SVG_BYTES = (b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg">'
             b'<rect width="1" height="1"/></svg>')


def b64(data: bytes) -> bytes:
    return base64.b64encode(data)


def b32(data: bytes) -> bytes:
    return base64.b32encode(data)


def chain_b64(core: bytes, depth: int) -> bytes:
    cur = core
    for _ in range(depth):
        cur = b64(cur)
    return cur


def build_fixtures() -> dict[str, str]:
    if os.path.exists(FIXTURE_DIR):
        shutil.rmtree(FIXTURE_DIR)
    os.makedirs(FIXTURE_DIR, exist_ok=True)

    png = make_png_1x1()
    paths: dict[str, str] = {}

    def add(name: str, data: bytes) -> str:
        paths[name] = write_fixture(name, data)
        return paths[name]

    # --- single layer (class 1) ---
    add("single.png", png)
    add("single.jpg", JPEG_MAGIC + b"\x00" * 32 + b"\xff\xd9")
    add("single.gif", GIF_MAGIC + b"\x00" * 20 + b";")
    add("single.webp", WEBP_MAGIC + b"\x00" * 32)
    add("single.bmp", BMP_MAGIC + b"\x00" * 40)
    add("single.tiff", TIFF_MAGIC + b"\x00" * 32)
    add("single.ico", ICO_MAGIC + b"\x00" * 32)
    add("single.avif", AVIF_MAGIC + b"\x00" * 32)
    add("single.svg", SVG_BYTES)
    add("single.pdf", b"%PDF-1.4\n%fake\n%%EOF\n")
    add("single_elf.elf", ELF_MAGIC)
    add("single_php.php", PHP_BYTES)

    # Real repository images exercise the actual magic database.
    for repo_name, fixture_name in [
        ("doc/images/owl.jpg", "real_owl.jpg"),
        ("doc/images/Combine.png", "real_combine.png"),
        ("doc/images/tn_owl.jpg", "real_tn_owl.jpg"),
    ]:
        src = os.path.join(REPO_ROOT, repo_name)
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(FIXTURE_DIR, fixture_name))
            paths[fixture_name] = os.path.join(FIXTURE_DIR, fixture_name)

    # --- spoofed extension (class 4) ---
    add("spoof_png_as.jpg", png)
    add("spoof_jpg_as.png", JPEG_MAGIC + b"\xff\xd9")
    add("spoof_elf_as_png.png", ELF_MAGIC)
    add("shell.php.jpg", JPEG_MAGIC + b"\xff\xd9")
    add("x.php.png", png)

    # --- double layer (class 2) ---
    add("double_b64_png.png", b64(png))
    add("double_b64_png_as_jpg.jpg", b64(png))
    add("double_b64_elf.png", b64(ELF_MAGIC))
    add("double_hex_jpg.jpg", binascii.hexlify(JPEG_MAGIC + b"\xff\xd9"))
    add("double_b32_gif.gif", b32(GIF_MAGIC))
    add("double_datauri.png", b"data:image/png;base64," + b64(png))
    wrapped = b"\n".join(b64(png)[i:i + 16]
                         for i in range(0, len(b64(png)), 16))
    add("double_mime_wrapped.png", wrapped + b"\n")
    urlsafe = b64(png).replace(b"+", b"-").replace(b"/", b"_")
    add("double_urlsafe.png", urlsafe)

    # --- multi layer (class 3) ---
    add("multi_b64x2.png", chain_b64(png, 2))
    add("multi_b64x3.jpg", chain_b64(JPEG_MAGIC + b"\xff\xd9", 3))
    add("multi_b64x5.gif", chain_b64(GIF_MAGIC, 5))
    add("multi_deep24.png", chain_b64(PNG_SIG, 24))
    add("multi_deep10_cap4.png", chain_b64(png, 10))

    # --- corruption / malformed / empty / random ---
    garbage = bytes((i * 37 + 11) & 0xFF for i in range(64))
    add("corrupt_garbage.png", b64(garbage))
    add("malformed_junk.png", b"!!!!!!!!!!not-base64!!!")
    add("empty.png", b"")
    add("random.bin", bytes((i * 131 + 7) & 0xFF for i in range(4096)))
    add("truncated_chain.bin", chain_b64(png, 5)[:37])

    # --- oversized files (sparse: instant, bounded reads) ---
    huge_jpg = os.path.join(FIXTURE_DIR, "huge_5g.jpg")
    with open(huge_jpg, "wb") as fh:
        fh.write(JPEG_MAGIC + b"\x00" * 256)
        fh.truncate(5 * 1024 ** 3)
    paths["huge_5g.jpg"] = huge_jpg

    huge_double = os.path.join(FIXTURE_DIR, "huge_5g_double.png")
    with open(huge_double, "wb") as fh:
        fh.write(b64(png) + b"\n" + b"Z" * 4096)
        fh.truncate(5 * 1024 ** 3)
    paths["huge_5g_double.png"] = huge_double

    # A few-megabyte genuinely encoded layer exercises decoder throughput
    # and the per-layer hard cap path without relying on sparseness.
    big_payload = PNG_SIG + bytes((i * 17) & 0xFF for i in range(2 * 1024 * 1024))
    add("big_encoded_2mb.png", b64(big_payload))

    return paths


def run_cli(binary: str, args: list[str], timeout: int = 60):
    proc = subprocess.run([binary] + args, capture_output=True,
                          timeout=timeout)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), \
        proc.stderr.decode("utf-8", "replace")


def json_detect(binary: str, path: str, extra: list[str] | None = None,
                timeout: int = 60):
    args = ["detect", "--json"] + (extra or []) + [path]
    rc, out, err = run_cli(binary, args, timeout=timeout)
    try:
        return rc, json.loads(out.splitlines()[-1]), err
    except json.JSONDecodeError:
        return rc, None, err + "\nSTDOUT:" + out[:500]


def json_gate(binary: str, path: str, extra: list[str] | None = None):
    args = ["gate", "--json"] + (extra or []) + [path]
    return run_cli(binary, args)


def expect_case(binary: str, fixture: str, path: str,
                cls: str, decision: str, inner: str,
                depth: int | None = None, ext_match: int | None = None,
                reasons: list[str] | None = None, gate_rc: int | None = None,
                status: str = "ok", extra: list[str] | None = None):
    rc, obj, err = json_detect(binary, path, extra)
    label = f"{fixture}"
    check(obj is not None, f"{label}: CLI JSON parse failed: {err[:200]}")
    if obj is None:
        return
    check(obj["class"] == cls,
          f"{label}: class {obj['class']} != {cls} (reasons={obj['reasons']})")
    check(obj["decision"] == decision,
          f"{label}: decision {obj['decision']} != {decision}")
    check(obj["inner"] == inner,
          f"{label}: inner {obj['inner']} != {inner}")
    check(obj["status"] == status,
          f"{label}: status {obj['status']} != {status}")
    if depth is not None:
        check(obj["depth"] == depth,
              f"{label}: depth {obj['depth']} != {depth}")
    if ext_match is not None:
        check(obj["ext_match"] == ext_match,
              f"{label}: ext_match {obj['ext_match']} != {ext_match}")
    for reason in reasons or []:
        check(reason in obj["reasons"],
              f"{label}: reason {reason!r} missing from {obj['reasons']}")

    grc, gout, gerr = json_gate(binary, path, extra)
    try:
        gobj = json.loads(gout.splitlines()[-1])
    except json.JSONDecodeError:
        gobj = None
        check(False, f"{label}: gate JSON parse failed: {gerr[:200]}")
    expected_rc = gate_rc if gate_rc is not None else \
        (0 if decision == "allow" else 1 if decision == "reject" else 2)
    check(grc == expected_rc,
          f"{label}: gate rc {grc} != {expected_rc} (stderr={gerr[:120]})")
    if gobj is not None:
        check(gobj["decision"] == decision,
              f"{label}: gate decision {gobj['decision']} != {decision}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", default=os.path.join(COMPONENT_DIR, "build"))
    args = parser.parse_args()
    bin_dir = os.path.abspath(args.bin_dir)
    cli = os.path.join(bin_dir, "secdetect")
    lib = os.path.join(bin_dir, "libsecdetect.so")
    check(os.path.exists(cli), f"CLI missing: {cli} (run make)")
    check(os.path.exists(lib), f"shared library missing: {lib} (run make)")
    if failures:
        print("e2e: binaries missing; aborting")
        return 2

    rc, out, err = run_cli(cli, ["version"])
    check(rc == 0 and "secdetect 1.0.0" in out, f"version output: {out!r} {err!r}")
    rc, _, _ = run_cli(cli, ["--help"])
    check(rc == 0, "help exits 0")

    paths = build_fixtures()
    print(f"e2e: {len(paths)} fixtures in {FIXTURE_DIR}")

    # ---- four required classes + policy -----------------------------
    expect_case(cli, "single.png", paths["single.png"],
                "single", "allow", "png", depth=0, ext_match=1)
    expect_case(cli, "single.jpg", paths["single.jpg"],
                "single", "allow", "jpeg", ext_match=1)
    expect_case(cli, "single.gif", paths["single.gif"],
                "single", "allow", "gif", ext_match=1)
    expect_case(cli, "single.webp", paths["single.webp"],
                "single", "allow", "webp", ext_match=1)
    expect_case(cli, "single.bmp", paths["single.bmp"],
                "single", "allow", "bmp", ext_match=1)
    expect_case(cli, "single.tiff", paths["single.tiff"],
                "single", "allow", "tiff", ext_match=1)
    expect_case(cli, "single.ico", paths["single.ico"],
                "single", "allow", "ico", ext_match=1)
    expect_case(cli, "single.avif", paths["single.avif"],
                "single", "allow", "avif", ext_match=1)
    expect_case(cli, "single.svg", paths["single.svg"],
                "single", "allow", "svg", ext_match=1)
    expect_case(cli, "single.pdf", paths["single.pdf"],
                "single", "reject", "pdf", ext_match=1,
                reasons=["content_not_image"], gate_rc=1)
    expect_case(cli, "single_elf.elf", paths["single_elf.elf"],
                "single", "reject", "elf", ext_match=1,
                reasons=["content_not_image"])
    expect_case(cli, "single_php.php", paths["single_php.php"],
                "single", "reject", "script", ext_match=1,
                reasons=["content_not_image"])
    if "real_owl.jpg" in paths:
        expect_case(cli, "real_owl.jpg", paths["real_owl.jpg"],
                    "single", "allow", "jpeg", ext_match=1)
    if "real_combine.png" in paths:
        expect_case(cli, "real_combine.png", paths["real_combine.png"],
                    "single", "allow", "png", ext_match=1)

    expect_case(cli, "spoof_png_as.jpg", paths["spoof_png_as.jpg"],
                "spoof_ext", "reject", "png", ext_match=0,
                reasons=["extension_mismatch"])
    expect_case(cli, "spoof_jpg_as.png", paths["spoof_jpg_as.png"],
                "spoof_ext", "reject", "jpeg", ext_match=0,
                reasons=["extension_mismatch"])
    expect_case(cli, "spoof_elf_as_png.png", paths["spoof_elf_as_png.png"],
                "spoof_ext", "reject", "elf", ext_match=0,
                reasons=["extension_mismatch", "content_not_image"])
    expect_case(cli, "shell.php.jpg", paths["shell.php.jpg"],
                "spoof_ext", "reject", "jpeg", ext_match=1,
                reasons=["double_extension", "extension_mismatch"])
    expect_case(cli, "x.php.png", paths["x.php.png"],
                "spoof_ext", "reject", "png", ext_match=1,
                reasons=["double_extension", "extension_mismatch"])

    expect_case(cli, "double_b64_png.png", paths["double_b64_png.png"],
                "double", "allow", "png", depth=1, ext_match=1,
                reasons=["double_encoding"])
    expect_case(cli, "double_b64_png_as_jpg.jpg",
                paths["double_b64_png_as_jpg.jpg"],
                "double", "reject", "png", depth=1, ext_match=0,
                reasons=["double_encoding", "extension_mismatch"])
    expect_case(cli, "double_b64_elf.png", paths["double_b64_elf.png"],
                "double", "reject", "elf", depth=1, ext_match=0,
                reasons=["double_encoding", "content_not_image"])
    expect_case(cli, "double_hex_jpg.jpg", paths["double_hex_jpg.jpg"],
                "double", "allow", "jpeg", depth=1, ext_match=1)
    rc, obj, _ = json_detect(cli, paths["double_hex_jpg.jpg"])
    check(obj is not None and obj["outer"] == "hex", "hex outer label")
    expect_case(cli, "double_b32_gif.gif", paths["double_b32_gif.gif"],
                "double", "allow", "gif", depth=1, ext_match=1)
    rc, obj, _ = json_detect(cli, paths["double_b32_gif.gif"])
    check(obj is not None and obj["outer"] == "base32", "base32 outer label")
    expect_case(cli, "double_datauri.png", paths["double_datauri.png"],
                "double", "allow", "png", depth=1, ext_match=1)
    rc, obj, _ = json_detect(cli, paths["double_datauri.png"])
    check(obj is not None and obj["outer"] == "data-uri",
          "data-uri outer label")
    expect_case(cli, "double_mime_wrapped.png",
                paths["double_mime_wrapped.png"],
                "double", "allow", "png", depth=1)
    expect_case(cli, "double_urlsafe.png", paths["double_urlsafe.png"],
                "double", "allow", "png", depth=1)

    expect_case(cli, "multi_b64x2.png", paths["multi_b64x2.png"],
                "multi", "allow", "png", depth=2)
    expect_case(cli, "multi_b64x3.jpg", paths["multi_b64x3.jpg"],
                "multi", "allow", "jpeg", depth=3)
    expect_case(cli, "multi_b64x5.gif", paths["multi_b64x5.gif"],
                "multi", "allow", "gif", depth=5)

    # Super-long nesting: default cap 16 -> observable fail-closed reject.
    expect_case(cli, "multi_deep24.png", paths["multi_deep24.png"],
                "reject", "error", "unknown", depth=16,
                reasons=["depth_limit"], gate_rc=2, status="depth_limit")
    # Explicit lower cap via CLI option.
    expect_case(cli, "multi_deep10_cap4.png", paths["multi_deep10_cap4.png"],
                "reject", "error", "unknown", depth=4,
                reasons=["depth_limit"], gate_rc=2, status="depth_limit",
                extra=["--max-depth", "4"])

    # Corruption / malformed / empty / random all reject observably.
    expect_case(cli, "corrupt_garbage.png", paths["corrupt_garbage.png"],
                "reject", "reject", "unknown",
                reasons=["unknown_format"], gate_rc=1)
    expect_case(cli, "malformed_junk.png", paths["malformed_junk.png"],
                "spoof_ext", "reject", "text", ext_match=0, gate_rc=1)
    expect_case(cli, "empty.png", paths["empty.png"],
                "reject", "reject", "unknown",
                reasons=["unknown_format"], gate_rc=1)
    expect_case(cli, "random.bin", paths["random.bin"],
                "reject", "reject", "unknown", ext_match=-1,
                gate_rc=1)
    rc, obj, err = json_detect(cli, paths["truncated_chain.bin"])
    check(obj is not None, f"truncated chain must return JSON: {err[:150]}")
    if obj is not None:
        # A prefix-preserving truncated chain may still reveal the inner
        # magic; the hard requirement is a bounded, crash-free return
        # with an observable verdict and bounded layer trace.
        check(obj["decision"] in ("allow", "reject", "error"),
              f"truncated chain verdict {obj['decision']}")
        check(len(obj.get("layers", [])) <= 24,
              "truncated chain layer bound")

    # Oversized files: bounded scan, correct verdict, hard cap accounting.
    rc, obj, err = json_detect(cli, paths["huge_5g.jpg"])
    check(obj is not None, f"huge jpg JSON: {err[:150]}")
    if obj:
        check(obj["class"] == "single" and obj["decision"] == "allow",
              f"huge jpg verdict {obj['class']}/{obj['decision']}")
        check(obj["input_bytes"] == 5 * 1024 ** 3, "huge jpg input_bytes")
        check(obj["scanned_bytes"] == 1024 ** 2, "huge jpg scanned cap")
        check(obj["peak_buffer_bytes"] <= 1024 ** 2, "huge jpg peak bound")
    grc, gout, _ = json_gate(cli, paths["huge_5g.jpg"])
    check(grc == 0, f"huge jpg gate rc={grc}")

    rc, obj, _ = json_detect(cli, paths["huge_5g_double.png"])
    check(obj is not None and obj["class"] == "double" and
          obj["inner"] == "png" and obj["decision"] == "allow",
          f"huge double verdict: {obj}")
    if obj:
        check(obj["scanned_bytes"] == 1024 ** 2, "huge double scanned cap")
    grc, _, _ = json_gate(cli, paths["huge_5g_double.png"])
    check(grc == 0, f"huge double gate rc={grc}")

    # Multi-megabyte encoded layer must complete promptly (bounded work).
    import time
    t0 = time.monotonic()
    rc, obj, err = json_detect(cli, paths["big_encoded_2mb.png"],
                                timeout=30)
    elapsed = time.monotonic() - t0
    check(obj is not None and obj["inner"] == "png" and
          obj["decision"] == "allow", f"2MB encoded verdict: {err[:150]}")
    check(elapsed < 10.0, f"2MB encoded detection too slow: {elapsed:.2f}s")

    # stdin path with explicit declared name and =-option syntax.
    with open(paths["double_b64_png.png"], "rb") as fh:
        proc = subprocess.run(
            [cli, "gate", "--json", "--filename=stdin.png", "-"],
            stdin=fh, capture_output=True, timeout=30)
    check(proc.returncode == 0, f"stdin gate rc={proc.returncode}")
    try:
        sobj = json.loads(proc.stdout.decode().splitlines()[-1])
        check(sobj["class"] == "double" and sobj["inner"] == "png",
              "stdin double verdict")
    except json.JSONDecodeError:
        check(False, "stdin gate JSON")

    # ---- Python ctypes binding + threaded race smoke -----------------
    sys.path.insert(0, os.path.join(COMPONENT_DIR, "python"))
    try:
        import secdetect as sdpy  # noqa: E402
        detector = sdpy.SecDetect(library_path=lib)
        with open(paths["double_b64_png.png"], "rb") as fh:
            binding_payload = fh.read()
        v = detector.detect_bytes(binding_payload, "binding.png")
        check(v["class_name"] == "double" and v["inner"] == "png" and
              v["decision_name"] == "allow",
              f"ctypes detect_bytes: {v['class_name']}/{v['inner']}")
        v = detector.detect_file(paths["huge_5g.jpg"])
        check(v["decision_name"] == "allow" and
              v["input_bytes"] == 5 * 1024 ** 3 and
              v["scanned_bytes"] == 1024 ** 2,
              f"ctypes detect_file huge: {v['decision_name']}")

        shared_payload = binding_payload
        shared_path = paths["double_b64_png.png"]
        thread_errors: list[str] = []
        barrier = threading.Barrier(16)

        def worker(idx: int) -> None:
            try:
                barrier.wait()
                for _ in range(50):
                    v1 = detector.detect_bytes(shared_payload, "race.png")
                    if not (v1["decision_name"] == "allow" and
                            v1["depth"] == 1):
                        thread_errors.append(f"bytes {idx}: {v1}")
                    v2 = detector.detect_file(shared_path)
                    if not (v2["decision_name"] == "allow" and
                            v2["inner"] == "png"):
                        thread_errors.append(f"file {idx}: {v2}")
            except Exception as exc:  # pragma: no cover
                thread_errors.append(f"thread {idx}: {exc!r}")

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(16)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=60)
        check(not thread_errors,
              f"python threaded binding errors: {thread_errors[:3]}")
        check(all(not th.is_alive() for th in threads),
              "python worker threads finished")
    except Exception as exc:  # pragma: no cover
        check(False, f"ctypes binding setup failed: {exc!r}")

    print(f"e2e: {checks} checks, {len(failures)} failures")
    if failures:
        for item in failures[:20]:
            print("  -", item)
        return 1
    print("e2e: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
