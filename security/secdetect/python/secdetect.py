"""Python binding for the secdetect secondary-encoding detector.

The binding is a thin ctypes wrapper around the dependency-free C11
component in ``src/secdetect.c``.  Every call uses a private result
structure and the C library has no mutable global state, so the binding
is safe to call concurrently from upload handler threads.

Example::

    from secdetect import detect_file

    verdict = detect_file("/var/uploads/photo.jpg", filename="photo.jpg")
    if verdict["decision"] != "allow":
        raise SecurityError(verdict)

The native shared library is built with ``make`` in the component root
(``build/libsecdetect.so``); override the location with the
``SECDETECT_LIB`` environment variable.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import threading
from typing import Any, Mapping, Optional

__version__ = "1.0.0"

STATUS_OK = 0
STATUS_INVALID_ARG = 1
STATUS_TOO_LARGE = 2
STATUS_DEPTH_LIMIT = 3
STATUS_BUFFER_CAP = 4
STATUS_CORRUPT = 5
STATUS_UNKNOWN = 6
STATUS_IO = 7
STATUS_NOMEM = 8

CLASS_UNKNOWN = 0
CLASS_SINGLE = 1
CLASS_DOUBLE = 2
CLASS_MULTI = 3
CLASS_SPOOF_EXT = 4
CLASS_REJECT = 5

DECISION_ALLOW = 0
DECISION_REJECT = 1
DECISION_ERROR = 2

KIND_NAMES = {
    0: "unknown", 1: "jpeg", 2: "png", 3: "gif", 4: "webp",
    5: "bmp", 6: "tiff", 7: "ico", 8: "avif", 9: "heif", 10: "jxl",
    11: "pnm", 12: "psd", 13: "svg", 14: "pdf", 15: "html",
    16: "xml", 17: "script", 18: "text", 19: "zip", 20: "gzip",
    21: "bzip2", 22: "xz", 23: "elf", 24: "pe", 32: "base64",
    33: "base32", 34: "hex", 35: "percent-encoded", 36: "data-uri",
}

STATUS_NAMES = {
    0: "ok", 1: "invalid_argument", 2: "too_large", 3: "depth_limit",
    4: "buffer_cap", 5: "corrupt_embedded", 6: "unknown_format",
    7: "io_error", 8: "out_of_memory",
}
CLASS_NAMES = {
    0: "unknown", 1: "single", 2: "double", 3: "multi",
    4: "spoof_ext", 5: "reject",
}
DECISION_NAMES = {0: "allow", 1: "reject", 2: "error"}

MAX_LAYERS = 24
MAX_REASONS = 8
MESSAGE_SIZE = 160
EXT_SIZE = 32


class _Options(ctypes.Structure):
    _fields_ = [
        ("max_scan_bytes", ctypes.c_size_t),
        ("max_layer_bytes", ctypes.c_size_t),
        ("max_depth", ctypes.c_uint),
        ("check_extension", ctypes.c_int),
    ]


class _Layer(ctypes.Structure):
    _fields_ = [
        ("presentation", ctypes.c_uint32),
        ("codec", ctypes.c_uint32),
        ("bytes", ctypes.c_uint64),
        ("decoded", ctypes.c_uint64),
        ("truncated", ctypes.c_uint32),
    ]


class _Result(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("cls", ctypes.c_int),
        ("decision", ctypes.c_int),
        ("outer_kind", ctypes.c_int),
        ("inner_kind", ctypes.c_int),
        ("outer_name", ctypes.c_char_p),
        ("inner_name", ctypes.c_char_p),
        ("declared_ext", ctypes.c_char_p),
        ("expected_ext", ctypes.c_char_p),
        ("ext_match", ctypes.c_int),
        ("depth", ctypes.c_uint),
        ("layer_count", ctypes.c_uint),
        ("reason_count", ctypes.c_uint),
        ("reasons", ctypes.c_char_p * MAX_REASONS),
        ("input_bytes", ctypes.c_uint64),
        ("scanned_bytes", ctypes.c_size_t),
        ("peak_buffer_bytes", ctypes.c_size_t),
        ("input_truncated", ctypes.c_int),
        ("declared_ext_buf", ctypes.c_char * EXT_SIZE),
        ("message", ctypes.c_char * MESSAGE_SIZE),
        ("layers", _Layer * MAX_LAYERS),
    ]


def _cstr(value: Optional[bytes]) -> Optional[bytes]:
    return value if value is None or isinstance(value, bytes) else \
        str(value).encode("utf-8")


def _decode_result(r: _Result, status: int) -> dict[str, Any]:
    layers = [
        {
            "index": i,
            "presentation": KIND_NAMES.get(r.layers[i].presentation,
                                            "unknown"),
            "codec": KIND_NAMES.get(r.layers[i].codec, "unknown"),
            "bytes": int(r.layers[i].bytes),
            "decoded": int(r.layers[i].decoded),
            "truncated": bool(r.layers[i].truncated),
        }
        for i in range(min(r.layer_count, MAX_LAYERS))
    ]
    reasons = [
        ctypes.string_at(r.reasons[i]).decode("utf-8", "replace")
        for i in range(min(r.reason_count, MAX_REASONS))
        if r.reasons[i] is not None
    ]
    declared = r.declared_ext.decode("utf-8", "replace") \
        if r.declared_ext else ""
    expected = r.expected_ext.decode("utf-8", "replace") \
        if r.expected_ext else None
    return {
        "status": int(r.status),
        "status_name": STATUS_NAMES.get(int(r.status), "error"),
        "class": int(r.cls),
        "class_name": CLASS_NAMES.get(int(r.cls), "unknown"),
        "decision": int(r.decision),
        "decision_name": DECISION_NAMES.get(int(r.decision), "unknown"),
        "outer": KIND_NAMES.get(int(r.outer_kind), "unknown"),
        "inner": KIND_NAMES.get(int(r.inner_kind), "unknown"),
        "outer_name": r.outer_name.decode("utf-8", "replace")
        if r.outer_name else None,
        "inner_name": r.inner_name.decode("utf-8", "replace")
        if r.inner_name else None,
        "declared_ext": declared,
        "expected_ext": expected,
        "ext_match": int(r.ext_match),
        "depth": int(r.depth),
        "layers": layers,
        "reasons": reasons,
        "input_bytes": int(r.input_bytes),
        "scanned_bytes": int(r.scanned_bytes),
        "peak_buffer_bytes": int(r.peak_buffer_bytes),
        "input_truncated": bool(r.input_truncated),
        "message": r.message.decode("utf-8", "replace"),
        "call_status": int(status),
    }


def find_library_path() -> str:
    env = os.environ.get("SECDETECT_LIB")
    if env and os.path.exists(env):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(here, "..", "build", "libsecdetect.so"),
        os.path.join(here, "..", "build", "libsecdetect.dylib"),
        os.path.join(here, "..", "build", "secdetect.dll"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return os.path.abspath(path)
    found = ctypes.util.find_library("secdetect")
    if found:
        return found
    raise FileNotFoundError(
        "libsecdetect not found; run `make` in security/secdetect or set "
        "SECDETECT_LIB")


class SecDetect:
    """Thread-safe handle around the native detector (stateless in C)."""

    def __init__(self, library_path: Optional[str] = None):
        path = library_path or find_library_path()
        self._lib = ctypes.CDLL(path)
        self._lib.secdetect_options_default.argtypes = [
            ctypes.POINTER(_Options)]
        self._lib.secdetect_options_default.restype = None
        self._lib.secdetect_detect_buffer.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
            ctypes.POINTER(_Options), ctypes.POINTER(_Result)]
        self._lib.secdetect_detect_buffer.restype = ctypes.c_int
        self._lib.secdetect_detect_file.argtypes = [
            ctypes.c_char_p, ctypes.POINTER(_Options),
            ctypes.POINTER(_Result)]
        self._lib.secdetect_detect_file.restype = ctypes.c_int
        self._lib.secdetect_detect_file_named.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(_Options),
            ctypes.POINTER(_Result)]
        self._lib.secdetect_detect_file_named.restype = ctypes.c_int

    def _options(self, kwargs: Mapping[str, Any]) -> _Options:
        opt = _Options()
        self._lib.secdetect_options_default(ctypes.byref(opt))
        if kwargs.get("max_scan_bytes") is not None:
            opt.max_scan_bytes = int(kwargs["max_scan_bytes"])
        if kwargs.get("max_layer_bytes") is not None:
            opt.max_layer_bytes = int(kwargs["max_layer_bytes"])
        if kwargs.get("max_depth") is not None:
            opt.max_depth = int(kwargs["max_depth"])
        if "check_extension" in kwargs:
            opt.check_extension = 1 if kwargs["check_extension"] else 0
        return opt

    def detect_bytes(self, data: bytes,
                     filename: Optional[str] = None,
                     **options: Any) -> dict[str, Any]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw = bytes(data)
        opt = self._options(options)
        result = _Result()
        status = self._lib.secdetect_detect_buffer(
            raw, len(raw), _cstr(filename.encode("utf-8")
                                   if filename is not None else None),
            ctypes.byref(opt), ctypes.byref(result))
        return _decode_result(result, status)

    def detect_file(self, path: str,
                     filename: Optional[str] = None,
                     **options: Any) -> dict[str, Any]:
        opt = self._options(options)
        result = _Result()
        if filename is None:
            status = self._lib.secdetect_detect_file(
                os.fsencode(path), ctypes.byref(opt), ctypes.byref(result))
        else:
            status = self._lib.secdetect_detect_file_named(
                os.fsencode(path), os.fsencode(filename),
                ctypes.byref(opt), ctypes.byref(result))
        return _decode_result(result, status)


_default_lock = threading.Lock()
_default: Optional[SecDetect] = None


def default_detector() -> SecDetect:
    global _default
    if _default is None:
        with _default_lock:
            if _default is None:
                _default = SecDetect()
    return _default


def detect_bytes(data: bytes, filename: Optional[str] = None,
                 **options: Any) -> dict[str, Any]:
    """Convenience wrapper around a process-wide shared SecDetect."""
    return default_detector().detect_bytes(data, filename, **options)


def detect_file(path: str, filename: Optional[str] = None,
                **options: Any) -> dict[str, Any]:
    """Convenience wrapper around a process-wide shared SecDetect."""
    return default_detector().detect_file(path, filename, **options)


def is_allowed(verdict: Mapping[str, Any]) -> bool:
    """Upload-gate policy: allow only a clean ALLOW verdict."""
    return verdict.get("decision_name") == "allow" and \
        verdict.get("status_name") == "ok"
