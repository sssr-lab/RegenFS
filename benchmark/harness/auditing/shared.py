"""Canonical access to unchanged, generic firstparty capture helpers.

These files also serve retained baseline/legacy callers. They stay in their
existing paths. Loading only this explicit set avoids importing the former
goal/session runner or changing global import search paths.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import threading


ROOT = Path(__file__).resolve().parents[1] / "trace"
_LOCK = threading.RLock()
_NAMES = {"capture_common", "auditor_http", "temporary_workspace", "native_policy"}


def _module(name):
    if name not in _NAMES:
        raise ValueError("unknown neutral auditor shared source")
    path = (ROOT / (name + ".py")).resolve(strict=True)
    with _LOCK:
        existing = sys.modules.get(name)
        if existing is not None:
            if not getattr(existing, "__file__", None) or Path(existing.__file__).resolve() != path:
                raise ImportError("conflicting canonical shared auditor helper: " + name)
            return existing
        definition = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(definition)
        sys.modules[name] = module
        try:
            definition.loader.exec_module(module)
        except BaseException:
            del sys.modules[name]
            raise
        return module


_capture = _module("capture_common")
_http = _module("auditor_http")
_temporary = _module("temporary_workspace")
# native_policy itself imports canonical capture_common. The exact shared
# module is already registered above; no path mutation or replacement occurs.
_native = _module("native_policy")

canonical_hash = _capture.canonical_hash
redact = _capture.redact
AUDITOR_RETRY_POLICY = _http.AUDITOR_RETRY_POLICY
http_error_facts = _http.http_error_facts
temporary_profile = _temporary.temporary_profile
native_profile = _native.native
native_policy = _native.resolve


def source_paths():
    return {name: ROOT / (name + ".py") for name in sorted(_NAMES)}
