"""Schema-1 capture helpers shared with the genuine OpenClaw replayer."""

from __future__ import annotations

import hashlib
import json
import math
import re


def _json_numbers(value):
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("trace JSON cannot contain nonfinite numbers")
        return int(value) if value.is_integer() else value
    if isinstance(value, dict):
        return {key: _json_numbers(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_numbers(item) for item in value]
    return value


def canonical_json(value):
    """UTF-8 JSON, recursively sorted keys, no whitespace; integral floats -> ints.

    Fingerprinted content is OpenClaw's actual content array (strings/JSON), not
    the console rendering or a rewritten shell output. This is not RFC 8785.
    """
    return json.dumps(_json_numbers(value), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def canonical_hash(value):
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


def result_fingerprint(result, error=None):
    result = result if isinstance(result, dict) else {}
    details = result.get("details") if isinstance(result.get("details"), dict) else {}
    return {
        "status": details.get("status"),
        "exit_code": details.get("exitCode"),
        "content_sha256": canonical_hash(result.get("content")),
        "is_error": bool(result.get("isError") or error),
    }


def validate_exec_arguments(arguments, *, profile=None):
    """Fail closed for the first serial, foreground sandbox exec profile.

    Does not parse or rewrite shell commands. The recorded per-tool drain proof
    is separately required even when shell descendants escape foreground waits.
    """
    if not isinstance(arguments, dict) or not isinstance(arguments.get("command"), str):
        raise ValueError("exec requires the original string command")
    if not arguments["command"]:
        raise ValueError("empty exec command")
    allowed = {"command", "workdir", "env", "timeout", "pty", "background", "yieldMs",
               "host", "security", "ask", "node", "elevated", "title", "awaitResults", "timeoutSeconds"}
    if profile is not None:
        if profile.startswith("foreground-exec-2026.10.3"):
            allowed -= {"timeout", "security"}
            for key in ("background", "elevated", "awaitResults"):
                if key in arguments and type(arguments[key]) is not bool:
                    raise ValueError("native exec " + key + " must be boolean")
        else:
            allowed -= {"title", "awaitResults", "timeoutSeconds"}
    unknown = set(arguments) - allowed
    if unknown:
        raise ValueError(f"unsupported exec argument fields: {sorted(unknown)}")
    if arguments.get("background") not in (None, False) or "yieldMs" in arguments:
        raise ValueError("asynchronous exec arguments are unsupported")
    if arguments.get("host") not in (None, "sandbox") or arguments.get("elevated") not in (None, False):
        raise ValueError("exec must remain in the task sandbox")
    if arguments.get("node") is not None:
        raise ValueError("remote node exec is unsupported")
    if arguments.get("security") is not None or arguments.get("ask") is not None:
        raise ValueError("per-call security/approval overrides are unsupported")
    if "workdir" in arguments and not isinstance(arguments["workdir"], str):
        raise ValueError("exec workdir must be a string")
    if "env" in arguments and (not isinstance(arguments["env"], dict) or
                               any(not isinstance(x, str) for x in arguments["env"].values())):
        raise ValueError("exec env must be an object of strings")
    if "timeout" in arguments and "timeoutSeconds" in arguments:
        raise ValueError("exec cannot mix legacy and native timeout fields")
    if "title" in arguments and (not isinstance(arguments["title"], str) or len(arguments["title"].encode("utf-16-le", errors="surrogatepass")) // 2 > 120):
        raise ValueError("exec title must be a bounded string")
    if "awaitResults" in arguments and arguments["awaitResults"] is not True:
        raise ValueError("exec requires foreground terminal collection")
    if "timeoutSeconds" in arguments and (isinstance(arguments["timeoutSeconds"], bool) or not isinstance(arguments["timeoutSeconds"], (int, float)) or not math.isfinite(arguments["timeoutSeconds"]) or arguments["timeoutSeconds"] <= 0):
        raise ValueError("exec timeoutSeconds must be positive and finite")
    if "timeout" in arguments and (isinstance(arguments["timeout"], bool) or
                                  not isinstance(arguments["timeout"], (int, float)) or
                                  not math.isfinite(arguments["timeout"]) or arguments["timeout"] <= 0):
        raise ValueError("exec timeout must be positive and finite")
    if "pty" in arguments and not isinstance(arguments["pty"], bool):
        raise ValueError("exec pty must be boolean")


SECRET_FIELD = re.compile(r"(?:api.?key|authorization|password|secret|(?:^|_)token(?:$|_))", re.I)


def redact(value, secret_values=()):
    """Return sanitized JSON and changed paths; never hash or write known secrets."""
    changes = []
    secrets = sorted({x for x in secret_values if isinstance(x, str) and x}, key=len, reverse=True)

    def walk(item, path):
        if isinstance(item, dict):
            result = {}
            for key, child in item.items():
                child_path = f"{path}.{key}"
                if key.lower() in ("headers", "cookie", "set-cookie") or SECRET_FIELD.search(key):
                    result[key] = "[REDACTED]"
                    changes.append(child_path)
                else:
                    result[key] = walk(child, child_path)
            return result
        if isinstance(item, list):
            return [walk(child, f"{path}[{i}]") for i, child in enumerate(item)]
        if isinstance(item, str):
            text = item
            for secret in secrets:
                text = text.replace(secret, "[REDACTED]")
            text = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", text)
            text = re.sub(r"\b(?:sk|ds)-[A-Za-z0-9_-]{12,}\b", "[REDACTED]", text)
            if text != item:
                changes.append(path)
            return text
        return item

    return walk(value, "$"), changes
