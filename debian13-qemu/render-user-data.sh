#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
KEY_FILE="${1:?Usage: $(basename "$0") <public-key-file> <output-file>}"
OUTPUT_FILE="${2:?Usage: $(basename "$0") <public-key-file> <output-file>}"
TEMPLATE_FILE="${USER_DATA_TEMPLATE:-$SCRIPT_DIR/user-data}"

python3 - "$TEMPLATE_FILE" "$KEY_FILE" "$OUTPUT_FILE" <<'PY'
import sys
from pathlib import Path

template_path = Path(sys.argv[1])
key_path = Path(sys.argv[2])
output_path = Path(sys.argv[3])
placeholder = "__AGENTFS_SSH_PUBLIC_KEY__"

if template_path.resolve() == output_path.resolve():
    raise SystemExit("refusing to overwrite the tracked user-data template")

template = template_path.read_text(encoding="utf-8")
if template.count(placeholder) != 1:
    raise SystemExit(f"expected exactly one {placeholder} in {template_path}")

public_key = key_path.read_text(encoding="utf-8").strip()
if "\n" in public_key or not public_key.startswith("ssh-ed25519 "):
    raise SystemExit(f"invalid Ed25519 public key in {key_path}")

rendered = template.replace(placeholder, public_key)
output_path.write_text(rendered, encoding="utf-8")
PY
