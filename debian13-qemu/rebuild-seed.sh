#!/usr/bin/env bash
set -euo pipefail

# init renders before any image allocation; this command writes immediately.
render_seed_user_data() {
  if [ ! -f "${HOSTKEY}.pub" ]; then
    echo "Missing VM public key: ${HOSTKEY}.pub. Run ./init.sh first." >&2
    return 1
  fi
  RENDERED_USER_DATA="$(mktemp "${TMPDIR:-/tmp}/agentfs-user-data.XXXXXX")"
  trap 'rm -f "$RENDERED_USER_DATA"' EXIT
  "$SCRIPT_DIR/render-user-data.sh" "${HOSTKEY}.pub" "$RENDERED_USER_DATA"
}

write_seed_image() {
  cloud-localds "$SEED_IMAGE" "$RENDERED_USER_DATA" "$SCRIPT_DIR/meta-data"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
  cd "$VM_DIR"
  . ./vm-env.sh
  HOSTKEY="${HOSTKEY:-ssh/debian13-host-ed25519}"
  render_seed_user_data
  write_seed_image
  echo "Rebuilt $SEED_IMAGE"
fi
