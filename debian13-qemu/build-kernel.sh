#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

APP_DIR="${APP_DIR:-${VM_DIR:-$SCRIPT_DIR}}"
cd "$APP_DIR"
. "$SCRIPT_DIR/vm-env.sh"
load_port
SRC_DIR="${SRC_DIR:-$PROJECT_DIR/linux-6.12}"
JOBS="${JOBS:-$(nproc)}"
CONFIG_FILE="$PROJECT_DIR/configs/agentsfs/linux/6.12.90-qemu.config"
HOSTKEY="${HOSTKEY:-$APP_DIR/ssh/debian13-host-ed25519}"
SSH_KNOWN_HOSTS="$APP_DIR/ssh/known_hosts"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--build-only] [--install-only KREL] [--no-clean-stage]

Default flow:
  1. copy the versioned QEMU config into SRC_DIR/.config
  2. build bzImage and modules from SRC_DIR
  3. stage modules and copy kernel metadata to APP_DIR/kernel/build-<kernelrelease>
  4. install modules into the guest and generate an initrd
  5. update APP_DIR/kernel/latest-build

The first boot can use the built-in direct-kernel path. Once an initrd has
been generated, start.sh uses it automatically.

Environment overrides:
  SRC_DIR=$SRC_DIR
  APP_DIR=$APP_DIR
  JOBS=$JOBS
  GUEST_PORT=$GUEST_PORT
EOF
}

build_only=0
install_only=""
clean_stage=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    --build-only) build_only=1; shift ;;
    --install-only) install_only="${2:?missing KREL}"; shift 2 ;;
    --no-clean-stage) clean_stage=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

ssh_guest() {
  ssh -i "$HOSTKEY" -p "$GUEST_PORT" \
    -o UserKnownHostsFile="$SSH_KNOWN_HOSTS" \
    -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
    "$GUEST_USER@127.0.0.1" "$@"
}

scp_to_guest() {
  scp -i "$HOSTKEY" -P "$GUEST_PORT" \
    -o UserKnownHostsFile="$SSH_KNOWN_HOSTS" \
    -o StrictHostKeyChecking=accept-new -o BatchMode=yes "$@"
}

ensure_guest() {
  if ssh_guest true >/dev/null 2>&1; then
    return 0
  fi

  echo "Guest SSH is not ready; starting VM..."
  (cd "$APP_DIR" && ./start.sh >/dev/null)
  # start.sh may allocate a different port than the one loaded above.
  load_port
  for _ in $(seq 1 36); do
    if ssh_guest true >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
  done

  echo "Guest SSH did not become ready on 127.0.0.1:$GUEST_PORT" >&2
  exit 1
}

make_archive() {
  local krel="$1"
  local stage="$APP_DIR/kernel/stage-$krel"
  local archive="$APP_DIR/kernel/modules-$krel.tar.zst"

  tar -C "$stage" --zstd -cf "$archive" "lib/modules/$krel"
  printf '%s\n' "$archive"
}

install_to_guest() {
  local krel="$1"
  local out="$APP_DIR/kernel/build-$krel"
  local stage="$APP_DIR/kernel/stage-$krel"

  test -d "$stage/lib/modules/$krel"
  test -f "$out/vmlinuz-$krel"
  test -f "$out/config-$krel"
  test -f "$out/System.map-$krel"

  ensure_guest

  local archive
  archive="$(make_archive "$krel")"
  local archive_base
  archive_base="$(basename "$archive")"

  echo "Installing kernel $krel and modules into guest..."
  scp_to_guest "$archive" \
    "$out/vmlinuz-$krel" "$out/System.map-$krel" "$out/config-$krel" \
    "$GUEST_USER@127.0.0.1:/tmp/"

  ssh_guest "set -euo pipefail
    if ! test -x /usr/sbin/update-initramfs; then
      sudo apt-get update
      sudo apt-get install -y initramfs-tools
    fi
    sudo rm -rf '/lib/modules/$krel'
    sudo tar --zstd -C / -xf '/tmp/$archive_base'
    sudo cp '/tmp/vmlinuz-$krel' '/boot/vmlinuz-$krel'
    sudo cp '/tmp/System.map-$krel' '/boot/System.map-$krel'
    sudo cp '/tmp/config-$krel' '/boot/config-$krel'
    sudo depmod -a '$krel'
    if [ -e '/boot/initrd.img-$krel' ]; then
      sudo update-initramfs -u -k '$krel'
    else
      sudo update-initramfs -c -k '$krel'
    fi
    ls -lh '/boot/vmlinuz-$krel' '/boot/initrd.img-$krel' '/boot/config-$krel'
  "

  scp_to_guest "$GUEST_USER@127.0.0.1:/boot/initrd.img-$krel" \
    "$out/initrd.img-$krel"
  (
    cd "$out"
    sha256sum "vmlinuz-$krel" "initrd.img-$krel" \
      "config-$krel" "System.map-$krel" > SHA256SUMS
  )
  ln -sfn "build-$krel" "$APP_DIR/kernel/latest-build"
  echo "Build ready: $out"
}

if [ -n "$install_only" ]; then
  install_to_guest "$install_only"
  exit 0
fi

test -d "$SRC_DIR"
test -f "$CONFIG_FILE"
# A git checkout would otherwise get a "+" release suffix; an explicit value is kept.
export LOCALVERSION="${LOCALVERSION-}"
mkdir -p "$APP_DIR/kernel/build-logs"
cd "$SRC_DIR"

cp "$CONFIG_FILE" .config
make olddefconfig

for required in \
  CONFIG_OVERLAY_FS=y \
  CONFIG_NET_9P=y \
  CONFIG_NET_9P_FD=y \
  CONFIG_NET_9P_VIRTIO=y \
  CONFIG_9P_FS=y \
  CONFIG_ISO9660_FS=y \
  CONFIG_VFAT_FS=y \
  CONFIG_NLS_CODEPAGE_437=y \
  CONFIG_NLS_ASCII=y \
  CONFIG_VIRTIO_BLK=y \
  CONFIG_VIRTIO_NET=y; do
  if ! grep -qx "$required" .config; then
    echo "Required built-in kernel option missing after olddefconfig: $required" >&2
    exit 1
  fi
done

krel="$(make -s kernelrelease)"
echo "Building kernelrelease: $krel"
echo "Source: $SRC_DIR"
echo "Config: $CONFIG_FILE"
echo "Jobs: $JOBS"
make -j"$JOBS" bzImage modules \
  2>&1 | tee "$APP_DIR/kernel/build-logs/build-$krel-$(date +%Y%m%d%H%M%S).log"

krel="$(make -s kernelrelease)"
stage="$APP_DIR/kernel/stage-$krel"
out="$APP_DIR/kernel/build-$krel"
if [ "$clean_stage" = 1 ]; then
  rm -rf "$stage" "$out"
fi
mkdir -p "$stage" "$out"

make -j"$JOBS" modules_install INSTALL_MOD_PATH="$stage" \
  2>&1 | tee "$APP_DIR/kernel/build-logs/modules-install-$krel-$(date +%Y%m%d%H%M%S).log"

cp arch/x86/boot/bzImage "$out/vmlinuz-$krel"
cp .config "$out/config-$krel"
cp System.map "$out/System.map-$krel"
printf '%s\n' "$krel" > "$out/kernelrelease"
(
  cd "$out"
  sha256sum "vmlinuz-$krel" "config-$krel" "System.map-$krel" > SHA256SUMS
)

ln -sfn "build-$krel" "$APP_DIR/kernel/latest-build"

if [ "$build_only" = 1 ]; then
  echo "Build-only complete: $out"
  exit 0
fi

install_to_guest "$krel"
