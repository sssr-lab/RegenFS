#!/usr/bin/env bash
# Instance resource data parser. Never source resource-profile.env as shell.

qemu_positive_decimal() {
  local resource_value="$1"
  [[ "$resource_value" =~ ^[0-9]+$ ]] || return 1
  resource_value="${resource_value#"${resource_value%%[!0]*}"}"
  [ -n "$resource_value" ] || return 1
  printf '%s' "$resource_value"
}

# qemu-img binary units, bounded to a positive signed 64-bit byte count.
qemu_disk_size() {
  local number unit limit
  [[ "$1" =~ ^([0-9]+)([KMGT])$ ]] || return 1
  number="$(qemu_positive_decimal "${BASH_REMATCH[1]}")" || return 1
  unit="${1: -1}"
  case "$unit" in
    K) limit=9007199254740991 ;; M) limit=8796093022207 ;;
    G) limit=8589934591 ;; T) limit=8388607 ;;
  esac
  [ "${#number}" -le "${#limit}" ] || return 1
  if [ "${#number}" -eq "${#limit}" ] && [[ "$number" > "$limit" ]]; then return 1; fi
  printf '%s%s' "$number" "$unit"
}

load_qemu_resource_profile() {
  local profile_file="${VM_DIR}/resource-profile.env" profile_line profile_key profile_value
  local profile_cpus="" profile_memory="" profile_system="" profile_data="" profile_eval="" profile_number=0
  if [ -e "$profile_file" ]; then
    if [ ! -f "$profile_file" ] || [ ! -r "$profile_file" ]; then
      echo "Cannot read QEMU resource profile: $profile_file" >&2
      return 2
    fi
    while IFS= read -r profile_line || [ -n "$profile_line" ]; do
      profile_number=$((profile_number + 1))
      [[ "$profile_line" =~ ^[[:space:]]*($|#) ]] && continue
      if [[ ! "$profile_line" =~ ^[[:space:]]*(QEMU_CPUS|QEMU_MEMORY_MB|QEMU_SYSTEM_DISK_SIZE|QEMU_DATA_DISK_SIZE|QEMU_EVAL_DISK_SIZE)[[:space:]]*=[[:space:]]*([0-9]+[KMGT]?)[[:space:]]*(#.*)?$ ]]; then
        echo "Invalid QEMU resource profile entry at line $profile_number" >&2
        return 2
      fi
      profile_key="${BASH_REMATCH[1]}"
      profile_value="${BASH_REMATCH[2]}"
      if [[ "$profile_key" == *_DISK_SIZE ]]; then
        profile_value="$(qemu_disk_size "$profile_value")" || { echo "Invalid disk size at line $profile_number" >&2; return 2; }
      elif ! profile_value="$(qemu_positive_decimal "$profile_value")"; then
        echo "QEMU resource profile requires positive integers at line $profile_number" >&2
        return 2
      fi
      case "$profile_key" in
        QEMU_CPUS)
          if [ -n "$profile_cpus" ]; then echo "Duplicate QEMU_CPUS in resource profile" >&2; return 2; fi
          profile_cpus="$profile_value" ;;
        QEMU_MEMORY_MB)
          if [ -n "$profile_memory" ]; then echo "Duplicate QEMU_MEMORY_MB in resource profile" >&2; return 2; fi
          profile_memory="$profile_value" ;;
        QEMU_SYSTEM_DISK_SIZE)
          if [ -n "$profile_system" ]; then echo "Duplicate QEMU_SYSTEM_DISK_SIZE" >&2; return 2; fi
          profile_system="$profile_value" ;;
        QEMU_DATA_DISK_SIZE)
          if [ -n "$profile_data" ]; then echo "Duplicate QEMU_DATA_DISK_SIZE" >&2; return 2; fi
          profile_data="$profile_value" ;;
        QEMU_EVAL_DISK_SIZE)
          if [ -n "$profile_eval" ]; then echo "Duplicate QEMU_EVAL_DISK_SIZE" >&2; return 2; fi
          profile_eval="$profile_value" ;;
      esac
    done < "$profile_file"
  fi
  # A explicitly supplied environment value is authoritative; empty/invalid
  # values fail instead of quietly falling back to a profile or default.
  if ! QEMU_CPUS="$(qemu_positive_decimal "${QEMU_CPUS-${profile_cpus:-8}}")"; then
    echo "QEMU_CPUS must be a positive decimal integer" >&2; return 2
  fi
  if ! QEMU_MEMORY_MB="$(qemu_positive_decimal "${QEMU_MEMORY_MB-${profile_memory:-16384}}")"; then
    echo "QEMU_MEMORY_MB must be a positive decimal integer" >&2; return 2
  fi
  if ! QEMU_SYSTEM_DISK_SIZE="$(qemu_disk_size "${QEMU_SYSTEM_DISK_SIZE-${profile_system:-20G}}")"; then
    echo "QEMU_SYSTEM_DISK_SIZE must be a positive integer with K/M/G/T binary unit" >&2; return 2
  fi
  if ! QEMU_DATA_DISK_SIZE="$(qemu_disk_size "${QEMU_DATA_DISK_SIZE-${profile_data:-10G}}")"; then
    echo "QEMU_DATA_DISK_SIZE must be a positive integer with K/M/G/T binary unit" >&2; return 2
  fi
  # No value means disabled only when neither the environment nor profile set it.
  if [ "${QEMU_EVAL_DISK_SIZE+x}" = x ] || [ -n "$profile_eval" ]; then
    if ! QEMU_EVAL_DISK_SIZE="$(qemu_disk_size "${QEMU_EVAL_DISK_SIZE-$profile_eval}")"; then
      echo "QEMU_EVAL_DISK_SIZE must be a positive integer with K/M/G/T binary unit" >&2; return 2
    fi
    export QEMU_EVAL_DISK_SIZE
  fi
  export QEMU_CPUS QEMU_MEMORY_MB QEMU_SYSTEM_DISK_SIZE QEMU_DATA_DISK_SIZE
}
