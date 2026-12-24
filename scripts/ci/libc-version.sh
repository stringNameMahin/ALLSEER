#!/usr/bin/env bash
# Print the oldest glibc that can run every given program.
set -euo pipefail

needed=$(readelf --version-info --wide "$@" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1)
[[ -n $needed ]] || {
  echo "no glibc version found in: $*" >&2
  exit 1
}
echo "${needed#GLIBC_}"
