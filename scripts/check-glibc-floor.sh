#!/usr/bin/env bash
#
# Fail if a Linux shared library needs a newer glibc than the floor: every
# GLIBC_x.y symbol version it imports must be <= the floor.
#
# Usage:
#   scripts/check-glibc-floor.sh <library.so> <max_glibc_version>
#
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <library.so> <max_glibc_version>" >&2
  exit 2
fi

lib="$1"
floor="$2"

fail() {
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::error::$1"
  fi
  echo "error: $1" >&2
  exit 1
}

[[ -f "$lib" ]] || fail "Library not found: $lib"

versions="$(objdump -T "$lib" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV)"
[[ -n "$versions" ]] || fail "$lib imports no GLIBC_ symbol versions; is it a glibc build?"

echo "GLIBC symbol versions imported by $lib:"
echo "$versions" | sed 's/^/  GLIBC_/'
highest="$(tail -n1 <<<"$versions")"
echo "Highest: GLIBC_$highest (floor: GLIBC_$floor)"

if [[ "$(printf '%s\n%s\n' "$highest" "$floor" | sort -V | tail -n1)" != "$floor" ]]; then
  echo "Symbols above the floor:" >&2
  objdump -T "$lib" | awk -v floor="$floor" '
    match($0, /GLIBC_[0-9][0-9.]*/) {
      v = substr($0, RSTART + 6, RLENGTH - 6)
      n = split(v, a, "."); m = split(floor, b, ".")
      for (i = 1; i <= (n > m ? n : m); i++) {
        x = (i <= n ? a[i] + 0 : 0); y = (i <= m ? b[i] + 0 : 0)
        if (x != y) { if (x > y) print "  " $NF " (GLIBC_" v ")"; break }
      }
    }' >&2
  fail "$lib requires GLIBC_$highest, above the GLIBC_$floor floor."
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  echo "\`$(basename "$lib")\` ($(uname -m)): highest GLIBC symbol version **GLIBC_$highest** (floor GLIBC_$floor)" >> "$GITHUB_STEP_SUMMARY"
fi
