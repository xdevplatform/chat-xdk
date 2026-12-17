#!/usr/bin/env bash
# Pull a Docker image with bounded exponential-backoff retries across candidate
# registry mirrors (e.g. AWS Public ECR first, then Docker Hub). Prints the
# pulled image reference on stdout.
#
# Usage: scripts/docker-pull.sh [--platform <platform>] <image1> [image2 ...]
set -euo pipefail

platform=()
if [[ "${1:-}" == "--platform" ]]; then
  if [[ $# -lt 3 ]]; then
    echo "Usage: $0 [--platform <platform>] <image1> [image2 ...]" >&2
    exit 2
  fi
  platform=(--platform "$2")
  shift 2
fi

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 [--platform <platform>] <image1> [image2 ...]" >&2
  exit 2
fi

images=("$@")
max_attempts=4
delay=5

for ((attempt = 1; attempt <= max_attempts; attempt++)); do
  for img in "${images[@]}"; do
    echo "Pulling ${img} (attempt ${attempt}/${max_attempts})..." >&2
    if docker pull "${platform[@]}" "$img" >&2; then
      printf '%s\n' "$img"
      exit 0
    fi
  done
  if (( attempt < max_attempts )); then
    echo "All image pull candidates failed; retrying in ${delay}s..." >&2
    sleep "$delay"
    delay=$((delay * 2))
  fi
done

echo "Failed to pull any of: ${images[*]}" >&2
exit 1
