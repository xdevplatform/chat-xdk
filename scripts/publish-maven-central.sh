#!/usr/bin/env bash
#
# Publish a staged, signed Maven repository tarball (maven-repo-<version>.tar.gz,
# the one the release attaches to its GitHub Release for https://maven.x.com)
# to Maven Central through the Sonatype Central Portal publisher API, and wait
# until Central reports the deployment PUBLISHED. The bundle holds the tarball's
# own signed files, so Central serves the same bytes as maven.x.com.
#
# Exits 0 without uploading when Central already has the version.
#
# Usage:
#   SONATYPE_USERNAME=... SONATYPE_TOKEN=... \
#     scripts/publish-maven-central.sh <maven-repo-tarball> <version>
#
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <maven-repo-tarball> <version>" >&2
  exit 2
fi

tarball="$1"
version="$2"
group_path="com/x/chatxdk"
namespace="com.x"
artifact="chatxdk"
portal="${CENTRAL_PORTAL_URL:-https://central.sonatype.com}"
timeout_secs="${CENTRAL_PUBLISH_TIMEOUT_SECS:-1800}"
poll_secs="${CENTRAL_PUBLISH_POLL_SECS:-15}"

if [[ -z "${SONATYPE_USERNAME:-}" || -z "${SONATYPE_TOKEN:-}" ]]; then
  echo "::error::SONATYPE_USERNAME / SONATYPE_TOKEN are not set. Configure a Central Portal user token as the repository secrets SONATYPE_USERNAME and SONATYPE_TOKEN." >&2
  exit 1
fi
auth="Authorization: Bearer $(printf '%s:%s' "$SONATYPE_USERNAME" "$SONATYPE_TOKEN" | base64 -w0)"

published="$(curl -sS --fail-with-body -H "$auth" \
  "$portal/api/v1/publisher/published?namespace=$namespace&name=$artifact&version=$version" | jq -r .published)"
if [[ "$published" == "true" ]]; then
  echo "::notice::$namespace:$artifact:$version is already on Maven Central; nothing to publish"
  exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -xzf "$tarball" -C "$work/"
src="$work/$group_path/$version"
bundle_root="$work/bundle"
dest="$bundle_root/$group_path/$version"
mkdir -p "$dest"

# Central requires each file with its .asc, .md5 and .sha1; .sha256 and
# .sha512 are optional. maven-metadata.xml is Central's to write, and a bundle
# file that belongs to no pom fails validation, so neither is copied.
for f in "$artifact-$version.pom" "$artifact-$version.jar" \
  "$artifact-$version-sources.jar" "$artifact-$version-javadoc.jar"; do
  for ext in "" .asc .md5 .sha1; do
    if [[ ! -s "$src/$f$ext" ]]; then
      echo "::error::$tarball is missing $group_path/$version/$f$ext" >&2
      exit 1
    fi
    cp "$src/$f$ext" "$dest/"
  done
  for ext in .sha256 .sha512; do
    if [[ -s "$src/$f$ext" ]]; then cp "$src/$f$ext" "$dest/"; fi
  done
  [[ "$(md5sum "$dest/$f" | awk '{print $1}')" == "$(tr -d '[:space:]' < "$dest/$f.md5")" ]] \
    || { echo "::error::$f.md5 does not match $f" >&2; exit 1; }
  [[ "$(sha1sum "$dest/$f" | awk '{print $1}')" == "$(tr -d '[:space:]' < "$dest/$f.sha1")" ]] \
    || { echo "::error::$f.sha1 does not match $f" >&2; exit 1; }
done

bundle="$work/central-bundle-$version.zip"
(cd "$bundle_root" && zip -qr "$bundle" com)
unzip -l "$bundle"

deployment_id="$(curl -sS --fail-with-body -X POST -H "$auth" \
  -F "bundle=@$bundle" \
  "$portal/api/v1/publisher/upload?name=$artifact-$version&publishingType=AUTOMATIC")"
echo "Uploaded $artifact-$version to the Central Portal, deployment $deployment_id"

deadline=$((SECONDS + timeout_secs))
while :; do
  status="$(curl -sS --fail-with-body -X POST -H "$auth" "$portal/api/v1/publisher/status?id=$deployment_id")"
  state="$(jq -r .deploymentState <<<"$status")"
  echo "Deployment $deployment_id: $state"
  case "$state" in
    PUBLISHED)
      echo "::notice::$namespace:$artifact:$version is published to Maven Central (https://repo1.maven.org/maven2/$group_path/$version/); the CDN can take a while to serve it"
      exit 0
      ;;
    FAILED)
      echo "::error::Central Portal deployment $deployment_id failed: $(jq -c '.errors // {}' <<<"$status")" >&2
      exit 1
      ;;
  esac
  if (( SECONDS >= deadline )); then
    echo "::error::Central Portal deployment $deployment_id was still $state after ${timeout_secs}s; check https://central.sonatype.com/publishing/deployments" >&2
    exit 1
  fi
  sleep "$poll_secs"
done
