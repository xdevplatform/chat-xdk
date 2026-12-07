#!/usr/bin/env bash
#
# Verify that CHANGELOG.md contains a non-empty `## [X.Y.Z]` section for the
# exact release version. Used as a required gate in release workflows.
#
# Usage:
#   scripts/check-changelog.sh <version> [changelog_path]
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 <version> [changelog_path]" >&2
  exit 2
fi

raw_version="$1"
changelog="${2:-$ROOT_DIR/CHANGELOG.md}"
rel_changelog="${changelog#"$ROOT_DIR/"}"

# Accept either `0.8.0` or `v0.8.0` (strip a single leading `v`).
version="${raw_version#v}"

fail() {
  local msg="$1"
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::error file=$rel_changelog::$msg"
  fi
  echo "error: $msg" >&2
  exit 1
}

if [[ -z "$version" || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  fail "Invalid release version '$raw_version' (expected X.Y.Z, e.g. 0.8.0 or 0.8.0-beta.1)."
fi

if [[ ! -f "$changelog" ]]; then
  fail "Changelog file not found: $changelog"
fi

status="$(
  VERSION="$version" perl - "$changelog" <<'PERL'
use strict;
use warnings;

my $version = $ENV{VERSION};
my $file = $ARGV[0];
open my $fh, '<', $file or die "cannot open $file: $!\n";

my $found = 0;
my $in_section = 0;
my $fence = '';
my $in_comment = 0;
my $has_content = 0;

while (my $line = <$fh>) {
  $line =~ s/\r?\n$//;

  # Track fenced code blocks so headings inside snippets never match.
  if ($fence eq '' && $line =~ /^\s*(`{3,}|~{3,})/) {
    $fence = substr($1, 0, 1) x length($1);
    next;
  } elsif ($fence ne '') {
    my $ch = substr($fence, 0, 1);
    my $len = length($fence);
    if ($line =~ /^\s*\Q$ch\E{$len,}\s*$/) {
      $fence = '';
      next;
    }
    $has_content = 1 if $in_section && $line !~ /^\s*$/;
    next;
  }

  if (!$in_section) {
    if ($line =~ /^## \[\Q$version\E\](?:\s|$)/) {
      $found = 1;
      $in_section = 1;
    }
    next;
  }

  # Stop at the next release/top-level heading or reference-link block.
  last if $line =~ /^##? /;
  last if $line =~ /^\[[^\]]+\]:\s/;

  # Strip HTML comments (single- or multi-line) before checking for content.
  my $text = $line;
  if ($in_comment) {
    if ($text =~ s/^.*?-->//) {
      $in_comment = 0;
    } else {
      next;
    }
  }
  $text =~ s/<!--.*?-->//g;
  if ($text =~ s/<!--.*$//) {
    $in_comment = 1;
  }

  # Ignore blank lines and empty subheadings (e.g. `### Added`).
  next if $text =~ /^\s*$/;
  next if $text =~ /^#{3,6}\s/;

  $has_content = 1;
}
close $fh;

if (!$found) {
  print "missing\n";
} elsif (!$has_content) {
  print "empty\n";
} else {
  print "ok\n";
}
PERL
)"

case "$status" in
  ok)
    echo "CHANGELOG.md check passed: found non-empty '## [$version]' section in $rel_changelog"
    ;;
  missing)
    fail "$rel_changelog has no '## [$version]' section. Add release notes under '## [$version] - YYYY-MM-DD' in CHANGELOG.md before releasing."
    ;;
  empty)
    fail "$rel_changelog section '## [$version]' is empty. Add release notes under '## [$version]' before releasing."
    ;;
  *)
    fail "Unexpected changelog check result '$status' for version '$version' in $rel_changelog."
    ;;
esac
