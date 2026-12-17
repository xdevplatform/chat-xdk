#!/usr/bin/env bash
set -euo pipefail

# Verify the Lean 4 formal proofs for entity extraction and ensure no theorem
# relies on `sorry` (`sorryAx`).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LEAN_BIN="${LEAN_BIN:-lean}"

if ! command -v "$LEAN_BIN" >/dev/null 2>&1; then
  echo "error: Lean 4 binary '$LEAN_BIN' not found on PATH (set LEAN_BIN or install Lean 4)" >&2
  exit 1
fi

PROOF_FILE="$ROOT/proofs/entity_extraction/EntityExtraction.lean"
TMP_CHECK="$(mktemp "${TMPDIR:-/tmp}/check_lean_XXXXXX.lean")"
trap 'rm -f "$TMP_CHECK"' EXIT

cat "$PROOF_FILE" > "$TMP_CHECK"
cat <<'EOF' >> "$TMP_CHECK"

#print axioms EntityExtraction.charSpan_valid_utf16
#print axioms EntityExtraction.removeOverlapping_equiv
#print axioms EntityExtraction.removeOverlapping_non_overlapping
#print axioms EntityExtraction.removeOverlapping_sorted
#print axioms EntityExtraction.pipeline_equiv
#print axioms EntityExtraction.pipeline_no_timestamps
#print axioms EntityExtraction.pipeline_sound_and_non_overlapping
#print axioms EntityExtraction.url_preceding_char_equiv
#print axioms EntityExtraction.invalid_schemeless_begin_equiv
#print axioms EntityExtraction.mention_before_char_equiv
#print axioms EntityExtraction.email_spec_valid_utf16
#print axioms EntityExtraction.mention_spec_valid_utf16
#print axioms EntityExtraction.rustBalancedParens_sound
EOF

set +e
OUTPUT="$("$LEAN_BIN" "$TMP_CHECK" 2>&1)"
STATUS=$?
set -e
echo "$OUTPUT"
if [ "$STATUS" -ne 0 ]; then
  exit "$STATUS"
fi

if echo "$OUTPUT" | grep -q "sorryAx"; then
  echo "error: proof depends on sorryAx" >&2
  exit 1
fi

echo "Lean 4 verification passed with no sorryAx."
