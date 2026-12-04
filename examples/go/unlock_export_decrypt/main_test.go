package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUnlockExportImportDecryptSelfTest(t *testing.T) {
	var buf bytes.Buffer
	if err := runSelfTest(&buf); err != nil {
		t.Fatalf("runSelfTest failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "self-test passed") {
		t.Fatalf("unexpected output: %q", out)
	}
	if strings.Contains(out, "0000") {
		t.Fatalf("output must not contain PIN material: %q", out)
	}
}
