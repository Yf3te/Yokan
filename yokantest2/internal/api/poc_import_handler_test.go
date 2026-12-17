package api

import (
	"testing"

	"yokantest2/pkg/nuclei"
)

func TestClassifyPOCImportErrorSkipsNonTemplateYAML(t *testing.T) {
	_, err := nuclei.ParseNucleiYAML(`
kev:
  - cves/
  - vulnerabilities/
`)
	if err == nil {
		t.Fatal("expected parse error")
	}

	category, skipped := classifyPOCImportError(err)
	if !skipped {
		t.Fatalf("skipped = false, want true")
	}
	if category != "非POC模板YAML" {
		t.Fatalf("category = %q, want 非POC模板YAML", category)
	}
}
