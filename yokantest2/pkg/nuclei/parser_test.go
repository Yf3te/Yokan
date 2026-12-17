package nuclei

import "testing"

func TestParseNucleiYAMLSupportsRequestsAlias(t *testing.T) {
	template, err := ParseNucleiYAML(`
id: old-requests-template
info:
  name: Old requests template
  severity: low
requests:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status:
          - 200
`)
	if err != nil {
		t.Fatalf("ParseNucleiYAML returned error: %v", err)
	}
	if !template.IsValid() {
		t.Fatal("template with requests alias should be valid")
	}
	if got := template.GetTemplateType(); got != "nuclei-http" {
		t.Fatalf("GetTemplateType() = %q, want nuclei-http", got)
	}
	if got := template.Source; got != "nuclei" {
		t.Fatalf("Source = %q, want nuclei", got)
	}
}

func TestParseNucleiYAMLNonTemplateError(t *testing.T) {
	_, err := ParseNucleiYAML(`
recommended:
  - cves/
  - exposures/
`)
	if err == nil {
		t.Fatal("expected non-template error")
	}
	if !IsNonPOCTemplateError(err) {
		t.Fatalf("expected ErrNonPOCTemplate, got %v", err)
	}
}
