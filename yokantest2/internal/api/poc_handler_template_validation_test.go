package api

import (
	"strings"
	"testing"
)

func TestValidateNucleiTemplateShapeAcceptsMultiRawHTTP(t *testing.T) {
	template := `id: multi-step-token-check
info:
  name: Multi Step Token Check
  severity: medium
http:
  - raw:
      - |
        GET /login HTTP/1.1
        Host: {{Hostname}}
    extractors:
      - type: regex
        name: token
        part: body
        group: 1
        regex:
          - "token=([a-zA-Z0-9_-]+)"
  - raw:
      - |
        GET /admin?token={{token}} HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status:
          - 200
`

	if err := validateNucleiTemplateShape(template); err != nil {
		t.Fatalf("validateNucleiTemplateShape returned error: %v", err)
	}
}

func TestValidateNucleiTemplateShapeAcceptsRequestsAliasAndMethodPath(t *testing.T) {
	template := `id: old-requests-template
info:
  name: Old Requests Template
  severity: low
requests:
  - method: GET
    path:
      - "{{BaseURL}}/health"
    matchers:
      - type: status
        status:
          - 200
`

	if err := validateNucleiTemplateShape(template); err != nil {
		t.Fatalf("validateNucleiTemplateShape returned error: %v", err)
	}
}

func TestValidateNucleiTemplateShapeAcceptsDNSAndTCPTemplates(t *testing.T) {
	cases := map[string]string{
		"dns": `id: dns-template
info:
  name: DNS Template
  severity: info
dns:
  - name: "{{FQDN}}"
    type: A
`,
		"tcp": `id: tcp-template
info:
  name: TCP Template
  severity: info
tcp:
  - host:
      - "{{Hostname}}"
    inputs:
      - data: "hello"
`,
	}

	for name, template := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateNucleiTemplateShape(template); err != nil {
				t.Fatalf("validateNucleiTemplateShape returned error: %v", err)
			}
		})
	}
}

func TestValidateNucleiTemplateShapeRejectsIndexYAML(t *testing.T) {
	err := validateNucleiTemplateShape(`recommended:
  - cves/
  - exposures/
`)
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), "模板缺少ID字段") {
		t.Fatalf("error = %q, want missing id", err.Error())
	}
}

func TestValidateNucleiTemplateShapeRejectsTemplateWithoutExecutableSection(t *testing.T) {
	err := validateNucleiTemplateShape(`id: metadata-only
info:
  name: Metadata Only
  severity: info
`)
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), "模板缺少可支持的请求列表") {
		t.Fatalf("error = %q, want missing executable section", err.Error())
	}
}
