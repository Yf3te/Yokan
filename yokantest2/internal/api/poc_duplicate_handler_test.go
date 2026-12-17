package api

import "testing"

func TestDetectPOCDuplicateGroupsFindsExactYAMLAndNameDuplicates(t *testing.T) {
	pocs := []SimplePOC{
		{
			ID:          1,
			Name:        "Nacos Default Login",
			TemplateID:  "http/default-logins/nacos/nacos-default-login",
			CVE:         "",
			Product:     "nacos",
			YamlContent: "id: nacos-default-login\ninfo:\n  name: Nacos Default Login\n",
			YamlSizeKB:  1,
		},
		{
			ID:          2,
			Name:        "Nacos Default Login",
			TemplateID:  "custom/nacos-login-copy",
			CVE:         "",
			Product:     "nacos",
			YamlContent: "# comment\nid: nacos-default-login\ninfo:\n  name: Nacos Default Login\n",
			YamlSizeKB:  1,
		},
		{
			ID:          3,
			Name:        "WordPress Probe",
			TemplateID:  "wordpress/probe",
			Product:     "wordpress",
			YamlContent: "id: wordpress-probe\ninfo:\n  name: WordPress Probe\n",
			YamlSizeKB:  1,
		},
	}

	groups := detectPOCDuplicateGroups(pocs)
	if len(groups) == 0 {
		t.Fatal("expected duplicate groups")
	}

	foundSafe := false
	for _, group := range groups {
		if group.SafeToDelete && group.DuplicateCount == 2 {
			foundSafe = true
			if group.SavedSpaceKB == 0 {
				t.Fatalf("safe group should include saved space estimate: %+v", group)
			}
			break
		}
	}
	if !foundSafe {
		t.Fatalf("expected a safe duplicate group for Nacos copies, got %+v", groups)
	}
}

func TestDetectPOCDuplicateGroupsMarksTemplateLeafAsReviewOnly(t *testing.T) {
	pocs := []SimplePOC{
		{ID: 1, Name: "Nacos Config Leak A", TemplateID: "a/nacos-configs-leakage", YamlContent: "id: a\n"},
		{ID: 2, Name: "Nacos Config Leak B", TemplateID: "b/nacos-configs-leakage", YamlContent: "id: b\n"},
	}

	groups := detectPOCDuplicateGroups(pocs)
	if len(groups) == 0 {
		t.Fatal("expected review duplicate group")
	}
	for _, group := range groups {
		if group.Type == "similar_template_leaf" && group.SafeToDelete {
			t.Fatalf("template leaf duplicates must be review-only, got %+v", group)
		}
	}
}

func TestIsSafePOCDuplicateType(t *testing.T) {
	if !isSafePOCDuplicateType("exact_yaml_hash") {
		t.Fatal("exact_yaml_hash should be safe")
	}
	if isSafePOCDuplicateType("similar_template_leaf") {
		t.Fatal("similar_template_leaf should not be auto-deleted")
	}
}
