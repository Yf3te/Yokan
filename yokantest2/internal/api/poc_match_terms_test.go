package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

func TestSortedPOCMatchTermsSplitsVendorProductNames(t *testing.T) {
	terms := sortedPOCMatchTerms("Alibaba-Nacos")
	joined := strings.Join(terms, ",")

	if !strings.Contains(joined, "nacos") {
		t.Fatalf("terms=%v, want nacos", terms)
	}
	if strings.Contains(joined, "alibaba,") || joined == "alibaba" {
		t.Fatalf("terms=%v, vendor token alibaba should not dominate matching", terms)
	}
}

func TestGetPOCsByFingerprintMatchesNacosAcrossPOCFields(t *testing.T) {
	db := newPOCMatchTestDB(t)
	seedPOCMatchRows(t, db)

	handler := NewPOCHandler(db, nil)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/poc/by-fingerprint?fingerprint=Alibaba-Nacos&page_size=20", nil)

	handler.GetPOCsByFingerprint(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "Nacos default credentials") {
		t.Fatalf("expected tags/product match for Nacos POC, body=%s", body)
	}
	if !strings.Contains(body, "nacos-configs-leakage") {
		t.Fatalf("expected template_id/name match for Nacos POC without nacos tag, body=%s", body)
	}
	if strings.Contains(body, "Unrelated WordPress") {
		t.Fatalf("unexpected unrelated POC in response: %s", body)
	}
}

func TestGetPOCsByFingerprintResultMatchesNacosTemplateIDAndName(t *testing.T) {
	db := newPOCMatchTestDB(t)
	seedPOCMatchRows(t, db)

	fingerprints, _ := json.Marshal([]models.FingerprintMatch{{
		Name:       "alibaba-nacos",
		Category:   "web_app",
		Confidence: 0.8,
	}})
	result := models.FingerprintResult{
		URL:          "https://example.test",
		StatusCode:   403,
		Fingerprints: string(fingerprints),
	}
	if err := db.Create(&result).Error; err != nil {
		t.Fatalf("create fingerprint result: %v", err)
	}

	handler := &POCScanHandler{DB: db}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/poc/by-fingerprint-result?fingerprint_result_id="+strconv.FormatUint(uint64(result.ID), 10)+"&page_size=20", nil)

	handler.GetPOCsByFingerprintResult(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "Nacos default credentials") || !strings.Contains(body, "nacos-configs-leakage") {
		t.Fatalf("expected Nacos POCs from tags/product/name/template_id, body=%s", body)
	}
	if strings.Contains(body, "只匹配tags标签") {
		t.Fatalf("matching strategy still says tags-only: %s", body)
	}
}

func newPOCMatchTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := "file:" + strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()) + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.PocYaml{}, &models.FingerprintResult{}); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}
	return db
}

func seedPOCMatchRows(t *testing.T, db *gorm.DB) {
	t.Helper()
	rows := []models.PocYaml{
		{
			Name:       "Nacos default credentials",
			TemplateID: "http/default-logins/nacos/nacos-default-login",
			Severity:   "high",
			Tags:       "nuclei,nacos,default-login",
			Product:    "nacos",
		},
		{
			Name:       "nacos-configs-leakage",
			TemplateID: "misconfiguration/alibaba/nacos-configs-leakage",
			Severity:   "medium",
			Tags:       "nuclei",
			Product:    "",
		},
		{
			Name:       "Unrelated WordPress",
			TemplateID: "wordpress/example",
			Severity:   "low",
			Tags:       "wordpress",
			Product:    "wordpress",
		},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatalf("seed pocs: %v", err)
	}
}
