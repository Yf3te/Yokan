package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestCalculateICPQueryTotalTimeoutDoesNotTruncateAtThreeMinutes(t *testing.T) {
	got := calculateICPQueryTotalTimeout(30*time.Second, 10)
	if got != 330*time.Second {
		t.Fatalf("expected per-target budget to be preserved, got %s", got)
	}
	if got <= 3*time.Minute {
		t.Fatalf("ICP request budget must not be truncated at the former three-minute limit, got %s", got)
	}
}

func TestCalculateICPQueryTotalTimeoutPreservesConfiguredLargeBatchBudget(t *testing.T) {
	got := calculateICPQueryTotalTimeout(180*time.Second, 80)
	want := 180 * time.Second * 81
	if got != want {
		t.Fatalf("expected single-target budget to scale across all targets, got %s want %s", got, want)
	}
}

func TestCalculateICPQueryTotalTimeoutCapsPathologicalBatches(t *testing.T) {
	got := calculateICPQueryTotalTimeout(180*time.Second, 300)
	if got != maxICPQueryRequestTimeout {
		t.Fatalf("expected very large batch to be capped at %s, got %s", maxICPQueryRequestTimeout, got)
	}
}

func TestICPQueryReturnsPartialDataInsteadOfHTTP500WhenBatchContextEnds(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/icp/query", strings.NewReader(`{"query":"示例公司","query_type":"company","timeout":5}`))
	request.Header.Set("Content-Type", "application/json")
	ctx, cancel := context.WithCancel(request.Context())
	cancel()
	c.Request = request.WithContext(ctx)

	NewICPHandler().Query(c)

	if recorder.Code != http.StatusOK {
		t.Fatalf("partial ICP result must not be discarded as HTTP 500, got status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Partial bool `json:"partial"`
			Records []struct {
				QueryTarget string `json:"query_target"`
				Status      string `json:"status"`
			} `json:"records"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, recorder.Body.String())
	}
	if !response.Success || !response.Data.Partial || len(response.Data.Records) != 1 {
		t.Fatalf("expected visible partial result, got %#v", response)
	}
	if response.Data.Records[0].QueryTarget != "示例公司" || response.Data.Records[0].Status != "failed" {
		t.Fatalf("expected failed placeholder row for unfinished target, got %#v", response.Data.Records[0])
	}
}
