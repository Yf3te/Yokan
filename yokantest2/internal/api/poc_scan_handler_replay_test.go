package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPOCReplayRequestUsesDefaultURLWhenRawRequestHasNoHost(t *testing.T) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.URL.Path, "/debug"; got != want {
			t.Fatalf("unexpected request path: got %q want %q", got, want)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("replayed"))
	}))
	defer upstream.Close()

	body, err := json.Marshal(map[string]any{
		"request_raw": "GET /debug HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
		"default_url": upstream.URL,
		"timeout_ms":  5000,
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/poc/replay", bytes.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	handler := &POCScanHandler{}
	handler.ReplayRequest(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status code: got %d want %d", recorder.Code, http.StatusOK)
	}

	var response struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			ParsedURL   string `json:"parsed_url"`
			RequestRaw  string `json:"request_raw"`
			ResponseRaw string `json:"response_raw"`
			StatusCode  int    `json:"status_code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response, got message=%q body=%s", response.Message, recorder.Body.String())
	}
	if got, want := response.Data.ParsedURL, upstream.URL+"/debug"; got != want {
		t.Fatalf("unexpected parsed url: got %q want %q", got, want)
	}
	if !strings.Contains(response.Data.RequestRaw, "Host: "+strings.TrimPrefix(upstream.URL, "http://")) {
		t.Fatalf("expected replayed request to contain upstream host, got:\n%s", response.Data.RequestRaw)
	}
	if got, want := response.Data.StatusCode, http.StatusAccepted; got != want {
		t.Fatalf("unexpected replay status code: got %d want %d", got, want)
	}
	if !strings.Contains(response.Data.ResponseRaw, "202 Accepted") {
		t.Fatalf("expected raw response to include status line, got:\n%s", response.Data.ResponseRaw)
	}
}

func TestPOCReplayRequestRejectsOversizedRawPayload(t *testing.T) {
	gin.SetMode(gin.TestMode)

	body, err := json.Marshal(map[string]any{
		"request_raw": "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n" + strings.Repeat("A", maxPOCReplayRequestBytes+1),
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/poc/replay", bytes.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	handler := &POCScanHandler{}
	handler.ReplayRequest(ctx)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("unexpected status code: got %d want %d body=%s", recorder.Code, http.StatusRequestEntityTooLarge, recorder.Body.String())
	}
}
