package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdaptivePentestDetectsRedirectXSSAndFileRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
		case "/search":
			_, _ = w.Write([]byte(`<html>` + r.URL.Query().Get("q") + `</html>`))
		case "/download":
			if strings.Contains(r.URL.Query().Get("file"), "etc/passwd") {
				_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
				return
			}
			_, _ = w.Write([]byte("ok"))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer server.Close()

	checks := siteBreakthroughChecks{"开放重定向": true, "XSS": true, "任意文件读取": true}
	_, findings := runAdaptivePentest(context.Background(), server.Client(), server.URL, []string{"/redirect?next=/", "/search?q=test", "/download?file=index.html"}, nil, nil, checks, 4, 80, "standard", "")

	seen := map[string]bool{}
	for _, finding := range findings {
		seen[finding.Module] = true
	}
	for _, module := range []string{"开放重定向", "XSS", "任意文件读取"} {
		if !seen[module] {
			t.Fatalf("expected %s finding, got %#v", module, findings)
		}
	}
}

func TestAdaptivePentestDetectsAnonymousReplay(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_id":1,"email":"a@example.test","project_id":7}`))
	}))
	defer server.Close()

	client := &http.Client{Timeout: 3 * time.Second}
	checks := siteBreakthroughChecks{"越权检测": true}
	_, findings := runAdaptivePentest(context.Background(), client, server.URL, []string{"/api/user/detail?id=1"}, map[string]string{"Cookie": "sid=a"}, nil, checks, 2, 30, "standard", "")
	for _, finding := range findings {
		if finding.Module == "越权检测" && strings.Contains(finding.ID, "anonymous") {
			return
		}
	}
	t.Fatalf("expected anonymous replay finding, got %#v", findings)
}
