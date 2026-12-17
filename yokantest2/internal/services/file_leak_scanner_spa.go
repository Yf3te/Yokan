package services

import (
	"context"
	"crypto/md5"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// detectSPA 检测目标是否为 SPA 框架
func (s *FileLeakScanner) detectSPA(ctx context.Context, targetURL string) (bool, string) {
	// 测试几个随机路径，看是否都返回相同内容
	testPaths := []string{
		"/random-test-path-" + fmt.Sprintf("%d", time.Now().Unix()),
		"/nonexistent-route-12345",
		"/test-spa-detection-xyz",
	}

	var responses []string
	var statusCodes []int

	for _, testPath := range testPaths {
		fullURL := buildSPADetectionURL(targetURL, testPath)
		req, err := http.NewRequestWithContext(ctx, "GET", fullURL, nil)
		if err != nil {
			continue
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			continue
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		statusCodes = append(statusCodes, resp.StatusCode)
		responses = append(responses, string(body))
	}

	// 如果至少有2个测试成功
	if len(responses) < 2 {
		return false, ""
	}

	// 检查：所有随机路径都返回 200
	allReturn200 := true
	for _, code := range statusCodes {
		if code != 200 {
			allReturn200 = false
			break
		}
	}

	if !allReturn200 {
		return false, ""
	}

	// 检查：返回的内容高度相似（Hash相同或长度相同）
	firstContent := responses[0]
	firstHash := fmt.Sprintf("%x", md5.Sum([]byte(firstContent)))

	allSame := true
	for i := 1; i < len(responses); i++ {
		hash := fmt.Sprintf("%x", md5.Sum([]byte(responses[i])))
		if hash != firstHash {
			allSame = false
			break
		}
	}

	if !allSame {
		return false, ""
	}

	// 检测具体的 SPA 框架
	framework := "Unknown SPA"
	content := strings.ToLower(firstContent)

	if strings.Contains(content, "react") || strings.Contains(content, "__react") {
		framework = "React"
	} else if strings.Contains(content, "vue") || strings.Contains(content, "_nuxt") {
		framework = "Vue.js/Nuxt.js"
	} else if strings.Contains(content, "angular") || strings.Contains(content, "ng-version") {
		framework = "Angular"
	} else if strings.Contains(content, "_next") || strings.Contains(content, "__next") {
		framework = "Next.js"
	} else if strings.Contains(content, "gatsby") {
		framework = "Gatsby"
	} else if strings.Contains(content, "svelte") {
		framework = "Svelte"
	}

	return true, framework
}

func buildSPADetectionURL(targetURL, testPath string) string {
	parsed, err := url.Parse(targetURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return strings.TrimRight(targetURL, "/") + "/" + strings.TrimLeft(testPath, "/")
	}
	basePath := parsed.Path
	if basePath == "" || basePath == "/" {
		basePath = "/"
	} else if strings.Contains(path.Base(basePath), ".") {
		basePath = path.Dir(basePath)
	} else {
		basePath = strings.TrimRight(basePath, "/")
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.Path = path.Join(basePath, strings.TrimLeft(testPath, "/"))
	if strings.HasPrefix(testPath, "/") && basePath == "/" {
		parsed.Path = testPath
	}
	return parsed.String()
}
