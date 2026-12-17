package services

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

// ReplayResult 重发结果（用于调试面板展示）
type ReplayResult struct {
	ParsedURL    string
	RequestRaw   string
	ResponseRaw  string
	StatusCode   int
	DurationMS   int64
	Truncated    bool
	ContentType  string
	ContentSize  int64
	ResponseBody []byte // 仅用于保存 preview/统计（不要直接返回给前端）
}

// ReplayRawHTTPRequest 解析 raw HTTP 请求并发送，返回 raw 响应
//
// 约定：
// - raw 第一行支持：
//   - "GET /path?x=1 HTTP/1.1"（需要 Host 头；scheme 从 defaultURL 推断）
//   - "GET https://example.com/path HTTP/1.1"
//
// - headers 与 body 以空行分隔
func ReplayRawHTTPRequest(raw string, defaultURL string, timeout time.Duration) (*ReplayResult, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("request_raw 为空")
	}

	parts := strings.Split(raw, "\n\n")
	head := parts[0]
	var bodyStr string
	if len(parts) > 1 {
		// 保留原始 body（包含换行）
		bodyStr = strings.Join(parts[1:], "\n\n")
	}

	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("request_raw 缺少请求行")
	}

	reqLine := strings.TrimSpace(lines[0])
	reqLineParts := strings.Fields(reqLine)
	if len(reqLineParts) < 2 {
		return nil, fmt.Errorf("请求行格式错误: %s", reqLine)
	}
	method := strings.ToUpper(reqLineParts[0])
	target := reqLineParts[1]
	proto := "HTTP/1.1"
	if len(reqLineParts) >= 3 {
		proto = reqLineParts[2]
	}

	// 解析 headers（保留顺序用于重建 raw）
	type headerKV struct {
		k string
		v string
	}
	headerList := make([]headerKV, 0, len(lines))
	headerMap := make(map[string][]string)
	var hostHeader string
	for _, l := range lines[1:] {
		l = strings.TrimRight(l, "\r")
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		// 忽略注释
		if strings.HasPrefix(l, "#") {
			continue
		}
		idx := strings.Index(l, ":")
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(l[:idx])
		v := strings.TrimSpace(l[idx+1:])
		if k == "" {
			continue
		}
		headerList = append(headerList, headerKV{k: k, v: v})
		headerMap[http.CanonicalHeaderKey(k)] = append(headerMap[http.CanonicalHeaderKey(k)], v)
		if strings.EqualFold(k, "Host") && hostHeader == "" {
			hostHeader = v
		}
	}

	// 构建绝对 URL
	absURL := target
	if !strings.HasPrefix(strings.ToLower(target), "http://") && !strings.HasPrefix(strings.ToLower(target), "https://") {
		// 目标是 path，需要 host+scheme
		du, err := url.Parse(defaultURL)
		scheme := "http"
		defaultHost := ""
		if err == nil {
			if du.Scheme != "" {
				scheme = du.Scheme
			}
			defaultHost = du.Host
		}
		host := hostHeader
		if host == "" {
			host = defaultHost
		}
		if host == "" {
			return nil, fmt.Errorf("缺少 Host 头，且无法从 default_url 推断")
		}
		pathPart := target
		if !strings.HasPrefix(pathPart, "/") {
			pathPart = "/" + pathPart
		}
		absURL = fmt.Sprintf("%s://%s%s", scheme, host, pathPart)
	}

	parsed, err := url.Parse(absURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("URL 解析失败: %s", absURL)
	}

	// 发送请求
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	managedTransport, err := utils.CreateManagedHTTPTransport(transport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: managedTransport,
	}

	req, err := http.NewRequest(method, absURL, bytes.NewBufferString(bodyStr))
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}
	// proto 仅用于展示，Go 的 Request 不允许直接设定 ProtoMajor/Minor 会影响发送，
	// 这里不强制设置；raw 展示按用户输入的 proto。
	_ = proto

	for k, vals := range headerMap {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	// 如果用户设置了 Host，显式设置 req.Host
	if hostHeader != "" {
		req.Host = hostHeader
	}

	start := time.Now()
	resp, err := client.Do(req)
	duration := time.Since(start)
	if err != nil {
		return nil, fmt.Errorf("发送请求失败: %v", err)
	}
	defer resp.Body.Close()

	const maxBody = 256 * 1024 // 256KB（足够调试 raw；避免把大文件撑爆前端）
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	truncated := false
	if len(bodyBytes) > maxBody {
		bodyBytes = bodyBytes[:maxBody]
		truncated = true
	}

	// 生成 response raw（稳定输出：按 header key 排序）
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s %s\r\n", resp.Proto, resp.Status))
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			b.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	b.WriteString("\r\n")
	b.Write(bodyBytes)

	// 生成 request raw（优先展示 path 形式，贴近 Burp/Swagger）
	reqPath := parsed.RequestURI()
	var rb strings.Builder
	rb.WriteString(fmt.Sprintf("%s %s %s\r\n", method, reqPath, proto))
	// Host 头放第一行
	rb.WriteString(fmt.Sprintf("Host: %s\r\n", parsed.Host))
	// 其余 header：按用户输入顺序输出（去掉 Host）
	hasContentLength := false
	for _, kv := range headerList {
		if strings.EqualFold(kv.k, "Host") {
			continue
		}
		// 避免重复输出 Content-Length
		if strings.EqualFold(kv.k, "Content-Length") {
			hasContentLength = true
			continue // 我们统一在下方按 body 重新计算并输出
		}
		rb.WriteString(fmt.Sprintf("%s: %s\r\n", kv.k, kv.v))
	}
	// 🔥 自动补充 Content-Length（如果有 body 则必带；body 为空则写 0）
	// 说明：这里用 byte 长度，符合 HTTP 规范
	bodyLen := 0
	if bodyStr != "" {
		bodyLen = len([]byte(bodyStr))
	}
	_ = hasContentLength
	rb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", bodyLen))
	rb.WriteString("\r\n")
	if bodyStr != "" {
		rb.WriteString(bodyStr)
	}

	contentType := resp.Header.Get("Content-Type")
	contentSize := resp.ContentLength
	if contentSize < 0 {
		contentSize = int64(len(bodyBytes))
	}

	return &ReplayResult{
		ParsedURL:    absURL,
		RequestRaw:   rb.String(),
		ResponseRaw:  b.String(),
		StatusCode:   resp.StatusCode,
		DurationMS:   duration.Milliseconds(),
		Truncated:    truncated,
		ContentType:  contentType,
		ContentSize:  contentSize,
		ResponseBody: bodyBytes,
	}, nil
}
