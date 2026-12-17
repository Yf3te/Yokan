package active

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
	"yokantest2/internal/utils"
)

// URLCheckResult URL检查结果
type URLCheckResult struct {
	URL            string            `json:"url"`             // 完整URL
	StatusCode     int               `json:"status_code"`     // HTTP状态码
	Title          string            `json:"title"`           // 页面标题
	ContentLength  int64             `json:"content_length"`  // 内容长度
	Headers        map[string]string `json:"headers"`         // 响应头
	ResponseTime   int64             `json:"response_time"`   // 响应时间(毫秒)
	IsAlive        bool              `json:"is_alive"`        // 是否存活
	IsWebService   bool              `json:"is_web_service"`  // 是否为Web服务
	RedirectURL    string            `json:"redirect_url"`    // 重定向URL
	ContentSnippet string            `json:"content_snippet"` // 内容片段
	Error          string            `json:"error"`           // 错误信息
	Timestamp      time.Time         `json:"timestamp"`       // 检查时间戳
}

// CheckOptions 检查选项
type CheckOptions struct {
	Timeout             int    `json:"timeout"`               // 超时时间(秒)
	FollowRedirects     bool   `json:"follow_redirects"`      // 是否跟随重定向
	UserAgent           string `json:"user_agent"`            // User-Agent
	SkipSSLVerification bool   `json:"skip_ssl_verification"` // 跳过SSL验证
	Threads             int    `json:"threads"`               // 并发线程数
	RetryCount          int    `json:"retry_count"`           // 重试次数
}

// Checker URL资产测活检查器
type Checker struct {
	options CheckOptions
	client  *http.Client
	initErr error
}

// NewChecker 创建新的资产测活检查器
func NewChecker(options CheckOptions) *Checker {
	// 设置默认值
	if options.Timeout <= 0 {
		options.Timeout = 10
	}
	if options.Threads <= 0 {
		options.Threads = 50
	}
	if options.UserAgent == "" {
		options.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"
	}

	baseTransport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: options.SkipSSLVerification,
		},
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})

	client := &http.Client{
		Timeout: time.Duration(options.Timeout) * time.Second,
	}
	if err == nil {
		client.Transport = transport
	} else {
		client = utils.NewFailingHTTPClient(time.Duration(options.Timeout)*time.Second, err)
	}

	// 如果不跟随重定向，设置重定向处理函数
	if !options.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	return &Checker{
		options: options,
		client:  client,
		initErr: err,
	}
}

// CheckURLs 批量检查URLs
func (c *Checker) CheckURLs(ctx context.Context, urls []string) ([]URLCheckResult, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}

	var results []URLCheckResult
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// 创建工作池
	semaphore := make(chan struct{}, c.options.Threads)

	for _, u := range urls {
		// 确保URL有协议前缀
		u = ensureProtocol(u)

		// 检查上下文是否取消
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
			wg.Add(1)
			semaphore <- struct{}{} // 获取令牌

			go func(urlToCheck string) {
				defer func() {
					<-semaphore // 释放令牌
					wg.Done()
				}()

				// 检查单个URL
				result := c.checkSingleURL(ctx, urlToCheck)

				// 添加到结果集
				mutex.Lock()
				results = append(results, result)
				mutex.Unlock()
			}(u)
		}
	}

	wg.Wait()
	return results, nil
}

// checkSingleURL 检查单个URL
func (c *Checker) checkSingleURL(ctx context.Context, urlStr string) URLCheckResult {
	result := URLCheckResult{
		URL:       urlStr,
		Headers:   make(map[string]string),
		IsAlive:   false,
		Timestamp: time.Now(),
	}

	// 解析URL
	_, err := url.Parse(urlStr)
	if err != nil {
		result.Error = "URL解析失败: " + err.Error()
		return result
	}

	// 创建请求
	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		result.Error = "创建请求失败: " + err.Error()
		return result
	}

	// 设置请求头
	req.Header.Set("User-Agent", c.options.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Connection", "close")

	// 发送请求并记录响应时间
	startTime := time.Now()
	resp, err := c.client.Do(req)
	result.ResponseTime = time.Since(startTime).Milliseconds()

	if err != nil {
		result.Error = "请求失败: " + err.Error()
		return result
	}
	defer resp.Body.Close()

	// 记录状态码
	result.StatusCode = resp.StatusCode

	// 如果状态码不是404，则标记为存活
	if resp.StatusCode != http.StatusNotFound {
		result.IsAlive = true
	}

	// 检测是否为Web服务
	contentType := resp.Header.Get("Content-Type")
	result.IsWebService = strings.Contains(contentType, "text/html") ||
		strings.Contains(contentType, "application/json") ||
		strings.Contains(contentType, "text/xml")

	// 记录响应头
	for k, v := range resp.Header {
		if len(v) > 0 {
			result.Headers[k] = v[0]
		}
	}

	// 处理重定向
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.RedirectURL = resp.Header.Get("Location")
	}

	// 读取响应体
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1048576)) // 限制读取1MB
	if err != nil {
		result.Error = "读取响应体失败: " + err.Error()
	} else {
		result.ContentLength = int64(len(body))

		// 提取标题
		result.Title = extractTitle(body)

		// 保存内容片段
		if len(body) > 500 {
			result.ContentSnippet = string(body[:500]) + "..."
		} else {
			result.ContentSnippet = string(body)
		}
	}

	return result
}

// extractTitle 从HTML内容中提取标题
func extractTitle(body []byte) string {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return ""
	}

	var title string
	var f func(*html.Node)
	f = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "title" {
			if n.FirstChild != nil {
				title = n.FirstChild.Data
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(doc)

	return strings.TrimSpace(title)
}

// ensureProtocol 确保URL有协议前缀
func ensureProtocol(urlStr string) string {
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		// 默认使用http协议
		return "http://" + urlStr
	}
	return urlStr
}
