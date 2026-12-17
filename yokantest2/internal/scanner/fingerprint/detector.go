package fingerprint

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/utils"
)

// Fingerprint 指纹信息
type Fingerprint struct {
	Name        string   `json:"name"`        // 组件名称
	Version     string   `json:"version"`     // 版本
	Category    string   `json:"category"`    // 类别(cms/framework/language等)
	Confidence  float64  `json:"confidence"`  // 置信度
	Icon        string   `json:"icon"`        // 图标URL
	Website     string   `json:"website"`     // 官网
	Description string   `json:"description"` // 描述
	Tags        []string `json:"tags"`        // 标签
}

// WebFingerprint Web指纹规则
type WebFingerprint struct {
	ID         string            `json:"id"`          // 指纹ID
	Name       string            `json:"name"`        // 组件名称
	Category   string            `json:"category"`    // 类别
	Website    string            `json:"website"`     // 官网
	Implies    []string          `json:"implies"`     // 关联组件
	Headers    map[string]string `json:"headers"`     // HTTP头匹配规则
	HTML       []string          `json:"html"`        // HTML匹配规则
	Meta       map[string]string `json:"meta"`        // Meta标签匹配规则
	Script     []string          `json:"script"`      // Script标签匹配规则
	JS         []string          `json:"js"`          // JS匹配规则
	Cookies    map[string]string `json:"cookies"`     // Cookie匹配规则
	URL        []string          `json:"url"`         // URL路径匹配规则
	Icon       string            `json:"icon"`        // 图标哈希
	CVE        []string          `json:"cve"`         // 关联CVE
	StatusCode int               `json:"status_code"` // 状态码匹配
}

// DetectionOptions 检测选项
type DetectionOptions struct {
	FingerprintsPath string `json:"fingerprints_path"` // 指纹库路径
	Timeout          int    `json:"timeout"`           // 超时时间(秒)
	UserAgent        string `json:"user_agent"`        // User-Agent
	Threads          int    `json:"threads"`           // 并发线程数
	FollowRedirects  bool   `json:"follow_redirects"`  // 是否跟随重定向
}

// URLData URL响应数据
type URLData struct {
	URL         string            `json:"url"`          // 目标URL
	StatusCode  int               `json:"status_code"`  // 状态码
	Headers     map[string]string `json:"headers"`      // 响应头
	Body        string            `json:"body"`         // 响应体
	Cookies     map[string]string `json:"cookies"`      // Cookies
	Title       string            `json:"title"`        // 标题
	ContentType string            `json:"content_type"` // 内容类型
	HTML        string            `json:"html"`         // HTML内容
}

// Detector 指纹识别器
type Detector struct {
	options      DetectionOptions
	client       *http.Client
	fingerprints []WebFingerprint
	initErr      error
}

// NewDetector 创建新的指纹识别器
func NewDetector(options DetectionOptions) (*Detector, error) {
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
	if options.FingerprintsPath == "" {
		options.FingerprintsPath = "data/fingerprints.json"
	}

	// 创建HTTP客户端
	client, clientErr := utils.CreateManagedHTTPClient(time.Duration(options.Timeout)*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassFingerprint,
	})
	if clientErr != nil {
		client = utils.NewFailingHTTPClient(time.Duration(options.Timeout)*time.Second, clientErr)
	}

	// 如果不跟随重定向，设置重定向处理函数
	if !options.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	// 加载指纹库
	fingerprints, err := loadFingerprints(options.FingerprintsPath)
	if err != nil {
		// 如果加载失败，使用内置的模拟指纹库
		fingerprints = getMockFingerprints()
	}

	return &Detector{
		options:      options,
		client:       client,
		fingerprints: fingerprints,
		initErr:      clientErr,
	}, nil
}

// DetectURL 识别单个URL的指纹
func (d *Detector) DetectURL(ctx context.Context, url string) ([]Fingerprint, error) {
	if d.initErr != nil {
		return nil, d.initErr
	}
	// 获取URL数据
	urlData, err := d.fetchURLData(ctx, url)
	if err != nil {
		return nil, err
	}

	// 进行指纹识别
	return d.detectFingerprints(urlData), nil
}

// DetectURLs 批量识别URLs的指纹
func (d *Detector) DetectURLs(ctx context.Context, urls []string) (map[string][]Fingerprint, error) {
	if d.initErr != nil {
		return nil, d.initErr
	}
	results := make(map[string][]Fingerprint)
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// 创建工作池
	semaphore := make(chan struct{}, d.options.Threads)

	for _, url := range urls {
		// 检查上下文是否取消
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
			wg.Add(1)
			semaphore <- struct{}{} // 获取令牌

			go func(urlToDetect string) {
				defer func() {
					<-semaphore // 释放令牌
					wg.Done()
				}()

				// 识别单个URL的指纹
				fingerprints, err := d.DetectURL(ctx, urlToDetect)
				if err == nil && len(fingerprints) > 0 {
					// 添加到结果集
					mutex.Lock()
					results[urlToDetect] = fingerprints
					mutex.Unlock()
				}
			}(url)
		}
	}

	wg.Wait()
	return results, nil
}

// fetchURLData 获取URL响应数据
func (d *Detector) fetchURLData(ctx context.Context, url string) (*URLData, error) {
	// 创建请求
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}

	// 设置请求头
	req.Header.Set("User-Agent", d.options.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Connection", "close")

	// 发送请求
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// 读取响应体
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1048576)) // 限制读取1MB
	if err != nil {
		return nil, err
	}

	// 提取响应数据
	urlData := &URLData{
		URL:         url,
		StatusCode:  resp.StatusCode,
		Headers:     make(map[string]string),
		Cookies:     make(map[string]string),
		Body:        string(body),
		HTML:        string(body),
		ContentType: resp.Header.Get("Content-Type"),
	}

	// 提取标题
	titleRegex := regexp.MustCompile(`<title[^>]*>(.*?)</title>`)
	matches := titleRegex.FindStringSubmatch(string(body))
	if len(matches) > 1 {
		urlData.Title = strings.TrimSpace(matches[1])
	}

	// 提取响应头
	for name, values := range resp.Header {
		if len(values) > 0 {
			urlData.Headers[name] = values[0]
		}
	}

	// 提取Cookies
	for _, cookie := range resp.Cookies() {
		urlData.Cookies[cookie.Name] = cookie.Value
	}

	return urlData, nil
}

// detectFingerprints 识别指纹
func (d *Detector) detectFingerprints(data *URLData) []Fingerprint {
	var results []Fingerprint

	for _, fp := range d.fingerprints {
		confidence := 0.0

		// 检查HTTP头
		for headerName, headerRegex := range fp.Headers {
			if headerValue, exists := data.Headers[headerName]; exists {
				if regexp.MustCompile(headerRegex).MatchString(headerValue) {
					confidence += 0.3
				}
			}
		}

		// 检查HTML内容
		for _, htmlRegex := range fp.HTML {
			if regexp.MustCompile(htmlRegex).MatchString(data.HTML) {
				confidence += 0.2
			}
		}

		// 检查Meta标签
		for metaName, metaRegex := range fp.Meta {
			metaRegexStr := `<meta[^>]+name=["']` + regexp.QuoteMeta(metaName) + `["'][^>]+content=["']([^"']+)["']`
			metaMatches := regexp.MustCompile(metaRegexStr).FindStringSubmatch(data.HTML)
			if len(metaMatches) > 1 {
				if regexp.MustCompile(metaRegex).MatchString(metaMatches[1]) {
					confidence += 0.2
				}
			}
		}

		// 检查Script标签
		for _, scriptRegex := range fp.Script {
			if regexp.MustCompile(scriptRegex).MatchString(data.HTML) {
				confidence += 0.2
			}
		}

		// 检查Cookies
		for cookieName, cookieRegex := range fp.Cookies {
			if cookieValue, exists := data.Cookies[cookieName]; exists {
				if regexp.MustCompile(cookieRegex).MatchString(cookieValue) {
					confidence += 0.2
				}
			}
		}

		// 检查URL
		for _, urlRegex := range fp.URL {
			if regexp.MustCompile(urlRegex).MatchString(data.URL) {
				confidence += 0.1
			}
		}

		// 如果置信度足够高，认为匹配到指纹
		if confidence >= 0.5 {
			// 提取版本号（简化版）
			version := extractVersion(data, fp.Name)

			results = append(results, Fingerprint{
				Name:        fp.Name,
				Version:     version,
				Category:    fp.Category,
				Confidence:  confidence,
				Icon:        fp.Icon,
				Website:     fp.Website,
				Description: "",
				Tags:        []string{},
			})
		}
	}

	return results
}

// extractVersion 提取版本号
func extractVersion(data *URLData, name string) string {
	// 从不同位置尝试提取版本号
	// 这里只是简单实现，实际需要更复杂的逻辑

	// 尝试从Meta标签提取
	metaVersionRegex := regexp.MustCompile(`<meta[^>]+name=["']generator["'][^>]+content=["']` + regexp.QuoteMeta(name) + `\s+([\d.]+)["']`)
	matches := metaVersionRegex.FindStringSubmatch(data.HTML)
	if len(matches) > 1 {
		return matches[1]
	}

	// 尝试从JS文件提取
	jsVersionRegex := regexp.MustCompile(regexp.QuoteMeta(name) + `\.version\s*=\s*['"]([^'"]+)['"]`)
	matches = jsVersionRegex.FindStringSubmatch(data.HTML)
	if len(matches) > 1 {
		return matches[1]
	}

	// 尝试从HTML注释提取
	commentVersionRegex := regexp.MustCompile(`<!--\s*` + regexp.QuoteMeta(name) + `\s+([\d.]+)\s*-->`)
	matches = commentVersionRegex.FindStringSubmatch(data.HTML)
	if len(matches) > 1 {
		return matches[1]
	}

	return ""
}

// loadFingerprints 从文件加载指纹库
func loadFingerprints(path string) ([]WebFingerprint, error) {
	// 打开文件
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// 解析JSON
	var fingerprints []WebFingerprint
	decoder := json.NewDecoder(file)
	err = decoder.Decode(&fingerprints)
	if err != nil {
		return nil, err
	}

	return fingerprints, nil
}

// getMockFingerprints 获取模拟指纹库
func getMockFingerprints() []WebFingerprint {
	// 这是一个简单的模拟指纹库，实际应使用更完整的指纹库
	return []WebFingerprint{
		{
			ID:       "wordpress",
			Name:     "WordPress",
			Category: "cms",
			Website:  "https://wordpress.org",
			Headers: map[string]string{
				"X-Powered-By": "WordPress",
			},
			HTML: []string{
				`<meta name="generator" content="WordPress`,
				`wp-content`,
				`wp-includes`,
			},
			Meta: map[string]string{
				"generator": "WordPress",
			},
		},
		{
			ID:       "apache",
			Name:     "Apache",
			Category: "server",
			Website:  "https://httpd.apache.org",
			Headers: map[string]string{
				"Server": "Apache",
			},
		},
		{
			ID:       "nginx",
			Name:     "Nginx",
			Category: "server",
			Website:  "https://nginx.org",
			Headers: map[string]string{
				"Server": "nginx",
			},
		},
		{
			ID:       "php",
			Name:     "PHP",
			Category: "language",
			Website:  "https://php.net",
			Headers: map[string]string{
				"X-Powered-By": "PHP",
			},
		},
		{
			ID:       "jquery",
			Name:     "jQuery",
			Category: "javascript-framework",
			Website:  "https://jquery.com",
			Script: []string{
				"jquery[.-]([\\d.]+)(?:\\.min)?\\.js",
			},
		},
	}
}
