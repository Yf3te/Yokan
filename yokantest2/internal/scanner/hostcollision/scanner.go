package hostcollision

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/utils"
)

// CollisionResult Host碰撞结果
type CollisionResult struct {
	Domain      string            `json:"domain"`       // 域名
	IP          string            `json:"ip"`           // IP地址
	StatusCode  int               `json:"status_code"`  // HTTP状态码
	Title       string            `json:"title"`        // 网页标题
	ContentHash string            `json:"content_hash"` // 内容哈希
	Headers     map[string]string `json:"headers"`      // 响应头
	IsCollision bool              `json:"is_collision"` // 是否碰撞成功
	Error       string            `json:"error"`        // 错误信息
	Timestamp   time.Time         `json:"timestamp"`    // 扫描时间戳
}

// ScanOptions Host碰撞扫描选项
type ScanOptions struct {
	Ports               []int  `json:"ports"`                 // 要测试的端口
	Timeout             int    `json:"timeout"`               // 超时时间(秒)
	UserAgent           string `json:"user_agent"`            // User-Agent
	FollowRedirects     bool   `json:"follow_redirects"`      // 是否跟随重定向
	SkipSSLVerification bool   `json:"skip_ssl_verification"` // 跳过SSL验证
	Threads             int    `json:"threads"`               // 并发线程数
}

// Scanner Host碰撞扫描器
type Scanner struct {
	options ScanOptions
	client  *http.Client
}

// NewScanner 创建新的Host碰撞扫描器
func NewScanner(options ScanOptions) *Scanner {
	// 设置默认值
	if len(options.Ports) == 0 {
		options.Ports = []int{80, 443, 8080, 8443}
	}
	if options.Timeout <= 0 {
		options.Timeout = 10
	}
	if options.Threads <= 0 {
		options.Threads = 50
	}
	if options.UserAgent == "" {
		options.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"
	}

	// 创建HTTP客户端。Host 碰撞属于目标探测流量，必须服从全局代理池；
	// 如果代理池开启但无有效代理，使用失败客户端，避免静默直连暴露真实 IP。
	baseTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: options.SkipSSLVerification,
		},
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	if err != nil {
		transport = nil
	}
	client := &http.Client{
		Timeout:   time.Duration(options.Timeout) * time.Second,
		Transport: transport,
	}
	if err != nil {
		client = utils.NewFailingHTTPClient(time.Duration(options.Timeout)*time.Second, fmt.Errorf("Host碰撞代理配置无效: %w", err))
	}

	// 如果不跟随重定向，设置重定向处理函数
	if !options.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	return &Scanner{
		options: options,
		client:  client,
	}
}

// ScanCollision 扫描Host碰撞
func (s *Scanner) ScanCollision(ctx context.Context, domains []string, ips []string) ([]CollisionResult, error) {
	var results []CollisionResult
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// 创建工作池
	semaphore := make(chan struct{}, s.options.Threads)

	// 对每个域名和IP组合进行扫描
	for _, domain := range domains {
		for _, ip := range ips {
			// 检查上下文是否取消
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			default:
				wg.Add(1)
				semaphore <- struct{}{} // 获取令牌

				go func(d, i string) {
					defer func() {
						<-semaphore // 释放令牌
						wg.Done()
					}()

					// 对不同端口进行碰撞测试
					for _, port := range s.options.Ports {
						// 检查上下文是否取消
						select {
						case <-ctx.Done():
							return
						default:
							// HTTP协议
							protocol := "http"
							if port == 443 || port == 8443 {
								protocol = "https"
							}

							// 构造URL
							url := fmt.Sprintf("%s://%s", protocol, d)
							if (protocol == "http" && port != 80) || (protocol == "https" && port != 443) {
								url = fmt.Sprintf("%s:%d", url, port)
							}

							// 发送请求并解析结果
							result := s.checkHostCollision(ctx, url, d, i, port)

							// 如果发现碰撞，添加到结果集
							if result.IsCollision {
								mutex.Lock()
								results = append(results, result)
								mutex.Unlock()
							}
						}
					}
				}(domain, ip)
			}
		}
	}

	wg.Wait()
	return results, nil
}

// checkHostCollision 检查单个Host碰撞
func (s *Scanner) checkHostCollision(ctx context.Context, url, domain, ip string, port int) CollisionResult {
	result := CollisionResult{
		Domain:    domain,
		IP:        ip,
		Headers:   make(map[string]string),
		Timestamp: time.Now(),
	}

	// 创建请求
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		result.Error = "创建请求失败: " + err.Error()
		return result
	}

	// 设置Host头和自定义IP
	req.Host = domain
	req.Header.Set("Host", domain)
	req.Header.Set("User-Agent", s.options.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")

	// 发送请求
	resp, err := s.client.Do(req)
	if err != nil {
		result.Error = "请求失败: " + err.Error()
		return result
	}
	defer resp.Body.Close()

	// 记录状态码
	result.StatusCode = resp.StatusCode

	// 提取响应头
	for name, values := range resp.Header {
		if len(values) > 0 {
			result.Headers[name] = values[0]
		}
	}

	// 判断是否为虚拟主机碰撞成功
	// 一般来说，如果状态码为2xx或3xx，且非通用错误页面，则认为碰撞成功
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		// 还可以进一步分析响应体，提取标题，计算内容哈希等
		// 此处简化处理，默认认为成功
		result.IsCollision = true

		// 提取标题（实际实现中需要读取响应体并解析）
		result.Title = s.extractTitleFromResponse(resp)

		// 计算内容哈希（实际实现中需要读取响应体并计算哈希）
		result.ContentHash = "hash-placeholder"
	}

	return result
}

// extractTitleFromResponse 从响应中提取标题
func (s *Scanner) extractTitleFromResponse(resp *http.Response) string {
	// 实际实现中应读取响应体并解析HTML提取标题
	// 此处简化处理，返回Content-Type头
	contentType := resp.Header.Get("Content-Type")
	if strings.Contains(contentType, "html") {
		return "HTML页面 (需要进一步解析)"
	}
	return fmt.Sprintf("非HTML内容: %s", contentType)
}
