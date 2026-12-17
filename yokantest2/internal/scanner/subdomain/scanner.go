package subdomain

import (
	"context"
	"fmt" // Added for fmt.Printf
	"sync"
	"time"
)

// SubdomainResult 子域名枚举结果
type SubdomainResult struct {
	Domain    string    `json:"domain"`    // 子域名
	IP        []string  `json:"ip"`        // 解析的IP列表
	Source    string    `json:"source"`    // 来源(枚举方式)
	IsActive  bool      `json:"is_active"` // 是否存活
	Timestamp time.Time `json:"timestamp"` // 发现时间戳
}

// ScanOptions 子域名扫描选项
type ScanOptions struct {
	UseBrute     bool     `json:"use_brute"`     // 是否使用暴力枚举
	UseWordlist  bool     `json:"use_wordlist"`  // 是否使用字典
	WordlistPath string   `json:"wordlist_path"` // 字典路径
	UseAPI       bool     `json:"use_api"`       // 是否使用API
	APIs         []string `json:"apis"`          // 使用的API列表
	Timeout      int      `json:"timeout"`       // 超时时间(秒)
	Threads      int      `json:"threads"`       // 线程数
}

// Scanner 子域名扫描器
type Scanner struct {
	options ScanOptions
}

// NewScanner 创建新的子域名扫描器
func NewScanner(options ScanOptions) *Scanner {
	// 设置默认值
	if options.Timeout <= 0 {
		options.Timeout = 10
	}
	if options.Threads <= 0 {
		options.Threads = 100
	}

	return &Scanner{
		options: options,
	}
}

// Scan 扫描子域名
func (s *Scanner) Scan(ctx context.Context, domain string) ([]SubdomainResult, error) {
	var results []SubdomainResult
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// 创建结果通道
	resultChan := make(chan SubdomainResult)

	// 启动结果收集协程
	go func() {
		for result := range resultChan {
			mutex.Lock()
			results = append(results, result)
			mutex.Unlock()
		}
	}()

	// 使用不同方式进行子域名收集
	if s.options.UseAPI {
		wg.Add(1)
		go func() {
			defer wg.Done()
			apiResults := s.scanWithAPI(ctx, domain)
			for _, result := range apiResults {
				resultChan <- result
			}
		}()
	}

	if s.options.UseBrute {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bruteResults := s.scanWithBrute(ctx, domain)
			for _, result := range bruteResults {
				resultChan <- result
			}
		}()
	}

	// 等待所有扫描完成
	wg.Wait()
	close(resultChan)

	// 对结果进行去重处理
	return deduplicateResults(results), nil
}

// scanWithAPI 使用API进行子域名收集
func (s *Scanner) scanWithAPI(ctx context.Context, domain string) []SubdomainResult {
	var results []SubdomainResult

	// 实际实现中应对接各种子域名API
	// 目前返回空结果，避免生成虚拟数据
	fmt.Printf("🔍 API子域名收集: 暂未配置真实API，返回空结果\n")

	return results
}

// scanWithBrute 使用暴力枚举进行子域名收集
func (s *Scanner) scanWithBrute(ctx context.Context, domain string) []SubdomainResult {
	var results []SubdomainResult

	// 实际实现中应使用字典进行暴力枚举
	// 目前返回空结果，避免生成虚拟数据
	fmt.Printf("🔍 暴力枚举子域名收集: 暂未配置真实字典，返回空结果\n")

	return results
}

// deduplicateResults 对结果进行去重
func deduplicateResults(results []SubdomainResult) []SubdomainResult {
	uniqueMap := make(map[string]SubdomainResult)

	for _, result := range results {
		existingResult, exists := uniqueMap[result.Domain]
		if !exists {
			uniqueMap[result.Domain] = result
		} else {
			// 如果已存在，合并来源
			newResult := existingResult
			newResult.Source = existingResult.Source + "," + result.Source
			uniqueMap[result.Domain] = newResult
		}
	}

	// 转换回切片
	var uniqueResults []SubdomainResult
	for _, result := range uniqueMap {
		uniqueResults = append(uniqueResults, result)
	}

	return uniqueResults
}
