package services

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

// FileLeakScannerTool 工具管理/攻击链专用的文件泄露扫描器
// 🔥 与 FileLeakScanner 分离，避免修改一个影响另一个
// 🔥 特点：
//   - 不创建任务记录（直接返回结果）
//   - 强制使用纯字典模式（forceSimpleDictMode=true）
//   - 默认扫描模式：smart_dict + backup
//   - 不支持历史任务、路由发现、AI Fuzz等高级功能
type FileLeakScannerTool struct {
	db                *gorm.DB
	httpClient        *http.Client
	initErr           error
	customHeaders     map[string]string
	baseApiPath       string
	globalRateLimiter chan struct{}
	circuitBreakers   map[string]*CircuitBreaker
	cbMu              *sync.RWMutex
	headlessProxyURL  string
}

// NewFileLeakScannerTool 创建工具管理专用扫描器
func NewFileLeakScannerTool(db *gorm.DB) *FileLeakScannerTool {
	// 优化数据库连接池配置
	if db != nil {
		sqlDB, err := db.DB()
		if err == nil {
			sqlDB.SetMaxOpenConns(20)
			sqlDB.SetMaxIdleConns(10)
			sqlDB.SetConnMaxLifetime(30 * time.Minute)
			sqlDB.SetConnMaxIdleTime(10 * time.Minute)
			fmt.Printf("🔧 [工具管理文件泄露] 连接池配置: MaxOpen=20, MaxIdle=10\n")
		}
	}

	// 共享的 Transport 配置
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:          500,
		MaxIdleConnsPerHost:   100,
		MaxConnsPerHost:       200,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
	}

	// 全局并发限流器
	maxGlobalConcurrency := 1000

	managedTransport, err := utils.CreateManagedHTTPTransport(transport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassFileLeak,
	})
	if err == nil {
		transport = managedTransport
	}
	headlessProxyURL := ""
	if err == nil {
		if proxyServer, _, decisionErr := utils.ResolveManagedBrowserProxyServer(nil, utils.ProxyClassFileLeak); decisionErr != nil {
			err = decisionErr
		} else if proxyServer != "" {
			headlessProxyURL = proxyServer
		}
	}

	scanner := &FileLeakScannerTool{
		db: db,
		httpClient: &http.Client{
			Timeout:   8 * time.Second,
			Transport: transport,
		},
		initErr:           err,
		customHeaders:     make(map[string]string),
		globalRateLimiter: make(chan struct{}, maxGlobalConcurrency),
		circuitBreakers:   make(map[string]*CircuitBreaker),
		cbMu:              &sync.RWMutex{},
		headlessProxyURL:  headlessProxyURL,
	}

	return scanner
}

// SetCustomHeaders 设置自定义请求头
func (s *FileLeakScannerTool) SetCustomHeaders(headersStr string) {
	s.customHeaders = make(map[string]string)
	if headersStr == "" {
		return
	}
	lines := strings.Split(headersStr, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			if key != "" {
				s.customHeaders[key] = value
			}
		}
	}
	if len(s.customHeaders) > 0 {
		fmt.Printf("🔧 [工具管理文件泄露] 已设置 %d 个自定义请求头\n", len(s.customHeaders))
	}
}

// SetBaseApiPath 设置 Base API 路径
func (s *FileLeakScannerTool) SetBaseApiPath(baseApiPath string) {
	s.baseApiPath = strings.TrimSpace(baseApiPath)
	if s.baseApiPath != "" && !strings.HasPrefix(s.baseApiPath, "/") {
		s.baseApiPath = "/" + s.baseApiPath
	}
	if s.baseApiPath != "/" && strings.HasSuffix(s.baseApiPath, "/") {
		s.baseApiPath = strings.TrimSuffix(s.baseApiPath, "/")
	}
	if s.baseApiPath != "" {
		fmt.Printf("🔗 [工具管理文件泄露] 已设置 Base API 路径: %s\n", s.baseApiPath)
	}
}

// getCircuitBreaker 获取或创建目标的断路器
func (s *FileLeakScannerTool) getCircuitBreaker(targetURL string) *CircuitBreaker {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		parsedURL = &url.URL{Host: targetURL}
	}
	host := parsedURL.Host

	s.cbMu.RLock()
	cb, exists := s.circuitBreakers[host]
	s.cbMu.RUnlock()

	if exists {
		return cb
	}

	s.cbMu.Lock()
	defer s.cbMu.Unlock()

	if cb, exists := s.circuitBreakers[host]; exists {
		return cb
	}

	cb = NewCircuitBreaker()
	s.circuitBreakers[host] = cb
	fmt.Printf("    🔧 [断路器] 为目标 %s 创建断路器\n", host)

	return cb
}

// ExecuteScanSimple 执行简化版扫描（工具管理/攻击链专用）
// 🔥 特点：
//   - 强制使用纯字典模式（不使用路径拼接）
//   - 默认扫描模式：smart_dict + backup
//   - 不创建任务记录，直接返回结果
//   - 不支持历史任务、路由发现、AI Fuzz等高级功能
func (s *FileLeakScannerTool) ExecuteScanSimple(
	ctx context.Context,
	targetURL string,
	scanModes []string,
	maxDepth int,
	maxWorkers int,
	verifyFiles bool,
	requestTimeout int,
	excludeExtensions []string,
	excludeStatusCodes []int,
	enableAIFilter bool,
) ([]models.FileLeakResult, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	fmt.Printf("\n🚀 ========== 工具管理文件泄露扫描开始 ==========\n")
	fmt.Printf("📍 目标URL: %s\n", targetURL)
	fmt.Printf("🔧 扫描模式: %v\n", scanModes)
	fmt.Printf("🔧 强制纯字典模式: true\n\n")

	// 🔥 调用原始扫描器的 ExecuteScan，但强制使用纯字典模式
	// 注意：不传递 taskID，因为工具管理不需要创建任务记录
	results, _, err := (&FileLeakScanner{
		db:                s.db,
		httpClient:        s.httpClient,
		initErr:           s.initErr,
		customHeaders:     s.customHeaders,
		baseApiPath:       s.baseApiPath,
		globalRateLimiter: s.globalRateLimiter,
		circuitBreakers:   s.circuitBreakers,
		cbMu:              s.cbMu,
		headlessProxyURL:  s.headlessProxyURL,
	}).ExecuteScan(
		ctx,
		targetURL,
		scanModes,
		maxDepth,
		maxWorkers,
		verifyFiles,
		requestTimeout,
		excludeExtensions,
		excludeStatusCodes,
		enableAIFilter,
		true, // 🔥 forceSimpleDictMode=true，强制使用纯字典模式
		// 🔥 不传递 taskID，工具管理不需要创建任务记录
	)

	if err != nil {
		return nil, err
	}

	fmt.Printf("\n✅ ========== 工具管理文件泄露扫描完成 ==========\n")
	fmt.Printf("📊 发现文件: %d 个\n\n", len(results))

	return results, nil
}

// BatchScan 批量扫描（工具管理/攻击链专用）
// 🔥 并发扫描多个目标，返回所有结果
func (s *FileLeakScannerTool) BatchScan(
	ctx context.Context,
	targetURLs []string,
	scanModes []string,
	maxDepth int,
	maxWorkers int,
	verifyFiles bool,
	requestTimeout int,
	excludeExtensions []string,
	excludeStatusCodes []int,
	enableAIFilter bool,
	batchConcurrency int, // 批量扫描并发数
) ([]models.FileLeakResult, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	fmt.Printf("\n🚀 ========== 工具管理批量文件泄露扫描开始 ==========\n")
	fmt.Printf("📍 目标数量: %d\n", len(targetURLs))
	fmt.Printf("🔧 批量并发: %d\n", batchConcurrency)
	fmt.Printf("🔧 扫描模式: %v\n\n", scanModes)

	if len(targetURLs) == 0 {
		return []models.FileLeakResult{}, nil
	}

	// 并发扫描
	var allResults []models.FileLeakResult
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, batchConcurrency)

	var successCount, failCount int32

	for i, targetURL := range targetURLs {
		wg.Add(1)
		sem <- struct{}{}

		go func(idx int, url string) {
			defer wg.Done()
			defer func() { <-sem }()

			fmt.Printf("🔍 [%d/%d] 扫描目标: %s\n", idx+1, len(targetURLs), url)

			results, err := s.ExecuteScanSimple(
				ctx,
				url,
				scanModes,
				maxDepth,
				maxWorkers,
				verifyFiles,
				requestTimeout,
				excludeExtensions,
				excludeStatusCodes,
				enableAIFilter,
			)

			if err != nil {
				fmt.Printf("❌ [%d/%d] 扫描失败: %s - %v\n", idx+1, len(targetURLs), url, err)
				atomic.AddInt32(&failCount, 1)
				return
			}

			fmt.Printf("✅ [%d/%d] 扫描完成: %s - 发现 %d 个文件\n", idx+1, len(targetURLs), url, len(results))
			atomic.AddInt32(&successCount, 1)

			mu.Lock()
			allResults = append(allResults, results...)
			mu.Unlock()
		}(i, targetURL)
	}

	wg.Wait()

	fmt.Printf("\n✅ ========== 工具管理批量文件泄露扫描完成 ==========\n")
	fmt.Printf("📊 成功: %d, 失败: %d\n", successCount, failCount)
	fmt.Printf("📊 总计发现文件: %d 个\n\n", len(allResults))

	return allResults, nil
}
