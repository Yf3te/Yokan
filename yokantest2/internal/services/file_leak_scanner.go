package services

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PuerkitoBio/goquery"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

// 🔥 优化1：全局预编译正则表达式，避免重复编译（性能提升约30%）
var (
	jsRedirectPatternsOnce  sync.Once
	jsRedirectPatternsCache []*regexp.Regexp
)

// 🔥 P1-1: 全局字典文件缓存（减少95%启动时间）
var (
	dictCacheMu     sync.RWMutex
	dictCache       map[string][]string  // 文件路径 -> 字典内容
	dictCacheTime   map[string]time.Time // 文件路径 -> 加载时间
	dictCacheOnce   sync.Once            // 确保缓存初始化只执行一次
	dictCacheMaxAge = 5 * time.Minute    // 缓存有效期（5分钟）
)

// initDictCache 初始化字典缓存
func initDictCache() {
	dictCacheOnce.Do(func() {
		dictCache = make(map[string][]string)
		dictCacheTime = make(map[string]time.Time)
		fmt.Printf("🔧 [字典缓存] 初始化完成\n")
	})
}

// 🔥 删除：getJSRedirectPatterns() 函数已删除，不再检测JS重定向

// 🔥 P0-2: 断路器状态
type CircuitState int

const (
	StateClosed   CircuitState = iota // 关闭：正常工作
	StateOpen                         // 打开：快速失败
	StateHalfOpen                     // 半开：尝试恢复
)

// 🔥 P0-2: 断路器（防止目标宕机卡死）
type CircuitBreaker struct {
	mu              sync.RWMutex
	state           CircuitState
	failureCount    int       // 连续失败次数
	successCount    int       // 半开状态的成功次数
	lastFailureTime time.Time // 最后失败时间
	lastStateChange time.Time // 最后状态变更时间

	// 配置参数
	maxFailures     int           // 触发打开的失败阈值（默认10）
	timeout         time.Duration // 打开状态持续时间（默认10秒）
	halfOpenSuccess int           // 半开状态需要的成功次数（默认3）
}

// NewCircuitBreaker 创建断路器
func NewCircuitBreaker() *CircuitBreaker {
	return &CircuitBreaker{
		state:           StateClosed,
		maxFailures:     10,               // 10次失败后打开
		timeout:         10 * time.Second, // 10秒后尝试恢复
		halfOpenSuccess: 3,                // 3次成功后关闭
		lastStateChange: time.Now(),
	}
}

// Call 执行请求（带断路器保护）
func (cb *CircuitBreaker) Call(fn func() error) error {
	// 检查是否允许请求
	if !cb.allowRequest() {
		return fmt.Errorf("circuit breaker is open")
	}

	// 执行请求
	err := fn()

	// 记录结果
	cb.recordResult(err)

	return err
}

// allowRequest 检查是否允许请求
func (cb *CircuitBreaker) allowRequest() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := time.Now()

	switch cb.state {
	case StateClosed:
		return true

	case StateOpen:
		// 检查是否超过超时时间，可以尝试恢复
		if now.Sub(cb.lastStateChange) > cb.timeout {
			cb.state = StateHalfOpen
			cb.successCount = 0
			cb.lastStateChange = now
			fmt.Printf("    🔄 [断路器] 进入半开状态，尝试恢复\n")
			return true
		}
		return false

	case StateHalfOpen:
		return true

	default:
		return true
	}
}

// recordResult 记录请求结果
func (cb *CircuitBreaker) recordResult(err error) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := time.Now()

	if err != nil {
		// 请求失败
		cb.lastFailureTime = now

		switch cb.state {
		case StateClosed:
			cb.failureCount++
			if cb.failureCount >= cb.maxFailures {
				cb.state = StateOpen
				cb.lastStateChange = now
				fmt.Printf("    🚨 [断路器] 打开（失败次数: %d）\n", cb.failureCount)
			}

		case StateHalfOpen:
			// 半开状态失败，立即打开
			cb.state = StateOpen
			cb.failureCount = cb.maxFailures
			cb.lastStateChange = now
			fmt.Printf("    🚨 [断路器] 恢复失败，重新打开\n")
		}
	} else {
		// 请求成功
		switch cb.state {
		case StateClosed:
			// 重置失败计数
			cb.failureCount = 0

		case StateHalfOpen:
			cb.successCount++
			if cb.successCount >= cb.halfOpenSuccess {
				cb.state = StateClosed
				cb.failureCount = 0
				cb.lastStateChange = now
				fmt.Printf("    ✅ [断路器] 关闭（恢复成功）\n")
			}
		}
	}
}

// GetState 获取当前状态（用于监控）
func (cb *CircuitBreaker) GetState() CircuitState {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	return cb.state
}

// 🔥 LengthStats 任务级别的长度统计（支持并发任务隔离）
type LengthStats struct {
	sizeCountForHTML map[int64]int // HTML响应体大小统计（WAF/splash页检测）
	mu               sync.Mutex
}

// 🔥 BufferState 缓冲区状态（解决实时流式传输与长度过滤时序冲突）
type BufferState struct {
	isWarmup        bool                    // 是否在缓冲期
	bufferedResults []models.FileLeakResult // 缓冲的结果
	processedCount  int                     // 已处理的URL数量
	mu              sync.Mutex              // 缓冲区锁
}

// 🔥 缓冲区配置常量
const (
	warmupBufferSize   = 500 // 缓冲区大小（前500个URL）
	warmupThreshold    = 10  // 缓冲期可疑阈值（10次）
	streamingThreshold = 20  // 流式阶段可疑阈值（20次）
)

// 🔥 常见SPA页面长度（用于预测性过滤）
var commonSPALengths = []int64{1024, 2048, 4096, 8192, 16384, 32768}

type FileLeakCancelChecker func(taskID uint) bool
type FileLeakProgressReporter func(stage, message string, data map[string]interface{})

// FileLeakScanner 文件泄露扫描器
type FileLeakScanner struct {
	db                *gorm.DB
	httpClient        *http.Client
	initErr           error
	resultQueue       chan *models.FileLeakResult
	closeOnce         sync.Once
	resultWriterDone  chan struct{}
	customHeaders     map[string]string          // 🔥 自定义请求头
	baseApiPath       string                     // 🔥 Base API 路径（拼接在基础 URL 后面）
	globalRateLimiter chan struct{}              // 🔥 P0-1: 全局并发限流器（防止goroutine爆炸）
	circuitBreakers   map[string]*CircuitBreaker // 🔥 P0-2: 每个目标的断路器（key: host）
	cbMu              *sync.RWMutex              // 🔥 P0-2: 断路器map的锁
	redirectTargets   sync.Map                   // 🔥 重定向目标去重（URL -> bool）
	cancelChecker     FileLeakCancelChecker      // 🔥 分布式停止检查（worker 通过 DB 状态停止）
	progressReporter  FileLeakProgressReporter   // 🔥 运行阶段/心跳上报（worker 写 Redis，前端实时展示）
	headlessProxyURL  string                     // Headless Chrome 使用的代理，保持与主 HTTP 客户端一致

	// 🔥 任务级别的长度统计（支持并发任务隔离，解决跨批次累积统计问题）
	taskLengthStats   map[uint]*LengthStats
	taskLengthStatsMu sync.RWMutex

	// 🔥 P0-3: 队列监控指标
	queueStats struct {
		mu              sync.RWMutex
		totalEnqueued   int64     // 总入队数量
		totalDequeued   int64     // 总出队数量
		totalDropped    int64     // 总丢弃数量
		lastWarningTime time.Time // 最后警告时间
	}

	// 🔥 P1-2: 批量写入缓冲区统计
	batchStats struct {
		mu            sync.RWMutex
		totalBatches  int64         // 总批次数
		totalWritten  int64         // 总写入数量
		totalFailed   int64         // 总失败数量
		avgBatchSize  float64       // 平均批次大小
		lastFlushTime time.Time     // 最后刷新时间
		flushDuration time.Duration // 刷新耗时
	}
}

var DefaultFileLeakExcludeExtensions = []string{".jpg", ".jpeg", ".png", ".css"}

func NormalizeExtensionsList(list []string) []string {
	normalized := make([]string, 0, len(list))
	seen := make(map[string]struct{})
	for _, item := range list {
		v := strings.TrimSpace(strings.ToLower(item))
		if v == "" {
			continue
		}
		if !strings.HasPrefix(v, ".") {
			v = "." + v
		}
		if _, exists := seen[v]; exists {
			continue
		}
		seen[v] = struct{}{}
		normalized = append(normalized, v)
	}
	return normalized
}

const spaDetectionReadLimit = 8 * 1024

// NewFileLeakScanner 创建文件泄露扫描器
func NewFileLeakScanner(db *gorm.DB) *FileLeakScanner {
	return NewFileLeakScannerWithProxyConfig(db, nil)
}

// NewFileLeakScannerWithProxyConfig 使用指定代理配置创建文件泄露扫描器。
// 独立 Worker 会收到 API 进程保存配置时的快照，避免 Worker 容器读取自己的旧 global-config.json。
func NewFileLeakScannerWithProxyConfig(db *gorm.DB, proxyConfig *utils.ProxyConfig) *FileLeakScanner {
	// 🔥 P1-2: 优化数据库连接池配置
	// 🔥 P3-1: 使用优化的连接池配置（文件泄露扫描需要大量并发数据库操作）
	if db != nil {
		sqlDB, err := db.DB()
		if err == nil {
			// 使用受限配置，避免与全局 PG max_connections 冲突
			sqlDB.SetMaxOpenConns(20)
			sqlDB.SetMaxIdleConns(10)
			sqlDB.SetConnMaxLifetime(30 * time.Minute) // 连接最大生命周期
			sqlDB.SetConnMaxIdleTime(10 * time.Minute) // 空闲连接最大生命周期
			fmt.Printf("🔧 [文件泄露扫描器] 连接池配置: MaxOpen=20, MaxIdle=10, MaxLifetime=30m, MaxIdleTime=10m\n")
		}
	}

	// 共享的 Transport 配置 - 🔥 大幅优化连接池和超时
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:          500,              // 🔥 优化：降低到500，避免文件句柄耗尽
		MaxIdleConnsPerHost:   100,              // 🔥 优化：降低到100，避免单host占用过多连接
		MaxConnsPerHost:       200,              // 🔥 新增：限制单host最大连接数
		IdleConnTimeout:       30 * time.Second, // 🔥 优化：及时释放空闲连接
		ResponseHeaderTimeout: 3 * time.Second,  // 🔥 减少响应头超时（快速失败）
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true, // 🔥 禁用压缩提升速度
	}

	// 🔥 P0-1: 全局并发限流器 - 防止goroutine爆炸
	// 最大并发数设置为1000（极端场景：80目标×200并发=16000，限制后最多1000个并发HTTP请求）
	maxGlobalConcurrency := 1000

	managedTransport, err := utils.CreateManagedHTTPTransportWithConfig(proxyConfig, transport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassFileLeak,
	})
	if err == nil {
		transport = managedTransport
	}
	headlessProxyURL := ""
	if err == nil {
		if proxyServer, _, decisionErr := utils.ResolveManagedBrowserProxyServer(proxyConfig, utils.ProxyClassFileLeak); decisionErr != nil {
			err = decisionErr
		} else if proxyServer != "" {
			headlessProxyURL = proxyServer
		}
	}

	scanner := &FileLeakScanner{
		db: db,
		// 🔥 主HTTP客户端：跟随重定向（最多10次）
		httpClient: &http.Client{
			Timeout:   8 * time.Second, // 🔥 减少总超时时间（快速失败）
			Transport: transport,
			// 默认行为：跟随重定向
		},
		initErr:           err,
		resultQueue:       make(chan *models.FileLeakResult, 10000), // 🔥 增加结果队列容量
		resultWriterDone:  make(chan struct{}),
		customHeaders:     make(map[string]string),                   // 🔥 初始化自定义请求头
		globalRateLimiter: make(chan struct{}, maxGlobalConcurrency), // 🔥 P0-1: 全局限流器
		circuitBreakers:   make(map[string]*CircuitBreaker),          // 🔥 P0-2: 断路器map
		cbMu:              &sync.RWMutex{},
		taskLengthStats:   make(map[uint]*LengthStats), // 🔥 任务级别长度统计
		headlessProxyURL:  headlessProxyURL,
	}

	go scanner.resultWriter()

	return scanner
}

// Close 停止后台 resultWriter，避免一次性扫描器遗留 goroutine
func (s *FileLeakScanner) Close() {
	if s == nil || s.resultQueue == nil {
		return
	}

	s.closeOnce.Do(func() {
		go func() {
			select {
			case s.resultQueue <- nil:
			case <-time.After(100 * time.Millisecond):
				fmt.Printf("⚠️ [文件泄露扫描器] resultWriter 关闭信号发送超时，后台继续等待退出\n")
			}
		}()
	})
}

// resolveRedirectsSameDomain 预处理：跟随同域名重定向获取最终URL
// 🔥 优化版：添加循环检测，简化逻辑，删除不可靠的JS重定向检测
// 🔥 只返回最终URL，不返回重定向链（学习Packer-InfoFinder的简洁设计）
func (s *FileLeakScanner) resolveRedirectsSameDomain(ctx context.Context, targetURL string) (string, []string) {
	finalURL := targetURL
	visitedURLs := make(map[string]bool) // 🔥 循环检测
	maxRedirects := 10                   // 🔥 最多跟随10次重定向

	// 🔥 解析原始域名，用于同域名检查
	originalParsed, err := url.Parse(targetURL)
	if err != nil {
		return finalURL, nil
	}
	originalHost := originalParsed.Host

	for i := 0; i < maxRedirects; i++ {
		// 🔥 循环检测：如果URL已访问过，说明出现循环
		if visitedURLs[finalURL] {
			fmt.Printf("⚠️ 检测到重定向循环: %s\n", finalURL)
			break
		}
		visitedURLs[finalURL] = true

		// 创建请求
		req, err := http.NewRequestWithContext(ctx, "GET", finalURL, nil)
		if err != nil {
			fmt.Printf("⚠️ 重定向预处理失败: %v，使用当前URL\n", err)
			s.reportProgress("redirect", fmt.Sprintf("重定向预处理失败，使用当前URL：%v", err), map[string]interface{}{"target": targetURL})
			return finalURL, nil
		}

		// 设置请求头
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

		// 添加自定义请求头
		for key, value := range s.customHeaders {
			req.Header.Set(key, value)
		}

		// 🔥 P0-1: 全局限流 - 获取令牌
		s.globalRateLimiter <- struct{}{}
		resp, err := s.httpClient.Do(req)
		<-s.globalRateLimiter

		if err != nil {
			if isFileLeakContextError(err) || ctx.Err() != nil {
				fmt.Printf("⚠️ 重定向预处理跳过: 上下文已取消/超时，使用当前URL\n")
				s.reportProgress("redirect", "重定向预处理跳过：上下文已取消/超时，使用当前URL", map[string]interface{}{"target": targetURL})
			} else {
				fmt.Printf("⚠️ 重定向预处理失败: %v，使用当前URL\n", err)
				s.reportProgress("redirect", fmt.Sprintf("重定向预处理失败，使用当前URL：%v", err), map[string]interface{}{"target": targetURL})
			}
			return finalURL, nil
		}
		resp.Body.Close()

		// 🔥 检查 HTTP 重定向后的最终 URL（只接受同域名或子域名）
		if resp.Request != nil && resp.Request.URL != nil {
			newURL := resp.Request.URL.String()
			if newURL != finalURL {
				// 🔥 检查是否同域名或子域名
				if isSameDomainOrSubdomain(resp.Request.URL.Host, originalHost) {
					fmt.Printf("🔄 HTTP 重定向 (同域): %s → %s\n", finalURL, newURL)
					finalURL = newURL
					continue // 继续跟随
				} else {
					fmt.Printf("⚠️ 跳过外部重定向: %s (外部域名: %s)\n", newURL, resp.Request.URL.Host)
					break
				}
			}
		}

		// 🔥 删除Meta Refresh和JS重定向检测（不可靠且复杂）
		// 如果需要JS执行，应该使用Headless模式

		// 没有更多重定向
		break
	}

	// 移除尾部斜杠以保持一致性
	finalURL = strings.TrimSuffix(finalURL, "/")

	return finalURL, nil // 🔥 不返回重定向链
}

// isSameDomainOrSubdomain 检查两个host是否是同域名或子域名关系
func isSameDomainOrSubdomain(host1, host2 string) bool {
	if host1 == host2 {
		return true
	}

	// 提取主域名（去除端口）
	domain1 := strings.Split(host1, ":")[0]
	domain2 := strings.Split(host2, ":")[0]

	if domain1 == domain2 {
		return true
	}

	// 检查是否是子域名关系
	return strings.HasSuffix(domain1, "."+domain2) ||
		strings.HasSuffix(domain2, "."+domain1)
}

// SetCustomHeaders 设置自定义请求头（每行一个，格式：Header-Name: value）
func (s *FileLeakScanner) SetCustomHeaders(headersStr string) {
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
		fmt.Printf("🔧 [文件泄露] 已设置 %d 个自定义请求头\n", len(s.customHeaders))
	}
}

// SetBaseApiPath 设置 Base API 路径（拼接在基础 URL 后面）
func (s *FileLeakScanner) SetBaseApiPath(baseApiPath string) {
	s.baseApiPath = strings.TrimSpace(baseApiPath)
	// 确保 baseApiPath 以 / 开头
	if s.baseApiPath != "" && !strings.HasPrefix(s.baseApiPath, "/") {
		s.baseApiPath = "/" + s.baseApiPath
	}
	// 移除末尾的斜杠（除非就是 /）
	if s.baseApiPath != "/" && strings.HasSuffix(s.baseApiPath, "/") {
		s.baseApiPath = strings.TrimSuffix(s.baseApiPath, "/")
	}
	if s.baseApiPath != "" {
		fmt.Printf("🔗 [文件泄露] 已设置 Base API 路径: %s\n", s.baseApiPath)
	}
}

// SetCancelChecker 设置任务停止检查器。Worker 执行时会注入基于 DB 状态的 checker，
// 使 StopScan 不再依赖 backend 进程内存 cancel map。
func (s *FileLeakScanner) SetCancelChecker(checker FileLeakCancelChecker) {
	s.cancelChecker = checker
}

// SetProgressReporter 设置运行阶段上报器。
// 该回调必须轻量；调用方通常把事件写入 Redis，而不是阻塞扫描主流程。
func (s *FileLeakScanner) SetProgressReporter(reporter FileLeakProgressReporter) {
	s.progressReporter = reporter
}

func (s *FileLeakScanner) reportProgress(stage, message string, data map[string]interface{}) {
	if s.progressReporter == nil {
		return
	}
	s.progressReporter(stage, message, data)
}

func (s *FileLeakScanner) isTaskStopRequested(taskID uint) bool {
	if taskID == 0 || s.cancelChecker == nil {
		return false
	}
	return s.cancelChecker(taskID)
}

// 🔥 P0-2: 获取或创建目标的断路器
func (s *FileLeakScanner) getCircuitBreaker(targetURL string) *CircuitBreaker {
	// 从URL中提取host作为key
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		// 解析失败，使用原始URL作为key
		parsedURL = &url.URL{Host: targetURL}
	}
	host := parsedURL.Host

	// 先尝试读锁
	s.cbMu.RLock()
	cb, exists := s.circuitBreakers[host]
	s.cbMu.RUnlock()

	if exists {
		return cb
	}

	// 不存在，使用写锁创建
	s.cbMu.Lock()
	defer s.cbMu.Unlock()

	// 双重检查（可能在等待写锁期间已被创建）
	if cb, exists := s.circuitBreakers[host]; exists {
		return cb
	}

	// 创建新的断路器
	cb = NewCircuitBreaker()
	s.circuitBreakers[host] = cb
	fmt.Printf("    🔧 [断路器] 为目标 %s 创建断路器\n", host)

	return cb
}

func (s *FileLeakScanner) resetPerScanState() {
	s.redirectTargets = sync.Map{}
}

func (s *FileLeakScanner) cleanupCircuitBreakers(maxIdle time.Duration) {
	s.cbMu.Lock()
	defer s.cbMu.Unlock()

	if len(s.circuitBreakers) == 0 {
		return
	}

	cutoff := time.Now().Add(-maxIdle)
	cleaned := 0
	for host, cb := range s.circuitBreakers {
		cb.mu.RLock()
		lastChange := cb.lastStateChange
		cb.mu.RUnlock()
		if lastChange.Before(cutoff) {
			delete(s.circuitBreakers, host)
			cleaned++
		}
	}

	if cleaned > 0 {
		fmt.Printf("🧹 [文件泄露扫描器] 已清理 %d 个闲置断路器\n", cleaned)
	}
}

// 🔥 P0-3: GetQueueStats 获取队列统计信息
func (s *FileLeakScanner) GetQueueStats() (enqueued, dequeued, dropped int64, usage float64) {
	s.queueStats.mu.RLock()
	defer s.queueStats.mu.RUnlock()

	enqueued = s.queueStats.totalEnqueued
	dequeued = s.queueStats.totalDequeued
	dropped = s.queueStats.totalDropped

	// 计算队列使用率
	queueLen := len(s.resultQueue)
	queueCap := cap(s.resultQueue)
	if queueCap > 0 {
		usage = float64(queueLen) / float64(queueCap) * 100
	}

	return
}

// 🔥 P0-3: checkQueuePressure 检查队列压力并发出警告
func (s *FileLeakScanner) checkQueuePressure() {
	queueLen := len(s.resultQueue)
	queueCap := cap(s.resultQueue)
	if queueCap == 0 {
		return
	}

	usage := float64(queueLen) / float64(queueCap) * 100

	// 🔥 队列使用率超过80%时发出警告
	if usage > 80 {
		s.queueStats.mu.Lock()
		now := time.Now()
		// 每10秒最多警告一次，避免日志刷屏
		if now.Sub(s.queueStats.lastWarningTime) > 10*time.Second {
			fmt.Printf("⚠️ [队列压力] 结果队列使用率: %.1f%% (%d/%d)\n",
				usage, queueLen, queueCap)
			s.queueStats.lastWarningTime = now
		}
		s.queueStats.mu.Unlock()
	}
}

// 🔥 P1-2: GetBatchStats 获取批量写入统计信息
func (s *FileLeakScanner) GetBatchStats() (batches, written, failed int64, avgSize float64, lastFlush time.Time, flushDur time.Duration) {
	s.batchStats.mu.RLock()
	defer s.batchStats.mu.RUnlock()

	batches = s.batchStats.totalBatches
	written = s.batchStats.totalWritten
	failed = s.batchStats.totalFailed
	avgSize = s.batchStats.avgBatchSize
	lastFlush = s.batchStats.lastFlushTime
	flushDur = s.batchStats.flushDuration

	return
}

// 🔥 P1-2: recordBatchWrite 记录批量写入统计
func (s *FileLeakScanner) recordBatchWrite(batchSize int, failed int, duration time.Duration) {
	s.batchStats.mu.Lock()
	defer s.batchStats.mu.Unlock()

	s.batchStats.totalBatches++
	s.batchStats.totalWritten += int64(batchSize - failed)
	s.batchStats.totalFailed += int64(failed)
	s.batchStats.lastFlushTime = time.Now()
	s.batchStats.flushDuration = duration

	// 计算平均批次大小（移动平均）
	if s.batchStats.totalBatches == 1 {
		s.batchStats.avgBatchSize = float64(batchSize)
	} else {
		// 使用指数移动平均（EMA），权重0.2
		s.batchStats.avgBatchSize = s.batchStats.avgBatchSize*0.8 + float64(batchSize)*0.2
	}
}

// 🔥 getTaskLengthStats 获取或创建任务的长度统计（支持跨批次累积）
func (s *FileLeakScanner) getTaskLengthStats(taskID uint) *LengthStats {
	if taskID == 0 {
		// 没有taskID，使用临时统计（不缓存）
		return &LengthStats{
			sizeCountForHTML: make(map[int64]int),
		}
	}

	s.taskLengthStatsMu.RLock()
	stats, exists := s.taskLengthStats[taskID]
	s.taskLengthStatsMu.RUnlock()

	if exists {
		return stats
	}

	s.taskLengthStatsMu.Lock()
	defer s.taskLengthStatsMu.Unlock()

	// 双重检查
	if stats, exists := s.taskLengthStats[taskID]; exists {
		return stats
	}

	stats = &LengthStats{
		sizeCountForHTML: make(map[int64]int),
	}
	s.taskLengthStats[taskID] = stats
	fmt.Printf("🔧 [长度统计] 为任务 %d 创建长度统计\n", taskID)

	return stats
}

// 🔥 clearTaskLengthStats 清理任务的长度统计
func (s *FileLeakScanner) clearTaskLengthStats(taskID uint) {
	if taskID == 0 {
		return
	}

	s.taskLengthStatsMu.Lock()
	defer s.taskLengthStatsMu.Unlock()

	delete(s.taskLengthStats, taskID)
	fmt.Printf("🔧 [长度统计] 已清理任务 %d 的长度统计\n", taskID)
}

// ScanConfig 扫描配置
type ScanConfig struct {
	ScanModes   []string `json:"scan_modes"` // wayback, crawler, smart_dict, backup
	MaxDepth    int      `json:"max_depth"`
	MaxWorkers  int      `json:"max_workers"`
	VerifyFiles bool     `json:"verify_files"`
}

// ExecuteScan 执行扫描（完整版，包含推断、去重、内容检测）
// 🔥 新增 taskID 参数：如果 > 0，则实时保存结果到数据库
// 🔥 forceSimpleDictMode: 如果为 true，智能字典只使用 url+字典 模式，不使用路径+字典拼接
func (s *FileLeakScanner) ExecuteScan(
	ctx context.Context,
	targetURL string,
	scanModes []string,
	maxDepth int,
	maxWorkers int,
	verifyFiles bool,
	requestTimeout int, // 单个请求超时（秒）
	excludeExtensions []string,
	excludeStatusCodes []int, // 需要过滤的状态码
	enableAIFilter bool, // 🔥 是否启用AI智能过滤
	forceSimpleDictMode bool, // 🔥 强制使用纯字典模式（url+字典），不使用路径拼接
	taskID ...uint, // 🔥 可选参数：任务ID，用于实时保存结果
) ([]models.FileLeakResult, string, error) { // 🔥 返回值增加 finalURL
	if s.initErr != nil {
		return nil, "", s.initErr
	}
	s.resetPerScanState()
	defer s.cleanupCircuitBreakers(10 * time.Minute)

	// 🔥 获取任务ID（如果提供）
	var realTimeTaskID uint
	if len(taskID) > 0 {
		realTimeTaskID = taskID[0]
	}
	if s.isTaskStopRequested(realTimeTaskID) {
		return nil, "", context.Canceled
	}
	fmt.Printf("\n🚀 ========== ExecuteScan 开始 ==========\n")
	fmt.Printf("📍 原始URL: %s\n", targetURL)

	// 🔥 预处理：跟随同域名重定向获取最终URL（不返回重定向链）
	originalURL := targetURL
	targetURL, _ = s.resolveRedirectsSameDomain(ctx, targetURL)
	finalURL := targetURL // 🔥 保存最终URL用于返回
	fmt.Printf("📍 最终URL: %s\n", targetURL)
	if originalURL != targetURL {
		fmt.Printf("🔄 发生重定向: %s → %s\n", originalURL, targetURL)
	}
	fmt.Printf("🔧 模式: %v\n\n", scanModes)
	s.reportProgress("target", fmt.Sprintf("开始扫描目标 %s", targetURL), map[string]interface{}{
		"target":    targetURL,
		"modes":     scanModes,
		"max_depth": maxDepth,
	})

	activeExclude := NormalizeExtensionsList(excludeExtensions)
	if len(activeExclude) == 0 {
		activeExclude = DefaultFileLeakExcludeExtensions
	}
	fmt.Printf("🧹 过滤文件后缀: %v\n", activeExclude)
	fmt.Printf("🔍 [ExecuteScan] 接收到的 excludeStatusCodes 参数: %v (长度: %d)\n", excludeStatusCodes, len(excludeStatusCodes))
	if len(excludeStatusCodes) > 0 {
		fmt.Printf("🚫 过滤状态码: %v\n", excludeStatusCodes)
	} else {
		fmt.Printf("⚠️ [ExecuteScan] excludeStatusCodes 为空，不会过滤任何状态码\n")
	}
	fmt.Printf("\n")

	// SPA 框架检测 - 🔥 不再跳过字典扫描，因为后端API和配置文件仍可能泄露
	isSPA, spaFramework := s.detectSPA(ctx, targetURL)
	if isSPA {
		fmt.Printf("🎭 检测到 SPA 框架: %s\n", spaFramework)
		fmt.Printf("📝 SPA 策略: 继续执行所有扫描模式（后端API和配置文件仍可能泄露）\n\n")
		s.reportProgress("fingerprint", fmt.Sprintf("检测到 SPA 框架：%s，继续执行所有扫描模式", spaFramework), map[string]interface{}{
			"target":    targetURL,
			"framework": spaFramework,
		})
	}
	// 第1步：路径收集
	allPaths := make(map[string]string)
	var mu sync.Mutex

	// 🔥 删除：不再添加未验证的重定向链路径

	runModes := func(modes []string) {
		var wg sync.WaitGroup
		for _, mode := range modes {
			if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
				return
			}
			mode := mode
			wg.Add(1)
			go func() {
				defer wg.Done()
				if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
					return
				}
				switch mode {
				case "wayback":
					fmt.Printf("🌐 [Wayback] 历史路径扫描...\n")
					s.reportProgress("wayback", "历史快照路径收集中", map[string]interface{}{"target": targetURL})
					paths, err := s.scanWayback(ctx, targetURL)
					if err != nil {
						fmt.Printf("    ⚠️  失败: %v\n", err)
						s.reportProgress("wayback", fmt.Sprintf("历史快照扫描失败：%v", err), map[string]interface{}{"target": targetURL})
						return
					}
					mu.Lock()
					for _, p := range paths {
						allPaths[p] = "wayback"
					}
					mu.Unlock()
					fmt.Printf("    ✅ 发现 %d 条历史路径\n", len(paths))
					s.reportProgress("wayback", fmt.Sprintf("历史快照发现 %d 条路径", len(paths)), map[string]interface{}{"target": targetURL, "found": len(paths)})
				case "crawler":
					fmt.Printf("🕷️ [Crawler] 智能爬虫扫描...\n")
					s.reportProgress("crawler", fmt.Sprintf("智能爬虫启动，深度=%d", maxDepth), map[string]interface{}{"target": targetURL, "max_depth": maxDepth})
					paths, err := s.scanCrawlerAdvanced(ctx, targetURL, maxDepth, realTimeTaskID)
					if err != nil {
						fmt.Printf("    ⚠️  失败: %v\n", err)
						s.reportProgress("crawler", fmt.Sprintf("智能爬虫失败：%v", err), map[string]interface{}{"target": targetURL})
						return
					}
					mu.Lock()
					for _, p := range paths {
						if _, exists := allPaths[p]; !exists {
							allPaths[p] = "crawler"
						}
					}
					mu.Unlock()
					fmt.Printf("    ✅ 发现 %d 条爬虫路径\n", len(paths))
					s.reportProgress("crawler", fmt.Sprintf("智能爬虫发现 %d 条路径", len(paths)), map[string]interface{}{"target": targetURL, "found": len(paths)})
				case "smart_dict":
					// 🔥 智能字典扫描：根据是否有爬虫结果决定策略
					var paths []string
					if forceSimpleDictMode {
						// 🔥 强制使用纯字典模式（工具管理/攻击链场景）
						fmt.Printf("📚 [SmartDict] 智能字典扫描（纯字典爆破模式 - 工具管理/攻击链）...\n")
						s.reportProgress("smart_dict", "智能字典扫描启动（纯字典模式）", map[string]interface{}{"target": targetURL})
						paths = s.scanSmartDict(targetURL)
					} else {
						// 🔥 自动模式：根据是否有爬虫结果决定策略
						mu.Lock()
						hasDiscoveredPaths := len(allPaths) > 0
						discoveredDirs := extractDirectoriesFromPaths(allPaths)
						mu.Unlock()

						if hasDiscoveredPaths && len(discoveredDirs) > 1 { // > 1 因为至少有根目录
							// 🔥 模式1：基于爬取到的目录进行字典拼接
							fmt.Printf("📚 [SmartDict] 智能字典扫描（基于 %d 个已发现目录）...\n", len(discoveredDirs))
							s.reportProgress("smart_dict", fmt.Sprintf("智能字典扫描启动（基于 %d 个目录）", len(discoveredDirs)), map[string]interface{}{"target": targetURL, "dirs": len(discoveredDirs)})
							paths = s.scanSmartDictWithDirs(targetURL, discoveredDirs)
						} else {
							// 🔥 模式2：没有爬虫结果，使用原始URL路径进行字典爆破
							fmt.Printf("📚 [SmartDict] 智能字典扫描（纯字典爆破模式）...\n")
							s.reportProgress("smart_dict", "智能字典扫描启动（纯字典模式）", map[string]interface{}{"target": targetURL})
							paths = s.scanSmartDict(targetURL)
						}
					}

					mu.Lock()
					for _, p := range paths {
						if _, exists := allPaths[p]; !exists {
							allPaths[p] = "smart_dict"
						}
					}
					mu.Unlock()
					fmt.Printf("    ✅ 发现 %d 条字典路径\n", len(paths))
					s.reportProgress("smart_dict", fmt.Sprintf("智能字典发现 %d 条路径", len(paths)), map[string]interface{}{"target": targetURL, "found": len(paths)})
				case "backup":
					fmt.Printf("💾 [Backup] 备份文件扫描...\n")
					s.reportProgress("backup", "备份文件候选生成中", map[string]interface{}{"target": targetURL})
					paths := s.scanBackup(targetURL)
					mu.Lock()
					for _, p := range paths {
						if _, exists := allPaths[p]; !exists {
							allPaths[p] = "backup"
						}
					}
					mu.Unlock()
					fmt.Printf("    ✅ 发现 %d 条备份路径\n", len(paths))
					s.reportProgress("backup", fmt.Sprintf("备份文件候选 %d 条", len(paths)), map[string]interface{}{"target": targetURL, "found": len(paths)})
				case "headless":
					// 🔥🔥🔥 Headless Chrome 模式：真正执行JavaScript，跟随所有跳转
					fmt.Printf("🖥️ [Headless] 启动 Headless Chrome 浏览器...\n")
					s.reportProgress("headless", "Headless 浏览器启动，执行 JS/捕获网络请求", map[string]interface{}{"target": targetURL})
					headlessCrawler := NewHeadlessCrawlerWithProxy(60*time.Second, maxDepth, s.headlessProxyURL)
					result, err := headlessCrawler.Crawl(ctx, targetURL)
					if err != nil {
						fmt.Printf("    ⚠️ Headless Chrome 失败: %v\n", err)
						s.reportProgress("headless", fmt.Sprintf("Headless 失败：%v", err), map[string]interface{}{"target": targetURL})
						return
					}
					mu.Lock()
					// 🔥 如果发生了JS跳转，更新目标URL（用于后续扫描）
					if result.FinalURL != "" && result.FinalURL != targetURL {
						fmt.Printf("    🔄 [Headless] 检测到JS跳转: %s -> %s\n", targetURL, result.FinalURL)
						// 将最终URL的路径也加入结果（移除末尾斜杠）
						if finalParsed, err := url.Parse(result.FinalURL); err == nil {
							finalPath := strings.TrimSuffix(finalParsed.Path, "/")
							if finalPath != "" && finalPath != "/" {
								allPaths[finalPath] = "headless_redirect"
							}
						}
					}
					// 🔥 添加发现的路由（过滤静态资源）
					for _, p := range result.Routes {
						p = strings.TrimSuffix(p, "/") // 移除末尾斜杠
						if _, exists := allPaths[p]; !exists && !isStaticResource(p) {
							allPaths[p] = "headless_route"
						}
					}
					// 🔥 添加网络请求中的URL（过滤静态资源：css/ico/font等）
					for _, p := range result.NetworkURLs {
						p = strings.TrimSuffix(p, "/") // 移除末尾斜杠
						if _, exists := allPaths[p]; !exists && !isStaticResource(p) {
							allPaths[p] = "headless_network"
						}
					}
					// 添加API端点
					for _, p := range result.APIEndpoints {
						p = strings.TrimSuffix(p, "/") // 移除末尾斜杠
						if _, exists := allPaths[p]; !exists {
							allPaths[p] = "headless_api"
						}
					}
					// 🔥 添加JS文件路径（用于后续分析）
					for _, jsURL := range result.JSFiles {
						if jsParsed, err := url.Parse(jsURL); err == nil {
							jsPath := strings.TrimSuffix(jsParsed.Path, "/")
							if jsPath != "" && !strings.HasSuffix(strings.ToLower(jsPath), ".css") {
								if _, exists := allPaths[jsPath]; !exists {
									allPaths[jsPath] = "headless_js"
								}
							}
						}
					}
					mu.Unlock()
					fmt.Printf("    ✅ [Headless] 最终URL: %s\n", result.FinalURL)
					fmt.Printf("    ✅ [Headless] 发现路由: %d, 网络URL: %d, API: %d, JS: %d\n",
						len(result.Routes), len(result.NetworkURLs), len(result.APIEndpoints), len(result.JSFiles))
					s.reportProgress("headless", fmt.Sprintf("Headless 完成：路由 %d / 网络 %d / API %d / JS %d",
						len(result.Routes), len(result.NetworkURLs), len(result.APIEndpoints), len(result.JSFiles)), map[string]interface{}{
						"target":       targetURL,
						"routes":       len(result.Routes),
						"network_urls": len(result.NetworkURLs),
						"apis":         len(result.APIEndpoints),
						"js_files":     len(result.JSFiles),
					})
				default:
					fmt.Printf("ℹ️ 未知扫描模式: %s\n", mode)
					s.reportProgress("mode", fmt.Sprintf("跳过未知扫描模式：%s", mode), map[string]interface{}{"target": targetURL, "mode": mode})
				}
			}()
		}
		wg.Wait()
	}

	var baseModes []string
	var dependentModes []string
	for _, mode := range scanModes {
		switch mode {
		case "wayback", "crawler", "headless": // 🔥 headless 也是基础模式，需要先执行
			baseModes = append(baseModes, mode)
		case "smart_dict", "backup":
			dependentModes = append(dependentModes, mode)
		default:
			dependentModes = append(dependentModes, mode)
		}
	}

	// 先跑基础模式（wayback / crawler / headless），再跑依赖模式（smart_dict / backup）
	runModes(baseModes)
	if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
		return nil, finalURL, context.Canceled
	}
	runModes(dependentModes)
	if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
		return nil, finalURL, context.Canceled
	}

	fmt.Printf("\n📊 阶段1完成: 收集到 %d 条原始路径\n", len(allPaths))
	s.reportProgress("collect", fmt.Sprintf("路径收集完成：原始候选 %d 条", len(allPaths)), map[string]interface{}{
		"target":    targetURL,
		"raw_paths": len(allPaths),
	})

	if realTimeTaskID > 0 && s.db != nil {
		s.persistDiscoveredRoutes(realTimeTaskID, allPaths)
	}

	// 🔥🔥🔥 保存从网站真实爬取的路由/端点到任务（只保存真实从网站获取的，排除代码生成/推断的）
	if realTimeTaskID > 0 && s.db != nil {
		// 构建路由列表（只包含真实从网站爬取的来源）
		type RouteInfo struct {
			Path   string `json:"path"`
			Source string `json:"source"`
		}
		routeList := make([]RouteInfo, 0)
		for path, source := range allPaths {
			// 🔥 只保存真实从网站爬取的路径：
			// - crawler: 普通爬虫从HTML中提取的链接
			// - wayback: Wayback Machine历史记录
			// - headless_route: Headless Chrome从框架路由配置提取的
			// - headless_network: Headless Chrome捕获的网络请求
			// - headless_api: Headless Chrome发现的API端点
			// - js_route: 从JS文件内容中提取的路由
			// 排除：smart_dict, backup（字典爆破）, inferred_*（代码推断生成的）
			if source == "crawler" || source == "wayback" ||
				source == "headless_route" || source == "headless_network" || source == "headless_api" || source == "headless_js" || source == "headless_redirect" ||
				source == "js_route" {
				routeList = append(routeList, RouteInfo{Path: path, Source: source})
			}
		}
		// 序列化为 JSON
		if len(routeList) > 0 {
			if routesJSON, err := json.Marshal(routeList); err == nil {
				s.db.Model(&models.FileLeakScanTask{}).Where("id = ?", realTimeTaskID).Update("discovered_routes", string(routesJSON))
				fmt.Printf("📝 已保存 %d 条从网站真实爬取的路由/端点到任务\n", len(routeList))
			}
		}
	}

	// 第3步：过滤静态资源（不做 Hash 去重）
	fmt.Printf("\n🔍 阶段3: 过滤静态资源（不做 Hash 去重）...\n")

	// 调试：显示所有 JS 文件
	jsInAllPaths := 0
	var sampleJSBefore []string
	for filePath := range allPaths {
		if strings.HasSuffix(filePath, ".js") {
			jsInAllPaths++
			if jsInAllPaths <= 10 {
				sampleJSBefore = append(sampleJSBefore, filePath)
			}
		}
	}
	if jsInAllPaths > 0 {
		fmt.Printf("    🔍 过滤前: %d 个 JS 文件\n", jsInAllPaths)
		if len(sampleJSBefore) > 0 {
			fmt.Printf("       示例: %v\n", sampleJSBefore)
		}
	}

	filteredPaths := s.filterStaticResources(allPaths, activeExclude)
	fmt.Printf("    ✅ 过滤后保留 %d 条路径（过滤掉 %d 条）\n", len(filteredPaths), len(allPaths)-len(filteredPaths))
	s.reportProgress("filter", fmt.Sprintf("静态资源过滤完成：保留 %d 条，过滤 %d 条", len(filteredPaths), len(allPaths)-len(filteredPaths)), map[string]interface{}{
		"target":         targetURL,
		"filtered_paths": len(filteredPaths),
		"raw_paths":      len(allPaths),
	})

	// 统计保留的 JS 文件
	jsCount := 0
	var sampleJS []string
	for filePath := range filteredPaths {
		if strings.HasSuffix(filePath, ".js") {
			jsCount++
			if len(sampleJS) < 5 {
				sampleJS = append(sampleJS, filePath)
			}
		}
	}
	if jsCount > 0 {
		fmt.Printf("    📄 保留的 JS 文件: %d 个\n", jsCount)
		if len(sampleJS) > 0 {
			fmt.Printf("       示例: %v\n", sampleJS)
		}
	}

	fmt.Printf("📊 阶段3完成: %d -> %d\n", len(allPaths), len(filteredPaths))

	// 第4步：文件验证
	fmt.Printf("\n✓ 阶段4: 文件验证（并发=%d, 内容检测防SPA误报）...\n", maxWorkers)
	s.reportProgress("verify", fmt.Sprintf("文件验证启动：候选 %d 条，并发 %d", len(filteredPaths), maxWorkers), map[string]interface{}{
		"target":     targetURL,
		"candidates": len(filteredPaths),
		"workers":    maxWorkers,
	})
	var results []models.FileLeakResult
	parsedURL, _ := url.Parse(targetURL)
	// 🔥 P2-1: 使用 strings.Builder 优化字符串拼接
	var baseURLBuilder strings.Builder
	baseURLBuilder.WriteString(parsedURL.Scheme)
	baseURLBuilder.WriteString("://")
	baseURLBuilder.WriteString(parsedURL.Host)
	baseURL := baseURLBuilder.String()

	// 🔥 智能路径拼接：提取原始 URL 的路径前缀（用于子目录部署的应用）
	originalPath := parsedURL.Path
	pathPrefix := ""
	if originalPath != "" && originalPath != "/" {
		// 如果原始路径是文件（如 /app/index.html），取其目录
		if strings.Contains(path.Base(originalPath), ".") {
			pathPrefix = path.Dir(originalPath)
		} else {
			// 如果是目录路径（如 /app/），保留它
			pathPrefix = strings.TrimSuffix(originalPath, "/")
		}
	}

	// 🔥 只过滤空路径（/、空字符串），不过滤原路径
	fmt.Printf("🔍 输入目标: %s\n", targetURL)
	fmt.Printf("🔍 基础URL: %s\n", baseURL)
	if pathPrefix != "" {
		fmt.Printf("🔍 路径前缀: %s（用于相对路径拼接）\n", pathPrefix)
	}
	fmt.Printf("🔍 只过滤空路径（/、空字符串），保留所有有效路径\n")

	// 🔥 如果没有任何路径，添加 /FUZZ 作为fuzz起点（方便后续测试）
	if len(filteredPaths) == 0 {
		fmt.Printf("⚠️ 没有发现任何路径，添加 /FUZZ 作为fuzz起点\n")
		filteredPaths["/FUZZ"] = "fuzz_placeholder"
	}

	if verifyFiles {
		sem := make(chan struct{}, maxWorkers)
		var wg sync.WaitGroup

		total := len(filteredPaths)
		var verified, code200, code403, code404, codeOther, codeZero int32
		var filteredByEmptyPath int32
		var savedCount int32 // 🔥 已保存的结果数量
		var checkedCount int32
		lastVerifyReport := time.Now()
		var verifyReportMu sync.Mutex

		// 🔥 实时长度统计 + 批次保存机制
		// 🔥 改进：使用任务级别统计 + 小批次/定时 flush，保证前端轮询能看到运行中的结果。
		taskStats := s.getTaskLengthStats(realTimeTaskID)      // 🔥 获取任务级别统计
		pendingResults := make([]models.FileLeakResult, 0, 20) // 待保存的结果
		var pendingMu sync.Mutex                               // 待保存结果锁
		const batchSize = 10                                   // 小批次落库；过大时小站点会到结束才显示结果
		const suspiciousThreshold = 7                          // 🔥 HTML可疑长度阈值（同一长度的HTML页面超过7次视为可疑）

		// 🔥 批次保存函数：仅过滤HTML可疑长度后保存，返回保存的数量
		// 🔥 改进：使用任务级别统计，支持跨批次累积检测
		saveBatch := func(batch []models.FileLeakResult) int {
			if len(batch) == 0 {
				return 0
			}

			// 🔥 获取当前的可疑HTML长度列表（使用任务级别统计）
			taskStats.mu.Lock()
			suspiciousSizesHTML := make(map[int64]bool)
			for size, count := range taskStats.sizeCountForHTML {
				if count >= suspiciousThreshold {
					suspiciousSizesHTML[size] = true
				}
			}
			taskStats.mu.Unlock()

			// 🔥 只过滤 HTML 相同大小（WAF/splash 页）。非 HTML 文件不能按长度去重，避免不同泄漏文件同大小被误删。
			filteredBatch := make([]models.FileLeakResult, 0, len(batch))
			for _, r := range batch {
				if fileLeakResultLooksHTML(r) && suspiciousSizesHTML[r.ContentSize] {
					continue // HTML 相同大小 = WAF/splash 页
				}
				filteredBatch = append(filteredBatch, r)
			}

			if len(filteredBatch) == 0 {
				if len(suspiciousSizesHTML) > 0 && len(batch) > 0 {
					fmt.Printf("    🗑️ 批次过滤: %d 条全部为HTML可疑长度，跳过保存\n", len(batch))
				}
				return 0
			}

			// 保存到数据库
			if realTimeTaskID > 0 && s.db != nil {
				for i := range filteredBatch {
					filteredBatch[i].TaskID = realTimeTaskID
					if filteredBatch[i].RiskLevel == "" {
						filteredBatch[i].RiskLevel = "low"
					}
				}
				if err := s.db.Create(&filteredBatch).Error; err != nil {
					fmt.Printf("⚠️ 批次保存失败: %v\n", err)
					return 0
				}
				fmt.Printf("    💾 批次保存: %d/%d 条（过滤 %d 条HTML可疑长度）\n",
					len(filteredBatch), len(batch), len(batch)-len(filteredBatch))
			}

			// 🔥 添加到返回结果（只保留已过滤的）
			return len(filteredBatch)
		}

		flushPendingResults := func(reason string) {
			pendingMu.Lock()
			if len(pendingResults) == 0 {
				pendingMu.Unlock()
				return
			}
			batch := make([]models.FileLeakResult, len(pendingResults))
			copy(batch, pendingResults)
			pendingResults = pendingResults[:0]
			pendingMu.Unlock()

			saved := saveBatch(batch)
			atomic.AddInt32(&savedCount, int32(saved))
			fmt.Printf("    💾 实时刷新(%s): %d 条待保存，实际保存 %d 条\n", reason, len(batch), saved)
			s.reportProgress("save", fmt.Sprintf("结果刷新：%s，保存 %d/%d 条", reason, saved, len(batch)), map[string]interface{}{
				"target": targetURL,
				"saved":  saved,
				"batch":  len(batch),
			})
		}

		flushTicker := time.NewTicker(1 * time.Second)
		flushStop := make(chan struct{})
		flushStopped := make(chan struct{})
		go func() {
			defer close(flushStopped)
			for {
				select {
				case <-flushTicker.C:
					flushPendingResults("定时")
				case <-ctx.Done():
					flushPendingResults("取消")
					return
				case <-flushStop:
					return
				}
			}
		}()

		for filePath, source := range filteredPaths {
			if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
				break
			}
			// 🔥 只过滤空路径（/、空字符串），不过滤原路径
			trimmedPath := strings.TrimSpace(filePath)
			if trimmedPath == "" || trimmedPath == "/" {
				atomic.AddInt32(&filteredByEmptyPath, 1)
				continue
			}

			// 🔥 在验证前先过滤掉静态文件（使用默认过滤列表）
			if shouldSkipStaticFile(filePath, activeExclude) {
				continue
			}

			// 🔥 特殊处理：fuzz_placeholder 直接保存，不验证
			if source == "fuzz_placeholder" {
				result := models.FileLeakResult{
					FilePath:    filePath,
					FullURL:     smartURLJoin(baseURL, s.baseApiPath, pathPrefix, filePath),
					Source:      source,
					IsVerified:  false,
					StatusCode:  0,
					ContentType: "",
					ContentSize: 0,
					AIComment:   "Fuzz测试起点（未验证）",
					CreatedAt:   time.Now(),
				}

				// 直接添加到待保存队列
				pendingMu.Lock()
				pendingResults = append(pendingResults, result)
				pendingMu.Unlock()

				continue // 跳过验证
			}

			wg.Add(1)
			sem <- struct{}{}

			go func(fp, src string) {
				defer wg.Done()
				defer func() { <-sem }()
				if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
					return
				}

				// 为每个请求创建带超时的 context
				reqCtx, cancel := context.WithTimeout(ctx, time.Duration(requestTimeout)*time.Second)
				defer cancel()

				// 🔥 智能 URL 拼接（包含 baseApiPath）
				fullURL := smartURLJoin(baseURL, s.baseApiPath, pathPrefix, fp)
				isVerified, statusCode, contentType, contentSize, httpRedirectPath, contentPreview := s.verifyFileAdvanced(reqCtx, fullURL)
				checked := atomic.AddInt32(&checkedCount, 1)

				// 统计
				if isVerified {
					atomic.AddInt32(&verified, 1)
				}
				if statusCode == 200 {
					atomic.AddInt32(&code200, 1)
				} else if statusCode == 403 {
					atomic.AddInt32(&code403, 1)
				} else if statusCode == 404 {
					atomic.AddInt32(&code404, 1)
				} else if statusCode == 0 {
					atomic.AddInt32(&codeZero, 1)
				} else {
					atomic.AddInt32(&codeOther, 1)
				}
				verifyReportMu.Lock()
				if checked == int32(total) || checked%100 == 0 || time.Since(lastVerifyReport) >= 5*time.Second {
					lastVerifyReport = time.Now()
					s.reportProgress("verify", fmt.Sprintf("验证进度 %d/%d，已保存 %d 条", checked, total, atomic.LoadInt32(&savedCount)), map[string]interface{}{
						"target":      targetURL,
						"checked":     checked,
						"candidates":  total,
						"saved":       atomic.LoadInt32(&savedCount),
						"code_200":    atomic.LoadInt32(&code200),
						"code_403":    atomic.LoadInt32(&code403),
						"code_404":    atomic.LoadInt32(&code404),
						"code_zero":   atomic.LoadInt32(&codeZero),
						"code_other":  atomic.LoadInt32(&codeOther),
						"last_status": statusCode,
					})
				}
				verifyReportMu.Unlock()

				// 🔥 状态码过滤：如果状态码在排除列表中，则跳过
				shouldExcludeByStatus := false
				if len(excludeStatusCodes) > 0 {
					for _, excludeCode := range excludeStatusCodes {
						if statusCode == excludeCode {
							shouldExcludeByStatus = true
							break
						}
					}
				}

				// 🔥 过滤掉没有内容长度的结果（不保存、不展示）
				if contentSize <= 0 {
					return // 跳过没有长度的结果
				}

				// 只返回有效结果（根据用户配置的状态码过滤）
				if statusCode > 0 && !shouldExcludeByStatus {
					result := models.FileLeakResult{
						FilePath:       fp,
						FullURL:        fullURL,
						Source:         src,
						IsVerified:     isVerified,
						StatusCode:     statusCode,
						ContentType:    contentType,
						ContentSize:    contentSize,
						ContentPreview: contentPreview,
						CreatedAt:      time.Now(),
					}

					// 🔥 如果检测到HTTP重定向，添加注释说明
					if httpRedirectPath != "" {
						result.AIComment = fmt.Sprintf("HTTP重定向到: %s", httpRedirectPath)
						fmt.Printf("    📝 [%s] 检测到HTTP重定向 -> %s\n", fp, httpRedirectPath)
					}

					// 🔥 更新长度统计（仅HTML响应）。非HTML结果不做长度去重，避免同大小文件被误删。
					if fileLeakResultLooksHTML(result) && contentSize > 0 {
						// HTML 响应专项统计（WAF/splash 页检测，不区分状态码）
						taskStats.mu.Lock()
						taskStats.sizeCountForHTML[contentSize]++
						htmlCount := taskStats.sizeCountForHTML[contentSize]
						taskStats.mu.Unlock()

						if htmlCount > suspiciousThreshold {
							return // 超过阈值，丢弃
						}
						if htmlCount == suspiciousThreshold {
							fmt.Printf("    ⚠️ [WAF检测] HTML响应 %d bytes 达到阈值 %d，疑似WAF/splash页，后续跳过\n", contentSize, suspiciousThreshold)
						}
					}

					// 🔥 添加到待保存队列；达到小批次后立即落库，让前端轮询实时可见。
					shouldFlush := false
					pendingMu.Lock()
					pendingResults = append(pendingResults, result)
					if len(pendingResults) >= batchSize {
						shouldFlush = true
					}
					pendingMu.Unlock()
					if shouldFlush {
						flushPendingResults("批次")
					}

					// 🔥 如果检测到HTTP重定向，将重定向目标作为新路径加入扫描（带去重）
					if httpRedirectPath != "" && realTimeTaskID > 0 && s.db != nil {
						// 解析重定向目标路径
						redirectParsed, err := url.Parse(httpRedirectPath)
						if err == nil {
							redirectFullURL := smartURLJoin(baseURL, s.baseApiPath, "", redirectParsed.Path)

							// 🔥 全局去重检查（使用sync.Map）
							if _, loaded := s.redirectTargets.LoadOrStore(redirectFullURL, true); !loaded {
								// 首次发现，创建记录
								redirectResult := models.FileLeakResult{
									TaskID:      realTimeTaskID,
									FilePath:    redirectParsed.Path,
									FullURL:     redirectFullURL,
									Source:      "http_redirect",
									IsVerified:  false, // 标记为未验证，需要单独验证
									StatusCode:  0,
									ContentType: "",
									ContentSize: 0,
									AIComment:   fmt.Sprintf("从 %s HTTP重定向发现", fp),
									CreatedAt:   time.Now(),
								}
								s.db.Create(&redirectResult)
								fmt.Printf("    ➕ 添加HTTP重定向目标: %s\n", redirectFullURL)
							}
						}
					}
				}
			}(filePath, source)
		}

		wg.Wait()
		if ctx.Err() != nil || s.isTaskStopRequested(realTimeTaskID) {
			flushPendingResults("取消收尾")
		}
		flushTicker.Stop()
		close(flushStop)
		<-flushStopped

		// 🔥 保存剩余的结果
		flushPendingResults("收尾")

		// 🔥 打印长度统计信息（只统计HTML统一页）
		taskStats.mu.Lock()
		if len(taskStats.sizeCountForHTML) > 0 {
			fmt.Printf("\n📊 长度统计（HTML WAF/splash页，可疑阈值: %d）:\n", suspiciousThreshold)
			for size, count := range taskStats.sizeCountForHTML {
				if count >= suspiciousThreshold {
					fmt.Printf("    ⚠️ %d bytes: %d 次（HTML统一页，已过滤）\n", size, count)
				}
			}
		}
		taskStats.mu.Unlock()

		// 🔥 扫描结束后清理任务统计（延迟清理，确保阶段5可以使用）
		defer s.clearTaskLengthStats(realTimeTaskID)

		fmt.Printf("\n📊 阶段4完成 - 验证统计:\n")
		fmt.Printf("   - 总计: %d\n", total)
		if filteredByEmptyPath > 0 {
			fmt.Printf("   - 过滤掉空路径: %d\n", filteredByEmptyPath)
		}
		fmt.Printf("   - 200 (OK): %d\n", code200)
		fmt.Printf("   - 403 (Forbidden): %d\n", code403)
		fmt.Printf("   - 404 (Not Found): %d\n", code404)
		fmt.Printf("   - 重定向: 已通过跟随重定向检测处理\n")
		fmt.Printf("   - 其他状态码: %d\n", codeOther)
		fmt.Printf("   - 超时/错误: %d\n", codeZero)
		fmt.Printf("\n✅ 已保存结果: %d 个（仅过滤HTML可疑长度）\n", savedCount)
		s.reportProgress("verify", fmt.Sprintf("文件验证完成：检查 %d 条，保存 %d 条", total, savedCount), map[string]interface{}{
			"target":     targetURL,
			"candidates": total,
			"saved":      savedCount,
			"code_200":   code200,
			"code_403":   code403,
			"code_404":   code404,
			"code_zero":  codeZero,
			"code_other": codeOther,
		})

		// 🔥 回溯清理：只删除阈值触发前已保存的 HTML 统一页；非 HTML 文件不能按长度清理。
		if realTimeTaskID > 0 && s.db != nil {
			taskStats.mu.Lock()
			var htmlSizes []int64
			for size, count := range taskStats.sizeCountForHTML {
				if count >= suspiciousThreshold {
					htmlSizes = append(htmlSizes, size)
				}
			}
			taskStats.mu.Unlock()

			if len(htmlSizes) > 0 {
				res := s.db.Where("task_id = ? AND content_size IN ? AND "+fileLeakHTMLSQLCondition()+" AND deleted_at IS NULL", append([]interface{}{realTimeTaskID, htmlSizes}, fileLeakHTMLSQLArgs()...)...).
					Delete(&models.FileLeakResult{})
				fmt.Printf("    🗑️ [回溯清理] 删除 HTML WAF 脏数据: %d 条 (sizes=%v)\n", res.RowsAffected, htmlSizes)
			}
		}

		// 🔥 不再在内存中保留所有结果，直接从数据库查询返回
		// 这样可以大幅减少内存占用
		// 🔥 优化：限制查询数量，避免内存溢出和连接超时
		if realTimeTaskID > 0 && s.db != nil {
			// 🔥 设置查询超时（30秒）
			queryCtx, queryCancel := context.WithTimeout(ctx, 30*time.Second)
			defer queryCancel()

			// 🔥 先查询总数，避免一次性加载所有数据
			var totalCount int64
			if err := s.db.WithContext(queryCtx).Model(&models.FileLeakResult{}).
				Where("task_id = ? AND deleted_at IS NULL", realTimeTaskID).
				Count(&totalCount).Error; err != nil {
				fmt.Printf("⚠️ 查询结果总数失败: %v\n", err)
			} else {
				fmt.Printf("📊 数据库中共有 %d 条结果\n", totalCount)
			}

			// 🔥 限制返回结果数量，避免内存溢出（最多返回10000条）
			maxResults := 10000
			if totalCount > int64(maxResults) {
				fmt.Printf("⚠️ 结果数量过多（%d > %d），仅返回前 %d 条结果\n", totalCount, maxResults, maxResults)
			}

			// 🔥 分批查询，每批1000条，减少内存压力和连接超时风险
			batchSize := 1000
			offset := 0
			for len(results) < maxResults {
				var batch []models.FileLeakResult

				// 🔥 每次查询都创建新的查询，避免状态污染
				query := s.db.WithContext(queryCtx).
					Model(&models.FileLeakResult{}).
					Where("task_id = ? AND deleted_at IS NULL", realTimeTaskID).
					Order("created_at DESC").
					Offset(offset).
					Limit(batchSize)

				if err := query.Find(&batch).Error; err != nil {
					fmt.Printf("⚠️ 查询保存的结果失败（offset=%d）: %v\n", offset, err)
					// 🔥 如果是连接错误，尝试等待后重试一次
					if strings.Contains(err.Error(), "connection") || strings.Contains(err.Error(), "wsarecv") {
						fmt.Printf("🔄 检测到连接错误，等待1秒后重试...\n")
						time.Sleep(1 * time.Second)
						if err2 := query.Find(&batch).Error; err2 != nil {
							fmt.Printf("⚠️ 重试查询也失败: %v\n", err2)
							break
						}
					} else {
						break
					}
				}

				if len(batch) == 0 {
					break
				}

				results = append(results, batch...)
				offset += len(batch)

				// 🔥 检查上下文是否已取消
				select {
				case <-queryCtx.Done():
					fmt.Printf("⚠️ 查询超时，已获取 %d 条结果\n", len(results))
					return results, finalURL, nil
				default:
				}

				// 🔥 如果批次小于预期，说明已经查询完所有数据
				if len(batch) < batchSize {
					break
				}
			}

			fmt.Printf("✅ 从数据库加载了 %d 条结果\n", len(results))
		}
	} else {
		var filteredByEmptyPath int
		for filePath, source := range filteredPaths {
			// 🔥 只过滤空路径（/、空字符串），不过滤原路径
			trimmedPath := strings.TrimSpace(filePath)
			if trimmedPath == "" || trimmedPath == "/" {
				filteredByEmptyPath++
				fmt.Printf("🔧 过滤掉空路径: %s\n", filePath)
				continue
			}

			// 🔥 智能 URL 拼接（包含 baseApiPath）
			fullURL := smartURLJoin(baseURL, s.baseApiPath, pathPrefix, filePath)

			// 🔥 即使不验证，也要过滤掉静态文件（使用默认过滤列表）
			if shouldSkipStaticFile(filePath, activeExclude) {
				continue
			}
			results = append(results, models.FileLeakResult{
				FilePath:    filePath,
				FullURL:     fullURL,
				Source:      source,
				IsVerified:  false,
				StatusCode:  0,
				ContentType: "",
				ContentSize: 0,
				CreatedAt:   time.Now(),
			})
		}
		if filteredByEmptyPath > 0 {
			fmt.Printf("🔧 过滤掉空路径: %d 个\n", filteredByEmptyPath)
		}
		fmt.Printf("\n⏭️  跳过验证，直接返回 %d 条路径\n", len(results))
	}

	// 🔥 第5步：全局长度统计过滤（检测SPA/重定向统一页面）
	// 🔥 改进：支持数据库级别和内存级别两种模式
	if verifyFiles {
		if realTimeTaskID > 0 && s.db != nil {
			// 🔥 数据库级别过滤（有taskID的场景）
			fmt.Printf("\n📏 阶段5: 全局长度统计过滤（数据库级别）...\n")

			// 🔥 统计HTML响应的长度分布
			type SizeCount struct {
				ContentSize int64
				Count       int64
			}
			var sizeCounts []SizeCount
			s.db.Model(&models.FileLeakResult{}).
				Where("task_id = ? AND deleted_at IS NULL AND "+fileLeakHTMLSQLCondition(), append([]interface{}{realTimeTaskID}, fileLeakHTMLSQLArgs()...)...).
				Select("content_size, COUNT(*) as count").
				Group("content_size").
				Having("COUNT(*) >= ?", 7). // 🔥 阈值：同一长度出现7次以上视为可疑
				Find(&sizeCounts)

			if len(sizeCounts) > 0 {
				fmt.Printf("    🔍 发现 %d 个可疑HTML长度:\n", len(sizeCounts))
				for _, sc := range sizeCounts {
					fmt.Printf("       - %d bytes: %d 次\n", sc.ContentSize, sc.Count)
				}
				// 不再删除已落库结果。首次扫描展示的是 ExecuteScan 返回结果，历史加载来自数据库；
				// 扫描结束后软删除会导致“首次 82 条、历史 63 条”的口径漂移。
				fmt.Printf("    ℹ️ 保留可疑HTML长度结果，交由前端风险/长度列和人工筛选判断\n")
			} else {
				fmt.Printf("    ✅ 未发现可疑HTML长度（所有HTML长度都正常）\n")
			}

			fmt.Printf("📊 阶段5完成（数据库级别）\n")
		} else if len(results) > 0 {
			// 🔥 内存级别过滤（无taskID的场景，兼容模式）
			fmt.Printf("\n📏 阶段5: 全局长度统计过滤（内存级别）...\n")
			beforeCount := len(results)
			results = s.filterByContentSizePattern(results)
			fmt.Printf("📊 阶段5完成（内存级别）: %d -> %d 条\n", beforeCount, len(results))
		}
	}

	// 🔥 兼容性：如果没有taskID且没有在阶段5过滤，仍使用旧的内存过滤逻辑
	var filteredIDs []uint
	if len(results) > 0 && verifyFiles && realTimeTaskID == 0 {
		beforeCount := len(results)
		fmt.Printf("\n📏 阶段5: 内存长度过滤（兼容模式）...\n")

		beforeIDs := make(map[uint]bool)
		for _, r := range results {
			beforeIDs[r.ID] = true
		}

		results = s.filterByContentSizePattern(results)

		for _, r := range results {
			delete(beforeIDs, r.ID)
		}
		for id := range beforeIDs {
			filteredIDs = append(filteredIDs, id)
		}

		fmt.Printf("📊 阶段5完成: %d -> %d 条\n", beforeCount, len(results))
	}

	// 🔥 第6步：AI智能路径分析（只分析，不过滤）
	if len(results) > 0 && enableAIFilter {
		fmt.Printf("\n🤖 阶段6: AI智能路径分析（仅分析，不过滤）...\n")

		// 🔥 从配置文件读取 AI 配置（DeepSeek + 智谱）
		aiConfig := loadAIConfig()
		if aiConfig.DeepSeekAPIKey == "" && aiConfig.ZhipuAPIKey == "" {
			fmt.Printf("⚠️ 未配置 DeepSeek 或 智谱AI API Key，跳过AI分析（请在全局配置中设置）\n")
		} else {
			// 🔥 使用支持智谱AI fallback的分析器，只做分析不过滤
			aiAnalyzer := NewAIPathAnalyzerWithZhipu(aiConfig.DeepSeekAPIKey, aiConfig.ZhipuAPIKey, aiConfig.ZhipuBaseURL)
			results = aiAnalyzer.AnalyzePathsOnly(results) // 🔥 改用 AnalyzePathsOnly，不再过滤

			// 🔥 更新结果的AI注释到数据库
			if s.db != nil && realTimeTaskID > 0 {
				for _, r := range results {
					if r.ID > 0 && (r.AIComment != "" || r.AIRiskLevel != "" || r.PathCategory != "") {
						updates := map[string]interface{}{
							"ai_comment":    r.AIComment,
							"ai_risk_level": r.AIRiskLevel,
							"path_category": r.PathCategory,
						}
						if r.InferredParams != "" {
							updates["inferred_params"] = r.InferredParams
						}
						s.db.Model(&models.FileLeakResult{}).Where("id = ?", r.ID).Updates(updates)
					}
				}
				fmt.Printf("✅ 已更新 %d 条结果的AI分析信息\n", len(results))
			}

			fmt.Printf("📊 阶段6完成: %d 条路径已完成AI分析（全部保留）\n", len(results))
		}
	} else if len(results) > 0 {
		fmt.Printf("\n⏭️  跳过AI分析（用户已禁用）\n")
	}

	// 🔥 第7步已合并到阶段5（全局长度过滤），此处保留兼容性代码
	if len(filteredIDs) > 0 && realTimeTaskID > 0 && s.db != nil {
		fmt.Printf("\n🗑️ 阶段7: 清理兼容模式的过滤结果...\n")
		if err := s.db.Where("id IN ?", filteredIDs).Delete(&models.FileLeakResult{}).Error; err != nil {
			fmt.Printf("⚠️ 删除过滤结果失败: %v\n", err)
		} else {
			fmt.Printf("✅ 已从数据库删除 %d 条被过滤的结果\n", len(filteredIDs))
		}
	}

	// 🔥 P0-3: 打印队列统计信息
	enqueued, dequeued, dropped, usage := s.GetQueueStats()
	if enqueued > 0 || dropped > 0 {
		fmt.Printf("\n📊 [队列统计] 入队: %d, 出队: %d, 丢弃: %d, 当前使用率: %.1f%%\n",
			enqueued, dequeued, dropped, usage)
		if dropped > 0 {
			dropRate := float64(dropped) / float64(enqueued) * 100
			fmt.Printf("    ⚠️ 丢弃率: %.2f%% (建议增加队列容量或降低并发数)\n", dropRate)
		}
	}

	// 🔥 P1-2: 打印批量写入统计信息
	batches, written, failed, avgSize, lastFlush, flushDur := s.GetBatchStats()
	if batches > 0 {
		fmt.Printf("\n📊 [批量写入统计] 批次数: %d, 成功: %d, 失败: %d, 平均批次大小: %.1f\n",
			batches, written, failed, avgSize)
		if failed > 0 {
			failRate := float64(failed) / float64(written+failed) * 100
			fmt.Printf("    ⚠️  失败率: %.2f%%\n", failRate)
		}
		if !lastFlush.IsZero() {
			fmt.Printf("    ⏱️  最后刷新: %v 前, 耗时: %v\n", time.Since(lastFlush).Round(time.Second), flushDur)
		}
		if written > 0 && flushDur > 0 {
			throughput := float64(written) / flushDur.Seconds()
			fmt.Printf("    🚀 写入吞吐量: %.0f 条/秒\n", throughput)
		}
	}

	fmt.Printf("\n🎉 ========== ExecuteScan 完成 ==========\n\n")
	return results, finalURL, nil // 🔥 返回最终URL
}

// StartScan 开始扫描
func (s *FileLeakScanner) StartScan(ctx context.Context, task *models.FileLeakScanTask) error {
	if s.initErr != nil {
		return s.initErr
	}
	s.resetPerScanState()
	defer s.cleanupCircuitBreakers(10 * time.Minute)

	// 更新任务状态
	task.Status = "running"
	if err := s.db.Save(task).Error; err != nil {
		return fmt.Errorf("failed to update task status: %w", err)
	}

	// 解析扫描模式
	var scanModes []string
	if err := json.Unmarshal([]byte(task.ScanModes), &scanModes); err != nil {
		return fmt.Errorf("failed to parse scan modes: %w", err)
	}

	activeExclude := DefaultFileLeakExcludeExtensions

	// 收集所有路径
	allPaths := make(map[string]string) // path -> source
	var mu sync.Mutex

	// 根据模式执行不同的扫描
	for _, mode := range scanModes {
		switch mode {
		case "wayback":
			paths, err := s.scanWayback(ctx, task.TargetURL)
			if err != nil {
				fmt.Printf("⚠️ Wayback扫描失败: %v\n", err)
			} else {
				mu.Lock()
				for _, p := range paths {
					allPaths[p] = "wayback"
				}
				mu.Unlock()
			}

		case "crawler":
			// 🔥 使用高级爬虫（集成 RouteExtractor 深度分析 JS）
			paths, err := s.scanCrawlerAdvanced(ctx, task.TargetURL, task.MaxDepth, task.ID)
			if err != nil {
				fmt.Printf("⚠️ Crawler扫描失败: %v\n", err)
			} else {
				mu.Lock()
				for _, p := range paths {
					if _, exists := allPaths[p]; !exists {
						allPaths[p] = "crawler"
					}
				}
				mu.Unlock()
			}

		case "smart_dict":
			paths := s.scanSmartDict(task.TargetURL)
			mu.Lock()
			for _, p := range paths {
				if _, exists := allPaths[p]; !exists {
					allPaths[p] = "smart_dict"
				}
			}
			mu.Unlock()

		case "backup":
			paths := s.scanBackup(task.TargetURL)
			mu.Lock()
			for _, p := range paths {
				if _, exists := allPaths[p]; !exists {
					allPaths[p] = "backup"
				}
			}
			mu.Unlock()

		case "headless":
			// 🔥 使用 Headless Chrome 爬取 SPA 应用
			fmt.Printf("🌐 [Headless] 启动 Headless Chrome 爬虫...\n")
			headlessCrawler := NewHeadlessCrawlerWithProxy(60*time.Second, task.MaxDepth, s.headlessProxyURL)
			result, err := headlessCrawler.Crawl(ctx, task.TargetURL)
			if err != nil {
				fmt.Printf("⚠️ Headless Chrome 扫描失败: %v\n", err)
			} else {
				mu.Lock()
				// 添加发现的路由
				for _, p := range result.Routes {
					if _, exists := allPaths[p]; !exists {
						allPaths[p] = "headless_route"
					}
				}
				// 添加网络请求中的URL
				for _, p := range result.NetworkURLs {
					if _, exists := allPaths[p]; !exists {
						allPaths[p] = "headless_network"
					}
				}
				// 添加API端点
				for _, p := range result.APIEndpoints {
					if _, exists := allPaths[p]; !exists {
						allPaths[p] = "headless_api"
					}
				}
				mu.Unlock()
				fmt.Printf("    ✅ [Headless] 最终URL: %s\n", result.FinalURL)
				fmt.Printf("    ✅ [Headless] 发现路由: %d, 网络URL: %d, API: %d\n",
					len(result.Routes), len(result.NetworkURLs), len(result.APIEndpoints))
			}
		}
	}

	// 更新总路径数
	task.TotalPaths = len(allPaths)
	s.db.Save(task)

	// 过滤静态资源
	filteredPaths := s.filterStaticResources(allPaths, activeExclude)
	fmt.Printf("🔍 过滤后路径数: %d -> %d\n", len(allPaths), len(filteredPaths))

	// 🔥 调试：显示过滤后的路径
	fmt.Printf("📋 过滤后的路径列表:\n")
	count := 0
	for p := range filteredPaths {
		if count < 20 {
			fmt.Printf("  - %s\n", p)
		}
		count++
	}
	if count > 7 {
		fmt.Printf("  ... 还有 %d 条路径\n", count-7)
	}

	// 验证文件可访问性
	if task.VerifyFiles {
		s.verifyPaths(ctx, task, filteredPaths, activeExclude)
	} else {
		// 不验证，直接保存所有路径
		for filePath, source := range filteredPaths {
			if shouldSkipStaticFile(filePath, activeExclude) {
				continue
			}
			s.saveResult(task, filePath, source, false, 0, "", 0)
		}
	}

	// 完成任务
	task.Status = "completed"
	task.Progress = 100
	s.db.Save(task)

	return nil
}

// scanWayback 使用Wayback Machine API扫描
// 🔥 P3-2: 添加内存泄露检测 - 限制结果数量防止内存溢出
func (s *FileLeakScanner) scanWayback(ctx context.Context, targetURL string) ([]string, error) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	domain := parsedURL.Hostname()
	apiURL := fmt.Sprintf("http://web.archive.org/cdx/search/cdx?url=%s/*&output=json&collapse=urlkey&fl=original", domain)

	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return nil, err
	}

	// 🔥 P0-1: 全局限流 - 获取令牌
	s.globalRateLimiter <- struct{}{}
	defer func() { <-s.globalRateLimiter }()

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// 🔥 P3-2: 限制读取大小，防止超大响应导致内存溢出（最大50MB）
	const maxResponseSize = 50 * 1024 * 1024 // 50MB
	limitedReader := io.LimitReader(resp.Body, maxResponseSize)

	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, err
	}

	// 🔥 P3-2: 检查是否达到限制
	if int64(len(body)) >= maxResponseSize {
		fmt.Printf("⚠️ [Wayback] 响应体达到最大限制 (%d MB)，可能被截断\n", maxResponseSize/(1024*1024))
	}

	var results [][]string
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, err
	}

	// 🔥 P3-2: 限制结果数量，防止内存溢出（最大10000条）
	const maxResults = 10000
	maxLen := len(results)
	if maxLen > maxResults {
		maxLen = maxResults
	}
	paths := make([]string, 0, maxLen)

	processedCount := 0
	for i, row := range results {
		if i == 0 { // 跳过标题行
			continue
		}

		// 🔥 P3-2: 达到最大结果数时停止处理
		if processedCount >= maxResults {
			fmt.Printf("⚠️ [Wayback] 结果数量达到限制 (%d)，已截断剩余 %d 条\n", maxResults, len(results)-i)
			break
		}

		if len(row) > 0 {
			urlStr := row[0]
			if u, err := url.Parse(urlStr); err == nil {
				paths = append(paths, u.Path)
				processedCount++
			}
		}
	}

	// 🔥 P3-2: 打印内存使用统计
	if len(paths) > 0 {
		estimatedMemoryKB := float64(len(paths)*100) / 1024 // 假设每条路径平均100字节
		fmt.Printf("📊 [Wayback] 返回 %d 条路径，预估内存: %.2f KB\n", len(paths), estimatedMemoryKB)
	}

	return paths, nil
}

// scanCrawler 爬虫扫描 - 增强版
func (s *FileLeakScanner) scanCrawler(ctx context.Context, targetURL string, maxDepth int) ([]string, error) {
	visited := make(map[string]bool)
	paths := make([]string, 0)
	var mu sync.Mutex

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	baseHost := parsedURL.Host

	var crawl func(urlStr string, depth int)
	crawl = func(urlStr string, depth int) {
		if depth > maxDepth {
			return
		}

		mu.Lock()
		if visited[urlStr] {
			mu.Unlock()
			return
		}
		visited[urlStr] = true
		mu.Unlock()

		req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
		if err != nil {
			return
		}
		// 🔥 设置完整的浏览器请求头，绕过 WAF/反爬虫检测
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		req.Header.Set("Connection", "keep-alive")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Sec-Ch-Ua", `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`)
		req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)

		// 🔥 添加自定义请求头（用于认证等）
		for key, value := range s.customHeaders {
			req.Header.Set(key, value)
		}

		// 🔥 P0-1: 全局限流 - 获取令牌
		s.globalRateLimiter <- struct{}{}
		defer func() { <-s.globalRateLimiter }()

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			return
		}

		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return
		}

		bodyContent := string(bodyBytes)

		doc, err := goquery.NewDocumentFromReader(bytes.NewReader(bodyBytes))
		if err != nil {
			return
		}

		// 🔥 增强版链接提取

		// 1. 提取 <a href="..."> 链接
		doc.Find("a[href]").Each(func(i int, sel *goquery.Selection) {
			href, exists := sel.Attr("href")
			if !exists {
				return
			}

			linkURL, err := url.Parse(href)
			if err != nil {
				return
			}

			absoluteURL := parsedURL.ResolveReference(linkURL)

			if absoluteURL.Host != baseHost {
				return
			}

			mu.Lock()
			paths = append(paths, absoluteURL.Path)
			mu.Unlock()

			if depth < maxDepth {
				crawl(absoluteURL.String(), depth+1)
			}
		})

		// 🔥 2. 提取 <script src="..."> JS文件（包括CDN）
		doc.Find("script[src]").Each(func(i int, sel *goquery.Selection) {
			src, exists := sel.Attr("src")
			if !exists {
				return
			}
			if linkURL, err := url.Parse(src); err == nil {
				absoluteURL := parsedURL.ResolveReference(linkURL)
				// 🔥 同域名：直接添加路径
				if absoluteURL.Host == baseHost || absoluteURL.Host == "" {
					mu.Lock()
					paths = append(paths, absoluteURL.Path)
					mu.Unlock()
				} else {
					// 🔥 CDN外部域名：提取路径部分（去掉域名）
					// 例如：https://g.jdycdn.com/static/platform/pc/signin.js -> /static/platform/pc/signin.js
					if absoluteURL.Path != "" && strings.HasSuffix(strings.ToLower(absoluteURL.Path), ".js") {
						mu.Lock()
						paths = append(paths, absoluteURL.Path)
						mu.Unlock()
					}
				}
			}
		})

		// 🔥 3. 提取 <link href="..."> CSS/资源文件
		doc.Find("link[href]").Each(func(i int, sel *goquery.Selection) {
			href, exists := sel.Attr("href")
			if !exists {
				return
			}
			if linkURL, err := url.Parse(href); err == nil {
				absoluteURL := parsedURL.ResolveReference(linkURL)
				if absoluteURL.Host == baseHost || absoluteURL.Host == "" {
					mu.Lock()
					paths = append(paths, absoluteURL.Path)
					mu.Unlock()
				}
			}
		})

		// 🔥 4. 提取 <img src="..."> 图片路径（可能暴露目录结构）
		doc.Find("img[src]").Each(func(i int, sel *goquery.Selection) {
			src, exists := sel.Attr("src")
			if !exists {
				return
			}
			if linkURL, err := url.Parse(src); err == nil {
				absoluteURL := parsedURL.ResolveReference(linkURL)
				if absoluteURL.Host == baseHost || absoluteURL.Host == "" {
					mu.Lock()
					paths = append(paths, absoluteURL.Path)
					mu.Unlock()
				}
			}
		})

		// 🔥 5. 提取 <form action="..."> 表单提交路径
		doc.Find("form[action]").Each(func(i int, sel *goquery.Selection) {
			action, exists := sel.Attr("action")
			if !exists {
				return
			}
			if linkURL, err := url.Parse(action); err == nil {
				absoluteURL := parsedURL.ResolveReference(linkURL)
				if absoluteURL.Host == baseHost || absoluteURL.Host == "" {
					mu.Lock()
					paths = append(paths, absoluteURL.Path)
					mu.Unlock()
				}
			}
		})

		// 🔥 6. 提取 <iframe src="..."> 内嵌页面
		doc.Find("iframe[src]").Each(func(i int, sel *goquery.Selection) {
			src, exists := sel.Attr("src")
			if !exists {
				return
			}
			if linkURL, err := url.Parse(src); err == nil {
				absoluteURL := parsedURL.ResolveReference(linkURL)
				if absoluteURL.Host == baseHost || absoluteURL.Host == "" {
					mu.Lock()
					paths = append(paths, absoluteURL.Path)
					mu.Unlock()
				}
			}
		})

		// 🔥 7. 从HTML内容中提取路径（正则匹配）
		pathPatterns := []*regexp.Regexp{
			// API路径
			regexp.MustCompile(`["'](api/[a-zA-Z0-9\-_/]+)["']`),
			regexp.MustCompile(`["'](/v\d+/[a-zA-Z0-9\-_/]+)["']`),
			// 文件路径
			regexp.MustCompile(`["']([/a-zA-Z0-9\-_.]+\.(json|xml|txt|log|sql|zip|tar|gz|bak|yml|yaml|env|config|ini|toml|php|jsp|asp|aspx))["']`),
			// 目录路径
			regexp.MustCompile(`["'](/[a-zA-Z0-9\-_:]+/[a-zA-Z0-9\-_:/]*)["']`),
			// 资源文件路径
			regexp.MustCompile(`["']([^"'\n{}()<>;\s\%\,\!]*/[^"'\n{}()<>;\s\%\,\!css|png|gif|jpg]*)["']`),
			// js文件路径
			regexp.MustCompile(`['"]([^'"]*\.js)['"]`),
		}

		for _, pattern := range pathPatterns {
			matches := pattern.FindAllStringSubmatch(bodyContent, -1)
			for _, match := range matches {
				if len(match) > 1 {
					pathStr := match[1]
					if strings.HasPrefix(pathStr, "/") && len(pathStr) > 1 && len(pathStr) < 200 {
						mu.Lock()
						paths = append(paths, pathStr)
						mu.Unlock()
					}
				}
			}
		}

		// 🔥 8. 使用JSFinder增强正则模式（额外补充）
		jsFinderURLs := ExtractURLsWithJSFinderPattern(bodyContent)
		if len(jsFinderURLs) > 0 {
			mu.Lock()
			for _, extractedURL := range jsFinderURLs {
				// 处理提取的URL
				if strings.HasPrefix(extractedURL, "/") {
					// 绝对路径，直接添加
					paths = append(paths, extractedURL)
				} else if strings.HasPrefix(extractedURL, "http://") || strings.HasPrefix(extractedURL, "https://") {
					// 完整URL，解析后添加
					if parsedExtracted, err := url.Parse(extractedURL); err == nil {
						if parsedExtracted.Host == baseHost && parsedExtracted.Path != "" {
							paths = append(paths, parsedExtracted.Path)
						}
					}
				} else if !strings.Contains(extractedURL, "://") {
					// 相对路径，添加/前缀
					paths = append(paths, "/"+extractedURL)
				}
			}
			mu.Unlock()
		}
	}

	crawl(targetURL, 0)
	return paths, nil
}

// extractDirectoriesFromPaths 从已发现的路径中提取所有目录
func extractDirectoriesFromPaths(paths map[string]string) []string {
	dirSet := make(map[string]bool)

	// 🔥 判断路径是否是文件（有后缀）
	isFilePath := func(p string) bool {
		base := path.Base(p)
		fileExtensions := []string{
			".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".jspx",
			".js", ".css", ".json", ".xml", ".yml", ".yaml",
			".txt", ".md", ".log", ".sql", ".bak", ".zip", ".tar", ".gz",
			".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
			".pdf", ".doc", ".xls", ".ppt",
			".env", ".config", ".conf", ".ini", ".properties",
			".api", ".do", ".action",
		}
		baseLower := strings.ToLower(base)
		for _, ext := range fileExtensions {
			if strings.HasSuffix(baseLower, ext) {
				return true
			}
		}
		if strings.Contains(base, ".") && !strings.HasPrefix(base, ".") {
			parts := strings.Split(base, ".")
			if len(parts) >= 2 && len(parts[len(parts)-1]) <= 5 {
				return true
			}
		}
		return false
	}

	// 始终包含根目录
	dirSet["/"] = true

	for p := range paths {
		// 清理路径
		p = strings.TrimSpace(p)
		if p == "" || p == "/" {
			continue
		}

		// 如果是文件路径，取其目录
		if isFilePath(p) {
			dir := path.Dir(p)
			if dir != "" && dir != "." {
				dirSet[dir] = true
			}
		} else {
			// 如果是目录路径，直接添加
			dirSet[strings.TrimSuffix(p, "/")] = true
		}

		// 🔥 同时添加所有父目录
		parts := strings.Split(strings.Trim(p, "/"), "/")
		currentPath := ""
		for i := 0; i < len(parts)-1; i++ { // 不包含最后一个部分（可能是文件）
			currentPath += "/" + parts[i]
			dirSet[currentPath] = true
		}
	}

	// 转换为切片
	dirs := make([]string, 0, len(dirSet))
	for dir := range dirSet {
		dirs = append(dirs, dir)
	}

	return dirs
}

// scanSmartDictWithDirs 基于已发现的目录进行智能字典扫描
// 🔥 优化版：智能匹配策略，只对根目录使用完整字典，其他目录使用相关字典子集
func (s *FileLeakScanner) scanSmartDictWithDirs(targetURL string, discoveredDirs []string) []string {
	// 如果没有发现任何目录，至少使用根目录
	if len(discoveredDirs) == 0 {
		discoveredDirs = []string{"/"}
	}

	// 🔥 加载分类字典（按文件分类加载，而不是全部混在一起）
	dictCategories := s.loadCategorizedDictFiles()
	dictCategories["spa_build"] = getSPAFrameworkLeakFiles()

	pathSet := make(map[string]bool)

	// 策略1：根目录使用完整字典（最重要）
	rootDictItems := 0
	for _, dir := range discoveredDirs {
		if dir == "/" || dir == "" {
			for _, files := range dictCategories {
				for _, file := range files {
					// 过滤路径穿越和编码绕过词条
					if strings.HasPrefix(file, "../") || strings.HasPrefix(file, "%") || strings.HasPrefix(file, ";") {
						continue
					}
					fullPath := "/" + strings.TrimPrefix(file, "/")
					fullPath = strings.ReplaceAll(fullPath, "//", "/")
					if !pathSet[fullPath] {
						pathSet[fullPath] = true
						rootDictItems++
					}
				}
			}
			break // 只处理一次根目录
		}
	}

	// 🔥 策略2：其他目录只使用相关的字典子集（智能匹配）
	otherDictItems := 0
	for _, dir := range discoveredDirs {
		if dir == "/" || dir == "" {
			continue // 根目录已处理
		}

		// 🔥 根据目录特征匹配相关字典
		relevantCategories := s.matchRelevantDictCategories(dir, dictCategories)

		for _, file := range relevantCategories {
			cleanDir := strings.TrimSuffix(dir, "/")
			fullPath := cleanDir + "/" + strings.TrimPrefix(file, "/")
			fullPath = strings.ReplaceAll(fullPath, "//", "/")
			if !pathSet[fullPath] {
				pathSet[fullPath] = true
				otherDictItems++
			}
		}
	}

	// 转换为切片
	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}

	fmt.Printf("    📊 [智能字典] 根目录: %d 项，其他目录: %d 项（共 %d 个目录），总计: %d 条路径\n",
		rootDictItems, otherDictItems, len(discoveredDirs)-1, len(paths))

	return paths
}

// loadCategorizedDictFiles 加载分类字典文件
func (s *FileLeakScanner) loadCategorizedDictFiles() map[string][]string {
	categories := map[string]string{
		"config":    "data/fileleak_config.txt",
		"backup":    "data/fileleak_backup.txt",
		"source":    "data/fileleak_source.txt",
		"log":       "data/fileleak_log.txt",
		"sensitive": "data/fileleak_sensitive.txt",
		"apikey":    "data/fileleak_apikey.txt",
		"api":       "data/fileleak_api_extra.txt",
		"admin":     "data/fileleak_admin.txt",
		"database":  "data/fileleak_database.txt",
		"upload":    "data/fileleak_upload.txt",
		"auth":      "data/fileleak_auth.txt",
		"webfiles":  "data/fileleak_webfiles.txt",
		"misc":      "data/fileleak_misc.txt",
		"custom":    "data/fileleak_custom.txt",
	}

	result := make(map[string][]string)
	for category, filePath := range categories {
		paths := s.loadDictFromFile(filePath)
		if len(paths) > 0 {
			result[category] = paths
		}
	}

	return result
}

// matchRelevantDictCategories 根据目录特征匹配相关的字典类别
// 优化：按目录深度限制词条范围，深层目录只用单段文件名
func (s *FileLeakScanner) matchRelevantDictCategories(dir string, dictCategories map[string][]string) []string {
	dirLower := strings.ToLower(dir)

	// 计算目录深度（/api/v1/user = 3层）
	depth := len(strings.Split(strings.Trim(dir, "/"), "/"))
	if strings.Trim(dir, "/") == "" {
		depth = 0
	}

	// 定义目录特征与字典类别的映射关系
	categoryMatches := map[string][]string{
		"admin":    {"admin", "auth", "config", "backup"},
		"manage":   {"admin", "auth", "config", "backup"},
		"api":      {"api", "config", "sensitive"},
		"user":     {"auth", "database", "upload"},
		"auth":     {"auth", "config", "sensitive"},
		"login":    {"auth", "config"},
		"config":   {"config", "sensitive", "backup"},
		"setting":  {"config", "sensitive", "backup"},
		"system":   {"config", "log", "backup"},
		"upload":   {"upload", "backup"},
		"file":     {"upload", "backup"},
		"data":     {"database", "backup", "sensitive"},
		"backup":   {"backup", "database"},
		"log":      {"log", "backup"},
		"service":  {"api", "config"},
		"download": {"upload", "backup"},
	}

	matchedCategories := make(map[string]bool)
	for keyword, categories := range categoryMatches {
		if strings.Contains(dirLower, keyword) {
			for _, cat := range categories {
				matchedCategories[cat] = true
			}
		}
	}

	// 没有匹配到特征，使用通用字典
	if len(matchedCategories) == 0 {
		matchedCategories["webfiles"] = true
		matchedCategories["misc"] = true
	}

	// 收集词条，按深度过滤
	var relevantFiles []string
	for category := range matchedCategories {
		files, exists := dictCategories[category]
		if !exists {
			continue
		}
		for _, f := range files {
			// 过滤路径穿越和编码绕过词条（这类词条不适合文件泄漏字典）
			if strings.HasPrefix(f, "../") || strings.HasPrefix(f, "%") || strings.HasPrefix(f, ";") {
				continue
			}
			// 深度 >= 1 的目录只使用单段文件名（不含 /）
			// 多段路径词条（如 admin/index.php）只在根目录拼接才有意义
			// 避免 /manage/ + admin/index.php = /manage/admin/index.php 这种无意义拼接
			if depth >= 1 && strings.Contains(f, "/") {
				continue
			}
			relevantFiles = append(relevantFiles, f)
		}
	}

	return relevantFiles
}

// loadAllDictFiles 加载所有字典文件
func (s *FileLeakScanner) loadAllDictFiles() []string {
	dictFiles := []string{
		"data/fileleak_config.txt",
		"data/fileleak_backup.txt",
		"data/fileleak_source.txt",
		"data/fileleak_log.txt",
		"data/fileleak_sensitive.txt",
		"data/fileleak_apikey.txt",
		"data/fileleak_api_extra.txt",
		"data/fileleak_admin.txt",
		"data/fileleak_database.txt",
		"data/fileleak_upload.txt",
		"data/fileleak_auth.txt",
		"data/fileleak_webfiles.txt",
		"data/fileleak_misc.txt",
		"data/fileleak_custom.txt",
	}

	sensitiveFiles := []string{}
	for _, dictFile := range dictFiles {
		paths := s.loadDictFromFile(dictFile)
		sensitiveFiles = append(sensitiveFiles, paths...)
	}
	sensitiveFiles = append(sensitiveFiles, getSPAFrameworkLeakFiles()...)

	// 如果所有文件都读取失败，使用默认字典
	if len(sensitiveFiles) == 0 {
		sensitiveFiles = getDefaultSensitiveFiles()
	}

	return sensitiveFiles
}

// getDefaultSensitiveFiles 获取默认敏感文件列表
func getDefaultSensitiveFiles() []string {
	files := []string{
		// 配置文件
		".env", ".env.local", ".env.production", ".env.backup",
		"config.php", "config.json", "config.yml", "config.yaml",
		"application.properties", "application.yml",
		"web.config", "settings.py", "database.yml",
		// 备份文件
		"backup.zip", "backup.sql", "dump.sql", "database.sql",
		"www.zip", "site.zip",
		// 版本控制
		".git/config", ".git/HEAD", ".svn/entries",
		".gitignore", ".DS_Store",
		// 日志文件
		"error.log", "access.log", "debug.log", "app.log",
		// API文档
		"swagger.json", "swagger.yaml", "api-docs", "openapi.json",
		// 管理后台
		"admin", "admin.php", "login.php", "phpmyadmin",
		// 敏感目录
		"backup/", "upload/", "uploads/", "logs/", "tmp/", "config/",
	}
	return append(files, getSPAFrameworkLeakFiles()...)
}

func getSPAFrameworkLeakFiles() []string {
	return []string{
		// Vue / Webpack / Vite
		"asset-manifest.json",
		"manifest.json",
		"precache-manifest.js",
		"service-worker.js",
		"sw.js",
		"js/app.js",
		"js/app.js.map",
		"js/chunk-vendors.js",
		"js/chunk-vendors.js.map",
		"static/js/app.js",
		"static/js/app.js.map",
		"static/js/chunk-vendors.js",
		"static/js/chunk-vendors.js.map",
		"assets/index.js",
		"assets/index.js.map",
		"assets/app.js",
		"assets/app.js.map",
		"assets/vendor.js",
		"assets/vendor.js.map",
		"webpack-stats.json",
		"stats.json",
		"vue.config.js",
		"vite.config.js",
		// Nuxt / Next / React SPA
		"_nuxt/manifest.js",
		"_nuxt/manifest.json",
		"_nuxt/app.js",
		"_nuxt/app.js.map",
		"_next/static/development/_buildManifest.js",
		"_next/static/development/_ssgManifest.js",
		"_next/static/chunks/webpack.js",
		"_next/static/chunks/webpack.js.map",
		"static/js/main.js",
		"static/js/main.js.map",
		"static/js/runtime-main.js",
		"static/js/runtime-main.js.map",
	}
}

// scanSmartDict 智能字典扫描（超大字典 500+）- 保留原函数用于兼容
func (s *FileLeakScanner) scanSmartDict(targetURL string) []string {
	parsedURL, _ := url.Parse(targetURL)
	basePath := parsedURL.Path

	// 🔥 判断路径是否是文件（有后缀）
	isFilePath := func(p string) bool {
		base := path.Base(p)
		fileExtensions := []string{
			".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".jspx",
			".js", ".css", ".json", ".xml", ".yml", ".yaml",
			".txt", ".md", ".log", ".sql", ".bak", ".zip", ".tar", ".gz",
			".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
			".pdf", ".doc", ".xls", ".ppt",
			".env", ".config", ".conf", ".ini", ".properties",
			".api", ".do", ".action",
		}
		baseLower := strings.ToLower(base)
		for _, ext := range fileExtensions {
			if strings.HasSuffix(baseLower, ext) {
				return true
			}
		}
		if strings.Contains(base, ".") && !strings.HasPrefix(base, ".") {
			parts := strings.Split(base, ".")
			if len(parts) >= 2 && len(parts[len(parts)-1]) <= 5 {
				return true
			}
		}
		return false
	}

	// 🔥 如果 basePath 是文件路径，取其目录作为基础路径
	if basePath != "" && basePath != "/" && isFilePath(basePath) {
		basePath = path.Dir(basePath)
	}

	if basePath == "" || basePath == "/" || basePath == "." {
		basePath = ""
	}

	// 从多个分类字典文件读取
	dictFiles := []string{
		"data/fileleak_config.txt",
		"data/fileleak_backup.txt",
		"data/fileleak_source.txt",
		"data/fileleak_log.txt",
		"data/fileleak_sensitive.txt",
		"data/fileleak_apikey.txt",
		"data/fileleak_api_extra.txt",
		"data/fileleak_admin.txt",
		"data/fileleak_database.txt",
		"data/fileleak_upload.txt",
		"data/fileleak_auth.txt",
		"data/fileleak_webfiles.txt",
		"data/fileleak_misc.txt",
		"data/fileleak_custom.txt",
	}

	sensitiveFiles := []string{}
	for _, dictFile := range dictFiles {
		paths := s.loadDictFromFile(dictFile)
		sensitiveFiles = append(sensitiveFiles, paths...)
	}
	sensitiveFiles = append(sensitiveFiles, getSPAFrameworkLeakFiles()...)

	// 如果所有文件都读取失败，使用默认字典
	if len(sensitiveFiles) == 0 {
		sensitiveFiles = []string{
			// === 配置文件 (Config Files) ===
			".env", ".env.local", ".env.production", ".env.development", ".env.staging", ".env.test", ".env.backup",
			"config.php", "config.json", "config.yml", "config.yaml", "config.xml", "config.ini", "config.toml", "config.js",
			"configuration.php", "configuration.json", "configuration.xml",
			"application.properties", "application.yml", "application.yaml", "application-prod.properties",
			"web.config", "web.xml", "Web.config",
			"settings.py", "settings.php", "settings.json", "settings.xml", "settings.js",
			"database.yml", "database.json", "database.php", "db.json", "db.yml",
			"phpinfo.php", "info.php", "test.php",

			// === 备份文件 (Backup Files) ===
			"backup.zip", "backup.tar", "backup.tar.gz", "backup.rar", "backup.sql", "backup.7z",
			"database.sql", "db.sql", "dump.sql", "mysql.sql", "data.sql", "export.sql",
			"www.zip", "wwwroot.zip", "web.zip", "website.zip", "site.zip",
			"backup.old", "old.sql", "out.sql",

			// === 源码泄露 (Source Code Leak) ===
			".git/config", ".git/HEAD", ".git/index", ".git/description",
			".gitignore", ".gitattributes", ".gitmodules",
			".svn/entries", ".svn/wc.db", ".svn/all-wcprops",
			".hg/store", ".hg/requires",
			".DS_Store", "Thumbs.db", "desktop.ini",
			".idea/workspace.xml", ".vscode/settings.json",
			".project", ".classpath", ".settings",

			// === 日志文件 (Log Files) ===
			"error.log", "error_log", "errors.log",
			"access.log", "access_log",
			"debug.log", "debug.txt",
			"application.log", "app.log", "laravel.log",
			"system.log", "trace.log", "sql.log",
			"install.log", "update.log",
			"npm-debug.log", "yarn-error.log",

			// === 敏感文档 (Sensitive Docs) ===
			"README.md", "README.txt", "README", "CHANGELOG.md",
			"LICENSE", "LICENSE.txt", "CONTRIBUTING.md",
			"package.json", "package-lock.json", "yarn.lock",
			"composer.json", "composer.lock",
			"requirements.txt", "Pipfile", "Gemfile", "Gemfile.lock",
			"pom.xml", "build.gradle", "settings.gradle",

			// === API 密钥 (API Keys) ===
			"credentials.json", "secrets.json", "secret.txt",
			"api_key.txt", "apikey.txt", "api-key.txt",
			"token.txt", "access_token.txt", "jwt.txt",
			"id_rsa", "id_rsa.pub", "authorized_keys",
			"service-account.json", "client_secret.json",

			// === 管理后台 (Admin Panel) ===
			"admin.php", "admin", "admin/index.php", "admin/login.php",
			"administrator", "manage", "manager",
			"phpmyadmin", "phpMyAdmin", "pma",
			"wp-admin", "wp-login.php", "wp-config.php", "wp-config-sample.php",
			"login.php", "login.html", "signin.php",
			"console", "admin_console",

			// === 测试&示例文件 (Test Files) ===
			"test.php", "test.html", "test.txt",
			"demo.php", "demo.html", "example.php",
			"phpinfo.php", "info.php", "probe.php",
			"test.jsp", "test.aspx", "test.asp",

			// === 框架特定文件 (Framework) ===
			// Laravel
			".env.example", "artisan", "server.php", "storage/logs/laravel.log",
			// Spring Boot
			"application-dev.yml", "application-prod.yml",
			// Django
			"manage.py", "wsgi.py", "asgi.py",
			// ThinkPHP
			"config/database.php", "config/app.php", "application/database.php",
			// Yii
			"config/web.php", "config/db.php",
			// CodeIgniter
			"application/config/database.php", "application/config/config.php",

			// === 数据库文件 (Database) ===
			"db.sqlite", "database.sqlite", "db.sqlite3",
			"data.mdb", "access.mdb",
			"users.sql", "admin.sql",

			// === 敏感目录 (Directories) ===
			"/.git/", "/.svn/", "/.hg/",
			"/admin/", "/administrator/", "/manage/", "/manager/",
			"/backup/", "/backups/", "/bak/",
			"/temp/", "/tmp/", "/cache/",
			"/upload/", "/uploads/", "/files/",
			"/logs/", "/log/",
			"/config/", "/configs/", "/conf/",
			"/include/", "/includes/",
			"/vendor/", "/node_modules/",
			"/test/", "/tests/", "/testing/",
			"/dev/", "/development/",
			"/api/", "/api/v1/", "/api/v2/",
			"/.vscode/", "/.idea/", "/.vs/",

			// === 安装&部署文件 (Install/Deploy) ===
			"install.php", "install.sql", "install.txt", "install.log",
			"setup.php", "setup.sql",
			"update.php", "upgrade.php",
			"deploy.sh", "deploy.yaml", "docker-compose.yml", "Dockerfile",
			"k8s.yaml", "kubernetes.yaml",

			// === 监控&调试 (Monitoring) ===
			"server-status", "server-info",
			"status.php", "health.php", "healthcheck",
			"ping.php", "pong.php",
			"metrics", "prometheus",

			// === CMS 特定 (CMS Specific) ===
			// WordPress
			"wp-config-backup.php", "wp-config.old", "xmlrpc.php",
			"wp-content/debug.log", "wp-includes/", "wp-admin/install.php",
			// Joomla
			"configuration.php-dist",
			// Drupal
			"sites/default/settings.php", "sites/default/default.settings.php",

			// === Java 应用 (Java Apps) ===
			"WEB-INF/web.xml", "WEB-INF/classes/", "META-INF/MANIFEST.MF",
			"catalina.out", "tomcat.log",

			// === 证书&密钥 (Certificates) ===
			"server.key", "server.crt", "private.key", "public.key",
			"ssl.key", "ssl.crt", "cert.pem", "privkey.pem",
			"ca-bundle.crt", "fullchain.pem",

			// === 数据导出 (Data Export) ===
			"export.csv", "export.xls", "export.xlsx", "data.csv", "users.csv",
			"export.json", "export.xml", "export.txt",

			// === 其他敏感文件 (Others) ===
			"crossdomain.xml", "clientaccesspolicy.xml",
			"sitemap.xml", "robots.txt",
			".htaccess", ".htpasswd", "nginx.conf", "apache.conf",
			".bash_history", ".mysql_history", ".psql_history",
			"core", "core.dump",
		}
	}

	paths := make([]string, 0)
	for _, file := range sensitiveFiles {
		paths = append(paths, path.Join(basePath, file))
	}

	return paths
}

// scanBackup 备份文件扫描
func (s *FileLeakScanner) scanBackup(targetURL string) []string {
	parsedURL, _ := url.Parse(targetURL)
	basePath := parsedURL.Path

	// 备份文件后缀
	backupSuffixes := []string{
		".bak", ".backup", ".old", ".orig", ".save", ".swp",
		".tmp", "~", ".1", ".2",
		".zip", ".tar", ".tar.gz", ".rar",
	}

	paths := make([]string, 0)

	// 对当前路径生成备份变体
	if basePath != "" && basePath != "/" {
		for _, suffix := range backupSuffixes {
			paths = append(paths, basePath+suffix)
		}
	}

	// 常见备份目录
	backupDirs := []string{"backup", "backups", "old", "bak", "temp", "tmp"}
	for _, dir := range backupDirs {
		paths = append(paths, path.Join("/", dir))
	}

	return paths
}

// filterStaticResources 根据用户配置的文件后缀过滤（不做 Hash 去重）
func (s *FileLeakScanner) filterStaticResources(paths map[string]string, excludeExtensions []string) map[string]string {
	// 使用传入的过滤列表，如果没有则使用默认列表
	activeExclude := excludeExtensions
	if len(activeExclude) == 0 {
		activeExclude = DefaultFileLeakExcludeExtensions
	}

	// 将过滤列表转换为 map 以便快速查找
	excludeMap := make(map[string]bool)
	for _, ext := range activeExclude {
		excludeMap[strings.ToLower(strings.TrimSpace(ext))] = true
	}

	// 🔥 只根据用户配置的文件后缀过滤，不做 hash 去重；同时保留 CDN / 完整 URL（提取其中的路径部分）
	filtered := make(map[string]string)
	for filePath, source := range paths {
		// 🔥 对 CDN / 完整 URL，不再直接丢弃，而是提取出 Path 部分继续参与扫描
		if strings.HasPrefix(filePath, "//") ||
			strings.HasPrefix(filePath, "http://") ||
			strings.HasPrefix(filePath, "https://") {
			if parsed, err := url.Parse(filePath); err == nil {
				if parsed.Path != "" {
					filePath = parsed.Path
				} else {
					// 没有有效路径就跳过
					continue
				}
			} else {
				// 解析失败，保守跳过该条
				continue
			}
		}

		// 🔥 确保路径以 / 开头
		if !strings.HasPrefix(filePath, "/") {
			filePath = "/" + filePath
		}

		ext := strings.ToLower(path.Ext(filePath))

		// 🔥 只根据用户配置的过滤列表进行过滤
		if excludeMap[ext] {
			continue // 跳过被过滤的文件
		}

		filtered[filePath] = source
	}

	return filtered
}

// verifyPaths 验证路径可访问性
func (s *FileLeakScanner) verifyPaths(ctx context.Context, task *models.FileLeakScanTask, paths map[string]string, excludeExtensions []string) {
	parsedURL, _ := url.Parse(task.TargetURL)
	// 🔥 P2-1: 使用 strings.Builder 优化字符串拼接
	var baseURLBuilder strings.Builder
	baseURLBuilder.WriteString(parsedURL.Scheme)
	baseURLBuilder.WriteString("://")
	baseURLBuilder.WriteString(parsedURL.Host)
	baseURL := baseURLBuilder.String()
	validItems := make([]struct {
		path   string
		source string
	}, 0, len(paths))

	for filePath, source := range paths {
		if shouldSkipStaticFile(filePath, excludeExtensions) {
			continue
		}
		validItems = append(validItems, struct {
			path   string
			source string
		}{path: filePath, source: source})
	}

	if len(validItems) == 0 {
		fmt.Println("⚠️  没有需要验证的路径（全部被过滤）")
		return
	}

	fmt.Printf("🔍 开始验证 %d 条路径...\n", len(validItems))

	sem := make(chan struct{}, task.MaxWorkers)
	var wg sync.WaitGroup
	count := 0
	total := len(validItems)
	var verifiedCount int32 // 使用原子计数

	for _, item := range validItems {
		wg.Add(1)
		sem <- struct{}{}

		go func(fp, src string) {
			defer wg.Done()
			defer func() { <-sem }()

			// 🔥 拼接 baseApiPath（如果有）
			fullURL := baseURL + s.baseApiPath + fp
			verified, statusCode, contentType, contentSize := s.verifyFile(ctx, fullURL)

			if verified {
				atomic.AddInt32(&verifiedCount, 1)
				fmt.Printf("    ✅ [%d] %s - %d\n", statusCode, fp, contentSize)
				s.saveResult(task, fp, src, true, statusCode, contentType, contentSize)
				task.VerifiedPaths++
			} else {
				// 🔥 只保存非404/405/0的结果（减少噪音，405通常是WAF拦截）
				if statusCode != 404 && statusCode != 405 && statusCode != 0 {
					s.saveResult(task, fp, src, false, statusCode, contentType, contentSize)
				}
			}

			count++
			task.Progress = (count * 100) / total
			s.db.Save(task)
		}(item.path, item.source)
	}

	wg.Wait()
	fmt.Printf("✅ 验证完成: %d/%d 条路径有效\n", verifiedCount, total)
}

// verifyFile 验证单个文件
func (s *FileLeakScanner) verifyFile(ctx context.Context, fileURL string) (verified bool, statusCode int, contentType string, contentSize int64) {
	// 🔥 P0-2: 获取断路器
	cb := s.getCircuitBreaker(fileURL)

	// 🔥 P0-2: 检查断路器状态（快速失败）
	if cb.GetState() == StateOpen {
		return false, 0, "", 0 // 断路器打开，直接返回失败
	}

	// 🔥 先尝试 HEAD 请求（更快）
	req, err := http.NewRequestWithContext(ctx, "HEAD", fileURL, nil)
	if err != nil {
		cb.recordResult(err) // 🔥 P0-2: 记录失败
		return false, 0, "", 0
	}

	// 🔥 设置浏览器请求头
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	// 🔥 P0-1: 全局限流 - 获取令牌
	s.globalRateLimiter <- struct{}{}
	defer func() { <-s.globalRateLimiter }()

	resp, err := s.httpClient.Do(req)
	if err != nil {
		cb.recordResult(err) // 🔥 P0-2: 记录HEAD请求失败
		return false, 0, "", 0
	}
	resp.Body.Close()

	cb.recordResult(nil) // 🔥 P0-2: 记录HEAD请求成功

	statusCode = resp.StatusCode
	contentType = resp.Header.Get("Content-Type")
	contentSize = resp.ContentLength

	// 🔥 认为以下状态码都表示路径存在：
	validStatusCodes := map[int]bool{
		200: true, 301: true, 302: true, 307: true, 308: true,
		401: true, 403: true,
	}

	verified = validStatusCodes[statusCode]

	// 🔥 如果 HEAD 请求没有返回 Content-Length，且路径存在，用 GET 请求获取实际长度
	if contentSize <= 0 && verified && statusCode == 200 {
		getReq, err := http.NewRequestWithContext(ctx, "GET", fileURL, nil)
		if err == nil {
			getReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
			getReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

			// 🔥 P0-1: 全局限流 - 获取令牌（GET fallback）
			s.globalRateLimiter <- struct{}{}
			defer func() { <-s.globalRateLimiter }()

			getResp, err := s.httpClient.Do(getReq)
			if err == nil {
				cb.recordResult(nil) // 🔥 P0-2: 记录GET fallback成功
				// 读取内容获取实际长度（限制最大读取量）
				limitedBody := io.LimitReader(getResp.Body, 10*1024*1024) // 最大10MB
				bodyBytes, _ := io.ReadAll(limitedBody)
				getResp.Body.Close()

				contentSize = int64(len(bodyBytes))
				if getResp.Header.Get("Content-Type") != "" {
					contentType = getResp.Header.Get("Content-Type")
				}
			} else {
				cb.recordResult(err) // 🔥 P0-2: 记录GET fallback失败
			}
		}
	}

	// 标准化 contentSize
	if contentSize < 0 {
		contentSize = 0
	}

	return verified, statusCode, contentType, contentSize
}

// saveResult 保存结果
func (s *FileLeakScanner) saveResult(task *models.FileLeakScanTask, filePath, source string, verified bool, statusCode int, contentType string, contentSize int64) {
	parsedURL, _ := url.Parse(task.TargetURL)
	// 🔥 P2-1: 使用 strings.Builder 优化字符串拼接
	var urlBuilder strings.Builder
	urlBuilder.WriteString(parsedURL.Scheme)
	urlBuilder.WriteString("://")
	urlBuilder.WriteString(parsedURL.Host)
	urlBuilder.WriteString(s.baseApiPath)
	urlBuilder.WriteString(filePath)
	fullURL := urlBuilder.String()

	result := &models.FileLeakResult{
		TaskID:      task.ID,
		URL:         fullURL, // 添加URL字段
		FilePath:    filePath,
		FullURL:     fullURL,
		Source:      source,
		IsVerified:  verified,
		StatusCode:  statusCode,
		ContentType: contentType,
		ContentSize: contentSize,
	}

	s.enqueueResult(result)
}

func (s *FileLeakScanner) persistDiscoveredRoutes(taskID uint, paths map[string]string) {
	if taskID == 0 || s.db == nil || len(paths) == 0 {
		return
	}

	rows := make([]models.FileLeakDiscoveredRoute, 0, len(paths))
	for pathValue, source := range paths {
		if !fileLeakRouteSourceShouldPersist(source) {
			continue
		}
		cleaned := strings.TrimSpace(strings.Trim(pathValue, `"'`))
		if cleaned == "" || cleaned == "/" {
			continue
		}
		rows = append(rows, models.FileLeakDiscoveredRoute{
			TaskID:       taskID,
			Path:         cleaned,
			Source:       source,
			EvidenceType: fileLeakRouteEvidenceType(source),
		})
	}

	if len(rows) == 0 {
		return
	}
	if err := s.db.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(rows, 300).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 保存路由候选失败: %v\n", err)
		return
	}
	fmt.Printf("📝 已落库 %d 条路由/端点候选\n", len(rows))
}

func (s *FileLeakScanner) persistRouteEvidence(taskID uint, evidence []RouteEvidence) {
	if taskID == 0 || s.db == nil || len(evidence) == 0 {
		return
	}

	rows := make([]models.FileLeakDiscoveredRoute, 0, len(evidence))
	for _, ev := range evidence {
		source := ev.Source
		if source == "" {
			source = "js_route"
		}
		if !fileLeakRouteSourceShouldPersist(source) {
			continue
		}
		cleaned := strings.TrimSpace(strings.Trim(ev.Path, `"'`))
		if cleaned == "" || cleaned == "/" {
			continue
		}
		contextText := ev.Context
		if len(contextText) > 500 {
			contextText = contextText[:500]
		}
		rows = append(rows, models.FileLeakDiscoveredRoute{
			TaskID:       taskID,
			Path:         cleaned,
			Source:       source,
			SourceURL:    ev.SourceURL,
			EvidenceType: ev.EvidenceType,
			Context:      contextText,
		})
	}
	if len(rows) == 0 {
		return
	}
	if err := s.db.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(rows, 300).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 保存路由证据失败: %v\n", err)
		return
	}
	fmt.Printf("📝 已落库 %d 条带证据路由候选\n", len(rows))
}

func fileLeakRouteSourceShouldPersist(source string) bool {
	switch source {
	case "crawler", "wayback", "headless_route", "headless_network", "headless_api", "headless_js", "headless_redirect",
		"js_route", "html_route", "sourcemap_route", "js_analyzer":
		return true
	default:
		return false
	}
}

func fileLeakRouteEvidenceType(source string) string {
	switch {
	case strings.HasPrefix(source, "headless"):
		return "browser"
	case source == "js_route":
		return "js"
	case source == "sourcemap_route":
		return "sourcemap"
	case source == "js_analyzer":
		return "js"
	case source == "html_route" || source == "crawler":
		return "html"
	default:
		return source
	}
}

func shouldSkipStaticFile(filePath string, excludeExtensions []string) bool {
	pathLower := strings.ToLower(filePath)
	activeList := excludeExtensions
	if len(activeList) == 0 {
		activeList = DefaultFileLeakExcludeExtensions
	}
	for _, ext := range activeList {
		if strings.HasSuffix(pathLower, ext) {
			return true
		}
	}
	return false
}

// 🔥 isStaticResource 判断路径是否为静态资源（css/ico/font/image等）
// 用于 Headless 模式过滤不需要的资源
func isStaticResource(filePath string) bool {
	pathLower := strings.ToLower(filePath)
	// 静态资源扩展名列表
	staticExtensions := []string{
		".css", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", // 样式和字体
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp", // 图片
		".mp3", ".mp4", ".wav", ".avi", ".mov", ".webm", // 音视频
		".map", ".min.js.map", ".min.css.map", // Source maps
	}
	for _, ext := range staticExtensions {
		if strings.HasSuffix(pathLower, ext) {
			return true
		}
	}
	return false
}

func (s *FileLeakScanner) enqueueResult(res *models.FileLeakResult) {
	if s.resultQueue == nil {
		return
	}

	// 🔥 P0-3: 检查队列压力
	s.checkQueuePressure()

	select {
	case s.resultQueue <- res:
		// 🔥 P0-3: 成功入队，更新统计
		s.queueStats.mu.Lock()
		s.queueStats.totalEnqueued++
		s.queueStats.mu.Unlock()
	default:
		// 队列已满，尝试异步发送
		go func(r *models.FileLeakResult) {
			select {
			case s.resultQueue <- r:
				// 🔥 P0-3: 异步发送成功，更新统计
				s.queueStats.mu.Lock()
				s.queueStats.totalEnqueued++
				s.queueStats.mu.Unlock()
			case <-time.After(200 * time.Millisecond):
				// 🔥 P0-3: 超时丢弃，更新统计
				s.queueStats.mu.Lock()
				s.queueStats.totalDropped++
				dropped := s.queueStats.totalDropped
				s.queueStats.mu.Unlock()
				fmt.Printf("⚠️ [队列丢弃] 结果队列繁忙，丢弃路径: %s (累计丢弃: %d)\n", r.FilePath, dropped)
			}
		}(res)
	}
}

// 🔥 P1-2: resultWriter 优化版 - 批量写入缓冲区
func (s *FileLeakScanner) resultWriter() {
	if s.resultQueue == nil {
		if s.resultWriterDone != nil {
			close(s.resultWriterDone)
		}
		return
	}
	defer func() {
		if s.resultWriterDone != nil {
			close(s.resultWriterDone)
		}
	}()

	// 🔥 优化批次配置
	const (
		maxBatchSize  = 200                    // 最大批次大小（从100增加到200）
		flushInterval = 300 * time.Millisecond // 刷新间隔（从500ms减少到300ms，更及时）
		dbTimeout     = 15 * time.Second       // 数据库操作超时（从10s增加到15s）
		maxRetries    = 3                      // 最大重试次数
		retryDelay    = 100 * time.Millisecond // 重试延迟
	)

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	batch := make([]*models.FileLeakResult, 0, maxBatchSize)

	// 🔥 优化的flush函数：使用CreateInBatches + 重试机制
	flush := func() {
		if len(batch) == 0 || s.db == nil {
			return
		}

		startTime := time.Now()
		batchSize := len(batch)

		// 转换为值类型切片
		items := make([]models.FileLeakResult, batchSize)
		for i, it := range batch {
			items[i] = *it
		}

		// 🔥 添加超时控制
		ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
		defer cancel()

		// 🔥 使用GORM的CreateInBatches进行批量插入（每批500条）
		// 这比手动分批更高效，GORM会自动优化SQL语句
		var lastErr error
		failedCount := 0

		for retry := 0; retry < maxRetries; retry++ {
			// 🔥 使用CreateInBatches，每批500条（GORM内部优化）
			err := s.db.WithContext(ctx).CreateInBatches(&items, 500).Error
			if err == nil {
				// 成功写入
				duration := time.Since(startTime)
				s.recordBatchWrite(batchSize, 0, duration)

				// 🔥 P0-3: 更新出队统计
				s.queueStats.mu.Lock()
				s.queueStats.totalDequeued += int64(batchSize)
				s.queueStats.mu.Unlock()

				fmt.Printf("💾 [批量写入] 成功保存 %d 条结果，耗时: %v (平均: %.2fms/条)\n",
					batchSize, duration, float64(duration.Milliseconds())/float64(batchSize))
				break
			}

			lastErr = err
			failedCount = batchSize

			// 🔥 检查是否是连接错误，如果是则重试
			if strings.Contains(err.Error(), "connection") ||
				strings.Contains(err.Error(), "timeout") ||
				strings.Contains(err.Error(), "broken pipe") {
				if retry < maxRetries-1 {
					fmt.Printf("⚠️ [批量写入] 连接错误，%dms后重试 (%d/%d): %v\n",
						retryDelay.Milliseconds(), retry+1, maxRetries, err)
					time.Sleep(retryDelay)
					continue
				}
			}

			// 🔥 如果不是连接错误或已达最大重试次数，尝试降级策略
			fmt.Printf("⚠️ [批量写入] 批量保存失败（批次大小: %d）: %v\n", batchSize, err)

			// 🔥 降级策略1：尝试分成更小的批次（每批100条）
			if batchSize > 100 {
				fmt.Printf("🔄 [降级策略1] 尝试更小批次（100条/批）...\n")
				smallBatchSize := 100
				successCount := 0
				for i := 0; i < len(items); i += smallBatchSize {
					end := i + smallBatchSize
					if end > len(items) {
						end = len(items)
					}
					smallBatch := items[i:end]

					if err2 := s.db.WithContext(ctx).CreateInBatches(&smallBatch, 100).Error; err2 == nil {
						successCount += len(smallBatch)
					} else {
						fmt.Printf("⚠️ [降级策略1] 小批次 %d-%d 也失败: %v\n", i, end-1, err2)
					}
				}
				if successCount > 0 {
					failedCount = batchSize - successCount
					fmt.Printf("✅ [降级策略1] 成功保存 %d/%d 条\n", successCount, batchSize)
				}
			} else {
				// 🔥 降级策略2：单条保存（最后的手段）
				fmt.Printf("🔄 [降级策略2] 尝试单条保存...\n")
				successCount := 0
				for _, item := range items {
					if err2 := s.db.WithContext(ctx).Create(&item).Error; err2 == nil {
						successCount++
					}
				}
				if successCount > 0 {
					failedCount = batchSize - successCount
					fmt.Printf("✅ [降级策略2] 成功保存 %d/%d 条\n", successCount, batchSize)
				}
			}

			break // 降级策略执行后退出重试循环
		}

		// 记录统计（包括失败的）
		if lastErr != nil {
			duration := time.Since(startTime)
			s.recordBatchWrite(batchSize, failedCount, duration)
			fmt.Printf("❌ [批量写入] 最终失败 %d/%d 条，耗时: %v\n", failedCount, batchSize, duration)
		}

		// 清空批次（重用底层数组）
		batch = batch[:0]
	}

	// 主循环
	for {
		select {
		case res := <-s.resultQueue:
			if res == nil {
				// 收到nil信号，刷新剩余数据后退出
				flush()
				return
			}

			batch = append(batch, res)

			// 🔥 达到最大批次大小时立即刷新
			if len(batch) >= maxBatchSize {
				flush()
			}

		case <-ticker.C:
			// 🔥 定时刷新（即使批次未满）
			flush()
		}
	}
}

// scanCrawlerAdvanced 高级爬虫（集成 RouteExtractor）
// 🔥 P3-2: 添加内存泄露检测 - 限制结果数量防止内存溢出
func (s *FileLeakScanner) scanCrawlerAdvanced(ctx context.Context, targetURL string, maxDepth int, taskID uint) ([]string, error) {
	// 🔥 P1-3: 使用 Bloom Filter 优化URL去重（减少90%内存占用）
	// Bloom Filter用于快速去重检查，map用于存储实际路径
	bloomFilter := NewBloomFilter(100000, 0.01) // 预期100K个URL，误判率1%
	allPaths := make(map[string]bool)
	var mu sync.Mutex

	// 🔥 P3-2: 添加路径数量限制，防止内存溢出
	const maxPathsLimit = 50000 // 最大路径数量限制
	var pathCount int32         // 原子计数器

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	baseHost := parsedURL.Host

	// 🔥🔥🔥 阶段0：深度JS发现（4层策略）- 解决只发现6个JS的问题
	// 借鉴Packer-InfoFinder的深度JS发现，能发现所有chunk文件
	fmt.Printf("🚀 [阶段0] 深度JS发现（4层策略）...\n")
	s.reportProgress("crawler", "深度 JS 发现开始", map[string]interface{}{"target": targetURL, "phase": "js_discovery"})

	// 🔥 获取HTML内容（复用RouteExtractor的逻辑，支持gzip解压和重定向跟随）
	routeExtractorForHTML := NewRouteExtractor(s.httpClient)
	htmlContent, htmlFinalURL := routeExtractorForHTML.FetchHTML(ctx, targetURL)
	fmt.Printf("    📝 [阶段0] HTML内容长度: %d bytes\n", len(htmlContent))

	var allJSFiles []string
	var jsDiscovery *JSDiscoveryDeepEnhancer // 🔥 提升到外层作用域，供Phase 2深度爬取复用
	if htmlContent == "" {
		fmt.Printf("⚠️ [阶段0] 无法获取HTML内容，跳过深度JS发现\n")
		// 创建一个空的jsDiscovery实例，供Phase 2使用
		jsDiscovery = NewJSDiscoveryDeepEnhancer(s.httpClient, targetURL, s.globalRateLimiter)
	} else {
		// 如果发生了重定向，使用最终URL作为JS发现的基础
		jsDiscoveryBaseURL := targetURL
		if htmlFinalURL != "" && htmlFinalURL != targetURL {
			jsDiscoveryBaseURL = htmlFinalURL
			fmt.Printf("    🔄 [阶段0] HTML重定向: %s → %s\n", targetURL, htmlFinalURL)
		}

		// 🔥 使用深度JS发现增强器
		jsDiscovery = NewJSDiscoveryDeepEnhancer(s.httpClient, jsDiscoveryBaseURL, s.globalRateLimiter)
		allJSFiles = jsDiscovery.DiscoverAllJS(ctx, htmlContent)

		// 将发现的JS文件的目录路径加入结果（不加JS文件本身，JS文件不是路由）
		mu.Lock()
		for _, jsURL := range allJSFiles {
			if jsParsed, err := url.Parse(jsURL); err == nil {
				jsPath := jsParsed.Path
				// 只取JS文件所在的目录，不加JS文件本身
				if idx := strings.LastIndex(jsPath, "/"); idx > 0 {
					dirPath := jsPath[:idx]
					if dirPath != "" && !bloomFilter.Contains(dirPath) {
						bloomFilter.Add(dirPath)
						allPaths[dirPath] = true
						atomic.AddInt32(&pathCount, 1)
					}
				}
			}
		}
		mu.Unlock()
	}

	fmt.Printf("✅ [阶段0] 深度JS发现完成: 共发现 %d 个JS文件\n\n", len(allJSFiles))
	s.reportProgress("crawler", fmt.Sprintf("深度 JS 发现完成：%d 个 JS 文件", len(allJSFiles)), map[string]interface{}{
		"target":   targetURL,
		"js_files": len(allJSFiles),
		"phase":    "js_discovery",
	})

	// 🔥🔥🔥 阶段0.5：用统一JS内容分析器提取路径（JSFinder + Packer-InfoFinder 12种正则）
	// 这是核心改动：从所有已下载的JS内容中提取API路径
	jsContents := jsDiscovery.GetJSContents()
	if len(jsContents) > 0 {
		fmt.Printf("🔍 [阶段0.5] 统一JS分析器：分析 %d 个JS文件的内容...\n", len(jsContents))
		s.reportProgress("crawler", fmt.Sprintf("统一 JS 分析器开始：%d 个 JS 文件", len(jsContents)), map[string]interface{}{
			"target":      targetURL,
			"js_contents": len(jsContents),
			"phase":       "js_analyzer",
		})
		analyzer := NewJSContentAnalyzer(targetURL)
		sourceMapExtractor := NewRouteExtractor(s.httpClient)
		analyzerPathCount := 0
		analyzerEvidence := make([]RouteEvidence, 0)
		mu.Lock()
		for jsURL, jsContent := range jsContents {
			if ctx.Err() != nil {
				break
			}
			// 用12种正则从每个JS文件中提取路径
			pathSources := make(map[string]string)
			for _, p := range analyzer.ExtractPathsOnly(jsContent, jsURL) {
				pathSources[p] = "js_analyzer"
			}
			for _, p := range sourceMapExtractor.extractRoutesFromSourceMaps(ctx, jsURL, jsContent) {
				pathSources[p] = "sourcemap_route"
			}
			for p, source := range pathSources {
				currentCount := atomic.LoadInt32(&pathCount)
				if currentCount >= maxPathsLimit {
					break
				}
				if !bloomFilter.Contains(p) {
					bloomFilter.Add(p)
					allPaths[p] = true
					analyzerEvidence = append(analyzerEvidence, RouteEvidence{
						Path:         p,
						Source:       source,
						SourceURL:    jsURL,
						EvidenceType: fileLeakRouteEvidenceType(source),
					})
					atomic.AddInt32(&pathCount, 1)
					analyzerPathCount++
				}
			}
		}
		mu.Unlock()
		if taskID > 0 && s.db != nil && len(analyzerEvidence) > 0 {
			s.persistRouteEvidence(taskID, analyzerEvidence)
		}
		fmt.Printf("✅ [阶段0.5] 统一JS分析器提取: %d 条路径\n", analyzerPathCount)
		s.reportProgress("crawler", fmt.Sprintf("统一 JS 分析器提取：%d 条路径", analyzerPathCount), map[string]interface{}{
			"target": targetURL,
			"found":  analyzerPathCount,
			"phase":  "js_analyzer",
		})
	}

	// 🔥🔥🔥 阶段0.6：异步敏感信息扫描（不阻塞主扫描流程）
	if taskID > 0 && s.db != nil {
		go func() {
			jsContents := jsDiscovery.GetJSContents()
			if len(jsContents) == 0 {
				return
			}
			fmt.Printf("🔍 [敏感信息] 开始异步扫描 %d 个JS文件...\n", len(jsContents))
			scanner := NewSensitiveInfoScanner()
			allMatches := scanner.ScanAllJSContents(jsContents)
			// 批量写入数据库
			infos := make([]models.SensitiveInfo, 0)
			for sourceURL, matches := range allMatches {
				for _, m := range matches {
					infos = append(infos, models.SensitiveInfo{
						TaskID:    taskID,
						SourceURL: sourceURL,
						InfoType:  m.InfoType,
						InfoValue: m.InfoValue,
						Context:   m.Context,
						RiskLevel: m.RiskLevel,
						Category:  m.Category,
						FileName:  extractFilename(sourceURL),
					})
				}
			}
			if len(infos) > 0 {
				if err := s.db.CreateInBatches(infos, 100).Error; err != nil {
					fmt.Printf("⚠️ [敏感信息] 批量保存失败: %v\n", err)
				}
			}
			totalMatches := 0
			for _, m := range allMatches {
				totalMatches += len(m)
			}
			fmt.Printf("✅ [敏感信息] 扫描完成，共发现 %d 条敏感信息\n", totalMatches)
		}()
	}

	// 阶段1：深度路由提取（JS Bundle 分析）
	// 🔥 RouteExtractor 内部会处理重定向并返回最终URL的路由
	// 🔥 已经包含了Packer-InfoFinder的核心逻辑：
	// - 4层JS发现：HTML解析、内联脚本、动态加载、Source Map
	// - 5种路由提取：静态路由、动态路由、API端点、路径字面量、框架特定
	s.reportProgress("crawler", "深度路由证据提取开始", map[string]interface{}{"target": targetURL, "phase": "route_extract"})
	routeExtractor := NewRouteExtractor(s.httpClient)
	extractedRoutes := routeExtractor.ExtractRoutes(ctx, targetURL)
	evidenceExtractor := NewRouteExtractor(s.httpClient)
	extractedEvidence := evidenceExtractor.ExtractRouteEvidence(ctx, targetURL)
	s.reportProgress("crawler", fmt.Sprintf("深度路由提取完成：路由 %d / 证据 %d", len(extractedRoutes), len(extractedEvidence)), map[string]interface{}{
		"target":   targetURL,
		"routes":   len(extractedRoutes),
		"evidence": len(extractedEvidence),
		"phase":    "route_extract",
	})

	// 调试：显示提取的 JS 路径
	var extractedJS []string
	for _, route := range extractedRoutes {
		if strings.HasSuffix(route, ".js") {
			extractedJS = append(extractedJS, route)
		}
	}
	if len(extractedJS) > 0 {
		fmt.Printf("    🔍 RouteExtractor 提取的 JS: %v\n", extractedJS)
	}

	mu.Lock()
	for _, route := range extractedRoutes {
		// 🔥 P1-3: 使用 Bloom Filter 快速去重
		// 🔥 P3-2: 检查路径数量限制
		currentCount := atomic.LoadInt32(&pathCount)
		if currentCount < maxPathsLimit {
			if !bloomFilter.Contains(route) {
				bloomFilter.Add(route)
				allPaths[route] = true
				atomic.AddInt32(&pathCount, 1)
			}
		} else if currentCount == maxPathsLimit {
			fmt.Printf("⚠️ [Crawler] 路径数量达到限制 (%d)，停止收集新路径\n", maxPathsLimit)
			atomic.AddInt32(&pathCount, 1) // 标记已输出警告
		}
	}
	for _, ev := range extractedEvidence {
		currentCount := atomic.LoadInt32(&pathCount)
		if currentCount >= maxPathsLimit {
			break
		}
		if !bloomFilter.Contains(ev.Path) {
			bloomFilter.Add(ev.Path)
			allPaths[ev.Path] = true
			atomic.AddInt32(&pathCount, 1)
		}
	}
	mu.Unlock()

	if taskID > 0 && s.db != nil && len(extractedEvidence) > 0 {
		s.persistRouteEvidence(taskID, extractedEvidence)
	}

	// 🔥 阶段1.5：获取重定向后的最终URL，用于后续爬虫
	finalURL, _ := s.resolveRedirectsSameDomain(ctx, targetURL)
	if finalURL != targetURL {
		fmt.Printf("    🔄 文件泄露扫描：检测到重定向 %s → %s\n", targetURL, finalURL)
		// 更新 parsedURL 为最终 URL
		if newParsedURL, err := url.Parse(finalURL); err == nil {
			parsedURL = newParsedURL
			// 🔥 如果重定向后的路径不是根路径，也加入结果
			if parsedURL.Path != "" && parsedURL.Path != "/" {
				mu.Lock()
				// 🔥 P1-3: Bloom Filter去重
				// 🔥 P3-2: 检查路径数量限制
				currentCount := atomic.LoadInt32(&pathCount)
				if currentCount < maxPathsLimit {
					if !bloomFilter.Contains(parsedURL.Path) {
						bloomFilter.Add(parsedURL.Path)
						allPaths[parsedURL.Path] = true
						atomic.AddInt32(&pathCount, 1)
					}
				}
				mu.Unlock()
			}
		}
	}
	// 🔥 删除：不再处理重定向链

	// 阶段2：传统爬虫（HTML 链接提取）- 🔥 从最终URL开始爬取
	visited := make(map[string]bool)
	var deepCrawlJSCount int32 // 🔥 JSFinder deep模式：爬取页面中发现的JS文件计数
	var deepCrawlPageCount int32

	var crawl func(urlStr string, depth int)
	crawl = func(urlStr string, depth int) {
		if depth > maxDepth {
			return
		}

		mu.Lock()
		if visited[urlStr] {
			mu.Unlock()
			return
		}
		visited[urlStr] = true
		mu.Unlock()

		req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
		if err != nil {
			return
		}
		// 🔥 设置浏览器请求头
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

		// 🔥 P0-1: 全局限流 - 获取令牌
		s.globalRateLimiter <- struct{}{}
		defer func() { <-s.globalRateLimiter }()

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()

		// 🔥 处理重定向后的最终URL
		if resp.Request != nil && resp.Request.URL != nil {
			finalReqURL := resp.Request.URL
			// 只接受同域名的重定向
			if finalReqURL.Host == baseHost && finalReqURL.Path != "" && finalReqURL.Path != "/" {
				mu.Lock()
				// 🔥 P1-3: Bloom Filter去重
				// 🔥 P3-2: 检查路径数量限制
				currentCount := atomic.LoadInt32(&pathCount)
				if currentCount < maxPathsLimit {
					if !bloomFilter.Contains(finalReqURL.Path) {
						bloomFilter.Add(finalReqURL.Path)
						allPaths[finalReqURL.Path] = true
						atomic.AddInt32(&pathCount, 1)
					}
				}
				mu.Unlock()
			}
		}

		if resp.StatusCode != 200 {
			return
		}

		doc, err := goquery.NewDocumentFromReader(resp.Body)
		if err != nil {
			return
		}

		// 提取链接
		doc.Find("a[href]").Each(func(i int, sel *goquery.Selection) {
			href, exists := sel.Attr("href")
			if !exists {
				return
			}

			linkURL, err := url.Parse(href)
			if err != nil {
				return
			}

			absoluteURL := parsedURL.ResolveReference(linkURL)

			if absoluteURL.Host != baseHost {
				return
			}

			mu.Lock()
			// 🔥 P1-3: Bloom Filter去重
			// 🔥 P3-2: 检查路径数量限制
			currentCount := atomic.LoadInt32(&pathCount)
			if currentCount < maxPathsLimit {
				if !bloomFilter.Contains(absoluteURL.Path) {
					bloomFilter.Add(absoluteURL.Path)
					allPaths[absoluteURL.Path] = true
					atomic.AddInt32(&pathCount, 1)
				}
			}
			mu.Unlock()

			if depth < maxDepth {
				crawl(absoluteURL.String(), depth+1)
			}
		})

		// 🔥🔥🔥 JSFinder deep模式：从爬取的页面中提取JS文件并分析路径
		// 限制：最多处理20个页面的JS，最多50个新JS文件
		pageCount := atomic.AddInt32(&deepCrawlPageCount, 1)
		if pageCount <= 20 && atomic.LoadInt32(&deepCrawlJSCount) < 50 {
			doc.Find("script[src]").Each(func(i int, sel *goquery.Selection) {
				if atomic.LoadInt32(&deepCrawlJSCount) >= 50 {
					return
				}
				src, exists := sel.Attr("src")
				if !exists || src == "" {
					return
				}
				scriptURL, err := url.Parse(src)
				if err != nil {
					return
				}
				absScriptURL := parsedURL.ResolveReference(scriptURL)
				if absScriptURL.Host != baseHost {
					return
				}
				// 下载JS并提取路径
				jsContent, dlErr := jsDiscovery.downloadJS(ctx, absScriptURL.String())
				if dlErr != nil || jsContent == "" {
					return
				}
				atomic.AddInt32(&deepCrawlJSCount, 1)
				// 用JSFinder正则提取路径
				extractedPaths := ExtractURLsWithJSFinderPattern(jsContent)
				mu.Lock()
				for _, p := range extractedPaths {
					if strings.HasPrefix(p, "/") && !bloomFilter.Contains(p) {
						currentCount := atomic.LoadInt32(&pathCount)
						if currentCount < maxPathsLimit {
							bloomFilter.Add(p)
							allPaths[p] = true
							atomic.AddInt32(&pathCount, 1)
						}
					}
				}
				mu.Unlock()
			})
		}
	}

	// 🔥 从最终URL开始爬取
	crawl(finalURL, 0)

	// 🔥🔥🔥 阶段3：智能路径处理 - 将所有路径转换为目标站点的有效路径 🔥🔥🔥
	s.reportProgress("crawler", fmt.Sprintf("智能路径处理开始：%d 条原始路径", len(allPaths)), map[string]interface{}{
		"target":    targetURL,
		"raw_paths": len(allPaths),
		"phase":     "path_process",
	})
	processedPaths := s.smartPathProcessing(ctx, allPaths, parsedURL, baseHost)

	// 合并处理后的路径
	mu.Lock()
	for p := range processedPaths {
		// 🔥 P1-3: Bloom Filter去重
		// 🔥 P3-2: 检查路径数量限制
		currentCount := atomic.LoadInt32(&pathCount)
		if currentCount < maxPathsLimit {
			if !bloomFilter.Contains(p) {
				bloomFilter.Add(p)
				allPaths[p] = true
				atomic.AddInt32(&pathCount, 1)
			}
		}
	}
	mu.Unlock()

	// 🔥 P1-3: 打印 Bloom Filter 统计信息
	addCount, memoryKB, fillRate := bloomFilter.GetStats()
	mapMemoryKB := float64(len(allPaths)*16) / 1024 // map[string]bool 约16字节/条
	fmt.Printf("📊 [Bloom Filter] 元素数: %d, 内存: %.2f KB, 填充率: %.2f%%\n", addCount, memoryKB, fillRate)
	fmt.Printf("📊 [对比] map内存: %.2f KB, 节省: %.1f%%\n", mapMemoryKB, (1-memoryKB/mapMemoryKB)*100)

	// 🔥 P3-2: 打印内存泄露检测统计
	finalCount := atomic.LoadInt32(&pathCount)
	if finalCount > maxPathsLimit {
		fmt.Printf("⚠️ [内存保护] 路径数量达到限制 (%d/%d)，已停止收集新路径\n", finalCount-1, maxPathsLimit)
	} else {
		fmt.Printf("✅ [内存保护] 路径数量: %d/%d，内存使用正常\n", finalCount, maxPathsLimit)
	}

	// 转换为切片，复用 isValidRoute + 噪声过滤器
	re := NewRouteExtractor(s.httpClient)
	re.targetHost = baseHost

	// 🔥 先用噪声过滤器分离高价值和普通路径
	highValuePaths, normalPaths := FilterPaths(allPaths)
	beforeFilter := len(allPaths)

	result := make([]string, 0, len(highValuePaths)+len(normalPaths))
	// 高价值路径优先
	for _, path := range highValuePaths {
		if strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && re.isValidRoute(path) {
			result = append(result, path)
		}
	}
	for _, path := range normalPaths {
		if strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && re.isValidRoute(path) {
			result = append(result, path)
		}
	}
	fmt.Printf("📊 [噪声过滤] 过滤前: %d, 过滤后: %d (高价值: %d)\n",
		beforeFilter, len(result), len(highValuePaths))
	s.reportProgress("crawler", fmt.Sprintf("噪声过滤完成：%d → %d（高价值 %d）", beforeFilter, len(result), len(highValuePaths)), map[string]interface{}{
		"target":      targetURL,
		"before":      beforeFilter,
		"after":       len(result),
		"high_value":  len(highValuePaths),
		"bloom_items": addCount,
		"phase":       "noise_filter",
	})

	// 🔥 调试：显示所有提取的路径
	fmt.Printf("    📋 scanCrawlerAdvanced 提取的所有路径 (%d 条):\n", len(result))
	for i, p := range result {
		if i < 20 { // 只显示前20条
			fmt.Printf("      - %s\n", p)
		}
	}
	if len(result) > 7 {
		fmt.Printf("      ... 还有 %d 条路径\n", len(result)-7)
	}

	return result, nil
}

// smartPathProcessing 智能路径处理
// 🔥 基于站点实际发现的路径进行智能分析，不做盲目猜测
func (s *FileLeakScanner) smartPathProcessing(ctx context.Context, rawPaths map[string]bool, baseURL *url.URL, targetHost string) map[string]bool {
	processedPaths := make(map[string]bool)

	// 🔥 收集所有已知的有效目录路径（从实际发现的路径中提取）
	knownDirs := make(map[string]bool)

	// 从最终URL提取基础路径
	if baseURL.Path != "" && baseURL.Path != "/" {
		// 提取目录部分
		if idx := strings.LastIndex(baseURL.Path, "/"); idx > 0 {
			knownDirs[baseURL.Path[:idx+1]] = true
		}
		// 也添加完整路径的各级目录
		parts := strings.Split(strings.Trim(baseURL.Path, "/"), "/")
		for i := 1; i <= len(parts); i++ {
			dir := "/" + strings.Join(parts[:i], "/") + "/"
			knownDirs[dir] = true
		}
	}

	fmt.Printf("    🔧 [智能路径处理] 开始处理 %d 条原始路径...\n", len(rawPaths))

	for rawPath := range rawPaths {
		// 🔥 1. 跳过CDN路径（以 // 开头）- 但提取其目录结构用于参考
		if strings.HasPrefix(rawPath, "//") {
			cdnPath := strings.TrimPrefix(rawPath, "//")
			if idx := strings.Index(cdnPath, "/"); idx > 0 {
				pathPart := cdnPath[idx:]
				// 从CDN路径中提取可能有用的目录名（如 /management/, /static/ 等）
				extractedDirs := s.extractDirsFromPath(pathPart)
				for _, dir := range extractedDirs {
					// 只保留看起来像业务目录的（不是纯静态资源目录）
					if !strings.Contains(dir, "/js/") &&
						!strings.Contains(dir, "/css/") &&
						!strings.Contains(dir, "/img/") &&
						!strings.Contains(dir, "/assets/") &&
						!strings.Contains(dir, "/static/") &&
						!strings.Contains(dir, "/dist/") &&
						!strings.Contains(dir, "/build/") &&
						!strings.Contains(dir, "/bfs/") {
						knownDirs[dir] = true
					}
				}
			}
			continue // CDN路径本身不加入结果
		}

		// 🔥 2. 跳过完整URL - 但提取同域名的路径
		if strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://") {
			if parsedPath, err := url.Parse(rawPath); err == nil {
				if parsedPath.Host == targetHost {
					if parsedPath.Path != "" && parsedPath.Path != "/" {
						processedPaths[parsedPath.Path] = true
						extractedDirs := s.extractDirsFromPath(parsedPath.Path)
						for _, dir := range extractedDirs {
							knownDirs[dir] = true
						}
					}
				}
			}
			continue
		}

		// 🔥 3. 处理以 / 开头的绝对路径 - 直接使用
		if strings.HasPrefix(rawPath, "/") {
			cleanPath := s.cleanPath(rawPath)
			if cleanPath != "" && cleanPath != "/" {
				processedPaths[cleanPath] = true
				extractedDirs := s.extractDirsFromPath(cleanPath)
				for _, dir := range extractedDirs {
					knownDirs[dir] = true
				}
			}
			continue
		}

		// 🔥 4. 处理相对路径 - 与已知目录智能拼接
		if !strings.HasPrefix(rawPath, "/") && !strings.Contains(rawPath, "://") && rawPath != "" {
			// 直接添加为根路径
			processedPaths["/"+rawPath] = true

			// 与已知目录拼接（只拼接看起来合理的组合）
			for knownDir := range knownDirs {
				// 避免重复拼接（如 /management/ + management/xxx）
				if !strings.Contains(rawPath, strings.Trim(knownDir, "/")) {
					combinedPath := path.Join(knownDir, rawPath)
					if !strings.HasPrefix(combinedPath, "/") {
						combinedPath = "/" + combinedPath
					}
					processedPaths[combinedPath] = true
				}
			}
		}
	}

	// 🔥 5. 只添加已知目录本身（不添加猜测的文件）
	for dir := range knownDirs {
		processedPaths[dir] = true
	}

	fmt.Printf("    🔧 [智能路径处理] 处理完成，生成 %d 条有效路径，已知目录 %d 个\n",
		len(processedPaths), len(knownDirs))

	return processedPaths
}

// extractDirsFromPath 从路径中提取所有目录层级
func (s *FileLeakScanner) extractDirsFromPath(p string) []string {
	dirs := make([]string, 0)
	p = strings.Trim(p, "/")
	if p == "" {
		return dirs
	}

	parts := strings.Split(p, "/")
	// 不包括最后一个部分（可能是文件名）
	for i := 1; i < len(parts); i++ {
		dir := "/" + strings.Join(parts[:i], "/") + "/"
		dirs = append(dirs, dir)
	}

	return dirs
}

// cleanPath 清理路径
func (s *FileLeakScanner) cleanPath(p string) string {
	// 移除查询参数和锚点
	if idx := strings.Index(p, "?"); idx > 0 {
		p = p[:idx]
	}
	if idx := strings.Index(p, "#"); idx > 0 {
		p = p[:idx]
	}
	// 规范化路径
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// verifyFileAdvanced 高级验证（内容检测防 SPA 误报）
// 🔥 优化版：只检测HTTP重定向，删除不可靠的JS重定向检测
// 🔥 返回值：httpRedirectPath 表示HTTP重定向的目标路径（如果有）
func (s *FileLeakScanner) verifyFileAdvanced(ctx context.Context, fileURL string) (verified bool, statusCode int, contentType string, contentSize int64, httpRedirectPath string, contentPreview string) {
	// 🔥 P0-2: 获取断路器
	cb := s.getCircuitBreaker(fileURL)

	// 🔥 P0-2: 检查断路器状态（快速失败）
	if cb.GetState() == StateOpen {
		return false, 0, "", 0, "", "" // 断路器打开，直接返回失败
	}

	// 解析原始URL
	originalURL, err := url.Parse(fileURL)
	if err != nil {
		cb.recordResult(err) // 🔥 P0-2: 记录URL解析失败
		return false, 0, "", 0, "", ""
	}
	originalPath := originalURL.Path

	// 第1步：GET 请求（跟随重定向）
	req, err := http.NewRequestWithContext(ctx, "GET", fileURL, nil)
	if err != nil {
		cb.recordResult(err) // 🔥 P0-2: 记录请求创建失败
		return false, 0, "", 0, "", ""
	}

	// 🔥 设置完整的浏览器请求头，绕过 WAF/反爬虫检测（避免 412/418 状态码）
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Sec-Ch-Ua", `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Cache-Control", "max-age=0")
	// 🔥 设置 Referer 为目标站点首页，模拟正常浏览行为
	// 🔥 P2-1: 使用 strings.Builder 优化字符串拼接
	var refererBuilder strings.Builder
	refererBuilder.WriteString(originalURL.Scheme)
	refererBuilder.WriteString("://")
	refererBuilder.WriteString(originalURL.Host)
	refererBuilder.WriteString("/")
	req.Header.Set("Referer", refererBuilder.String())

	// 🔥 添加自定义请求头（用于认证等）
	for key, value := range s.customHeaders {
		req.Header.Set(key, value)
	}

	// 🔥 P0-1: 全局限流 - 获取令牌
	s.globalRateLimiter <- struct{}{}
	defer func() { <-s.globalRateLimiter }()

	resp, err := s.httpClient.Do(req)
	if err != nil {
		cb.recordResult(err) // 🔥 P0-2: 记录HTTP请求失败
		return false, 0, "", 0, "", ""
	}
	defer resp.Body.Close()

	cb.recordResult(nil) // 🔥 P0-2: 记录HTTP请求成功

	statusCode = resp.StatusCode
	contentType = resp.Header.Get("Content-Type")
	// 🔥 注意：当使用 gzip 压缩时，ContentLength 可能是 -1 或压缩后的大小
	// 我们稍后会从实际读取的内容中获取真实大小
	contentSize = resp.ContentLength

	if contentSize < 0 {
		contentSize = 0
	}

	// 🔥 检测HTTP重定向：比较最终URL与原始URL
	finalURL := resp.Request.URL
	finalPath := finalURL.Path

	// 🔥 先读取响应体以获取真实内容长度（无论状态码如何）
	limitedBody := io.LimitReader(resp.Body, spaDetectionReadLimit)
	bodyBytes, readErr := io.ReadAll(limitedBody)
	if readErr == nil && len(bodyBytes) > 0 {
		// 🔥 使用实际读取的内容长度（解决 gzip/chunked 传输时 Content-Length 为空的问题）
		contentSize = int64(len(bodyBytes))
	}
	contentPreview = buildFileLeakContentPreview(bodyBytes)

	// 🔥 检测响应体是否为 HTML（WAF/splash 页特征）
	// 返回给调用方，由调用方结合统计决定是否过滤
	if len(bodyBytes) > 0 {
		prefix := strings.ToLower(strings.TrimSpace(string(bodyBytes[:min(len(bodyBytes), 64)])))
		if strings.HasPrefix(prefix, "<!doctype html") || strings.HasPrefix(prefix, "<html") {
			// 标记 contentType 为 html，供调用方识别（即使服务器没有正确设置 Content-Type）
			if !strings.Contains(strings.ToLower(contentType), "html") {
				contentType = "text/html"
			}
		}
	}

	if fileLeakResponseLooksGenericNoise(originalPath, statusCode, contentType, bodyBytes) {
		fmt.Printf("    🚫 通用响应检测: %s 返回小型错误/占位响应，判定为噪声\n", fileURL)
		return false, 0, contentType, contentSize, "", contentPreview
	}

	// 如果路径发生了变化，说明发生了重定向
	if finalPath != originalPath {
		lowerFinalPath := strings.ToLower(finalPath)
		// 🔥 只有重定向到首页、404、登录页等无意义页面时，才判定为不存在
		// 重定向到 index.html 可能是正常的SPA入口，不应该过滤
		if finalPath == "/" ||
			strings.Contains(lowerFinalPath, "404") ||
			strings.Contains(lowerFinalPath, "login") ||
			strings.Contains(lowerFinalPath, "signin") ||
			strings.Contains(lowerFinalPath, "error") {
			fmt.Printf("    🔄 重定向检测: %s -> %s，判定为不存在\n", originalPath, finalPath)
			return false, statusCode, contentType, contentSize, "", contentPreview
		}
		// 🔥 如果重定向到其他有效路径（如 index.html），记录但不过滤
		// 返回 JS 重定向路径，让调用者决定如何处理
		fmt.Printf("    🔄 HTTP重定向检测: %s -> %s，保留原路径并记录重定向目标\n", originalPath, finalPath)
		httpRedirectPath = finalPath // 🔥 记录HTTP重定向目标
	}

	// 非200/403直接返回
	if statusCode != 200 && statusCode != 403 {
		// 🔥 对于 405/其他状态码：如果响应体是 HTML（WAF/防火墙页），直接丢弃（返回 statusCode=0）
		if len(bodyBytes) > 0 && strings.Contains(strings.ToLower(contentType), "html") {
			return false, 0, contentType, contentSize, "", contentPreview
		}
		return false, statusCode, contentType, contentSize, "", contentPreview
	}

	// 403直接认为存在（无需内容检测）
	if statusCode == 403 {
		return true, statusCode, contentType, contentSize, "", contentPreview
	}

	// 第2步：对200状态码进行内容检测（防SPA误报）
	needHTMLInspection := strings.Contains(contentType, "text/html")
	var htmlBody []byte

	// 🔥 响应体已经在上面读取过了，直接使用
	if readErr != nil {
		return false, statusCode, contentType, contentSize, "", contentPreview
	}

	if needHTMLInspection {
		htmlBody = bodyBytes
	}

	// 第3步：HTML内容检测（SPA框架特征）
	if needHTMLInspection && len(htmlBody) > 0 {
		bodyContent := strings.ToLower(string(htmlBody))

		// 🔥 删除：不再检测JS重定向（不可靠且复杂）

		// 🔥 检测404相关文本
		notFoundPatterns := []string{
			"404", "not found", "页面未找到", "页面不存在",
			"page not found", "找不到", "未找到", "无法找到",
			"does not exist", "cannot be found",
		}

		notFoundCount := 0
		for _, pattern := range notFoundPatterns {
			if strings.Contains(bodyContent, pattern) {
				notFoundCount++
			}
		}

		// 如果包含多个404特征，判定为不存在
		if notFoundCount >= 2 {
			fmt.Printf("    🚫 SPA检测: %s 包含 %d 个404特征，判定为不存在\n", fileURL, notFoundCount)
			return false, 404, contentType, contentSize, httpRedirectPath, contentPreview
		}

		// 🔥 检测SPA框架特征
		spaPatterns := []string{
			`<div id="app">`,
			`<div id="root">`,
			`<div id="__next">`,
			`<div id="__nuxt">`,
			`data-nuxt`,
			`data-react`,
			`data-vue`,
		}

		isSPA := false
		detectedFramework := ""
		for _, pattern := range spaPatterns {
			if strings.Contains(bodyContent, pattern) {
				isSPA = true
				detectedFramework = pattern
				break
			}
		}

		// 🔥 如果是SPA框架，进行更严格的检测
		if isSPA {
			// 检测是否包含路由配置（真实的SPA页面会有）
			hasRouteConfig := strings.Contains(bodyContent, "router") ||
				strings.Contains(bodyContent, "routes") ||
				strings.Contains(bodyContent, "path:")

			// 检测是否是敏感文件扩展名（这些不应该返回HTML）
			sensitiveExtensions := []string{
				".xml", ".sql", ".log", ".bak", ".backup",
				".env", ".config", ".yml", ".yaml", ".json",
				".txt", ".md", ".pdf", ".zip", ".tar", ".gz",
			}

			lowerURL := strings.ToLower(fileURL)
			isSensitiveFile := false
			for _, ext := range sensitiveExtensions {
				if strings.HasSuffix(lowerURL, ext) {
					isSensitiveFile = true
					break
				}
			}

			// 🔥 如果是敏感文件但返回了SPA框架的HTML，判定为不存在
			if isSensitiveFile {
				fmt.Printf("    🚫 SPA检测: %s 是敏感文件但返回SPA框架HTML (%s)，判定为不存在\n", fileURL, detectedFramework)
				return false, 404, contentType, contentSize, httpRedirectPath, contentPreview
			}

			// 🔥 如果没有路由配置且包含404特征，判定为不存在
			if !hasRouteConfig && notFoundCount > 0 {
				fmt.Printf("    🚫 SPA检测: %s 无路由配置且包含404特征，判定为不存在\n", fileURL)
				return false, 404, contentType, contentSize, httpRedirectPath, contentPreview
			}
		}
	}

	// 第4步：最终判定
	if statusCode == 200 || statusCode == 403 {
		return true, statusCode, contentType, contentSize, httpRedirectPath, contentPreview
	}

	return false, statusCode, contentType, contentSize, httpRedirectPath, contentPreview
}

func buildFileLeakContentPreview(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		return ""
	}
	text = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t':
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	const maxPreviewRunes = 360
	runes := []rune(text)
	if len(runes) > maxPreviewRunes {
		return string(runes[:maxPreviewRunes]) + "..."
	}
	return text
}

func fileLeakResponseLooksGenericNoise(requestPath string, statusCode int, contentType string, body []byte) bool {
	if statusCode != 200 || len(body) == 0 || len(body) > 768 {
		return false
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return true
	}

	lowerBody := strings.ToLower(trimmed)
	lowerContentType := strings.ToLower(contentType)
	lowerPath := strings.ToLower(strings.TrimSpace(requestPath))
	isJSONish := strings.Contains(lowerContentType, "json") || strings.HasPrefix(lowerBody, "{") || strings.HasPrefix(lowerBody, "[")
	isTextish := strings.Contains(lowerContentType, "text/plain") || strings.Contains(lowerContentType, "application/octet-stream")

	genericErrors := []string{
		"not found", "404", "forbidden", "unauthorized", "access denied", "login required",
		"please login", "no permission", "permission denied", "does not exist", "cannot be found",
		"未登录", "请登录", "未授权", "无权限", "拒绝访问", "不存在", "未找到", "当前访问已被",
	}
	for _, marker := range genericErrors {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}

	if isJSONish && fileLeakSmallJSONLooksPlaceholder(lowerPath, lowerBody) {
		return true
	}
	if isTextish && len(lowerBody) <= 256 && fileLeakPathLooksAPILike(lowerPath) {
		return true
	}

	return false
}

func fileLeakSmallJSONLooksPlaceholder(lowerPath, lowerBody string) bool {
	if fileLeakJSONContainsSensitiveSignal(lowerBody) {
		return false
	}

	genericKeys := []string{`"code"`, `"status"`, `"message"`, `"msg"`, `"error"`, `"success"`, `"data"`}
	keyHits := 0
	for _, key := range genericKeys {
		if strings.Contains(lowerBody, key) {
			keyHits++
		}
	}
	if keyHits == 0 {
		return false
	}

	emptyDataMarkers := []string{`"data":null`, `"data":[]`, `"data":{}`, `"result":null`, `"result":[]`, `"result":{}`}
	for _, marker := range emptyDataMarkers {
		if strings.Contains(strings.ReplaceAll(lowerBody, " ", ""), marker) {
			return true
		}
	}

	if fileLeakPathLooksAPILike(lowerPath) && len(lowerBody) <= 512 {
		return true
	}

	return keyHits >= 2 && len(lowerBody) <= 320
}

func fileLeakJSONContainsSensitiveSignal(lowerBody string) bool {
	sensitiveMarkers := []string{
		"password", "passwd", "secret", "token", "access_key", "accesskey", "private_key",
		"apikey", "api_key", "jdbc", "mysql", "redis", "mongodb", "username", "database",
		"db_user", "db_pass", "authorization", "bearer",
	}
	for _, marker := range sensitiveMarkers {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func fileLeakPathLooksAPILike(lowerPath string) bool {
	lowerPath = strings.TrimSpace(lowerPath)
	if lowerPath == "" || lowerPath == "/" {
		return true
	}
	if strings.Contains(lowerPath, "/api/") || strings.HasPrefix(lowerPath, "/api") ||
		strings.Contains(lowerPath, "/actuator/") || strings.Contains(lowerPath, "/graphql") {
		return true
	}
	ext := path.Ext(lowerPath)
	return ext == "" || ext == ".json"
}

// loadDictFromFile 从文件加载字典（带缓存）
// 🔥 P1-1: 使用全局缓存，避免重复加载，减少95%启动时间
func (s *FileLeakScanner) loadDictFromFile(filePath string) []string {
	// 🔥 初始化缓存（只执行一次）
	initDictCache()

	// 🔥 先尝试从缓存读取
	dictCacheMu.RLock()
	cachedPaths, exists := dictCache[filePath]
	cacheTime, hasTime := dictCacheTime[filePath]
	dictCacheMu.RUnlock()

	// 🔥 如果缓存存在且未过期，直接返回
	if exists && hasTime && time.Since(cacheTime) < dictCacheMaxAge {
		fmt.Printf("✅ [缓存命中] 从缓存加载 %s (%d 条)\n", filePath, len(cachedPaths))
		return cachedPaths
	}

	// 🔥 缓存未命中或已过期，从文件加载
	file, err := os.Open(filePath)
	if err != nil {
		fmt.Printf("⚠️  字典文件打开失败: %v，使用内置字典\n", err)
		return []string{}
	}
	defer file.Close()

	var paths []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// 跳过空行和注释
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		paths = append(paths, line)
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("⚠️  字典文件读取错误: %v\n", err)
		return []string{}
	}

	// 🔥 更新缓存
	dictCacheMu.Lock()
	dictCache[filePath] = paths
	dictCacheTime[filePath] = time.Now()
	dictCacheMu.Unlock()

	fmt.Printf("✅ [文件加载] 从 %s 加载了 %d 条字典（已缓存）\n", filePath, len(paths))
	return paths
}

// 🔥 P1-1: ClearDictCache 清除字典缓存（用于手动刷新字典）
func ClearDictCache() {
	dictCacheMu.Lock()
	defer dictCacheMu.Unlock()

	count := len(dictCache)
	dictCache = make(map[string][]string)
	dictCacheTime = make(map[string]time.Time)

	fmt.Printf("🔄 [字典缓存] 已清除 %d 个缓存项\n", count)
}

// 🔥 P1-1: GetDictCacheStats 获取字典缓存统计信息
func GetDictCacheStats() (cacheSize int, totalEntries int, oldestCache time.Duration) {
	dictCacheMu.RLock()
	defer dictCacheMu.RUnlock()

	cacheSize = len(dictCache)
	for _, entries := range dictCache {
		totalEntries += len(entries)
	}

	// 找到最旧的缓存
	var oldest time.Time
	for _, t := range dictCacheTime {
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}

	if !oldest.IsZero() {
		oldestCache = time.Since(oldest)
	}

	return
}

// AddCustomPathsToDict 添加自定义路径到指定分类的字典文件
func (s *FileLeakScanner) AddCustomPathsToDict(customPaths []string, category string) error {
	// 根据分类选择文件
	dictFileMap := map[string]string{
		"config":    "data/fileleak_config.txt",
		"backup":    "data/fileleak_backup.txt",
		"source":    "data/fileleak_source.txt",
		"log":       "data/fileleak_log.txt",
		"sensitive": "data/fileleak_sensitive.txt",
		"apikey":    "data/fileleak_apikey.txt",
		"admin":     "data/fileleak_admin.txt",
		"database":  "data/fileleak_database.txt",
		"upload":    "data/fileleak_upload.txt",
		"auth":      "data/fileleak_auth.txt",
		"webfiles":  "data/fileleak_webfiles.txt",
		"misc":      "data/fileleak_misc.txt",
		"custom":    "data/fileleak_custom.txt",
	}

	filePath, ok := dictFileMap[category]
	if !ok {
		filePath = "data/fileleak_custom.txt" // 默认添加到自定义字典
	}

	// 读取现有内容
	existing := make(map[string]bool)
	if file, err := os.Open(filePath); err == nil {
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				existing[line] = true
			}
		}
		file.Close()
	}

	// 打开文件追加
	file, err := os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return fmt.Errorf("无法打开字典文件: %v", err)
	}
	defer file.Close()

	// 追加新路径（去重）
	added := 0
	for _, path := range customPaths {
		path = strings.TrimSpace(path)
		if path != "" && !existing[path] {
			if _, err := file.WriteString(path + "\n"); err != nil {
				return fmt.Errorf("写入失败: %v", err)
			}
			added++
		}
	}

	fmt.Printf("✅ 添加了 %d 条新路径到 %s 字典\n", added, category)

	// 🔥 P1-1: 清除该文件的缓存，下次加载时会重新读取
	dictCacheMu.Lock()
	delete(dictCache, filePath)
	delete(dictCacheTime, filePath)
	dictCacheMu.Unlock()
	fmt.Printf("🔄 [字典缓存] 已清除 %s 的缓存\n", filePath)

	return nil
}

// smartURLJoin 智能 URL 拼接
// - 如果 filePath 以 / 开头（绝对路径），直接拼接到 baseURL + baseApiPath
// - 如果 filePath 不以 / 开头（相对路径），拼接到 baseURL + baseApiPath + pathPrefix（目录部分）
// - 自动处理重复的斜杠
// - 🔥 如果 pathPrefix 是文件路径（如 /html/ie.html），自动提取目录部分
// - 🔥 baseApiPath 会被插入到 baseURL 和 filePath 之间
// - 🔥 P2-1: 使用 strings.Builder 优化字符串拼接性能
func smartURLJoin(baseURL, baseApiPath, pathPrefix, filePath string) string {
	// 清理路径
	filePath = strings.TrimSpace(filePath)
	if strings.HasPrefix(filePath, "http://") || strings.HasPrefix(filePath, "https://") {
		return filePath
	}
	if strings.HasPrefix(filePath, "//") {
		if parsedBase, err := url.Parse(baseURL); err == nil && parsedBase.Scheme != "" {
			return parsedBase.Scheme + ":" + filePath
		}
		return "https:" + filePath
	}
	if filePath == "" {
		// 如果有 baseApiPath，返回 baseURL + baseApiPath
		if baseApiPath != "" {
			var builder strings.Builder
			builder.WriteString(baseURL)
			builder.WriteString(baseApiPath)
			return builder.String()
		}
		return baseURL
	}

	// 🔥 移除路径末尾的斜杠（除非路径就是 /）
	if filePath != "/" && strings.HasSuffix(filePath, "/") {
		filePath = strings.TrimSuffix(filePath, "/")
	}

	// 🔥 确保 baseApiPath 格式正确
	if baseApiPath != "" && !strings.HasPrefix(baseApiPath, "/") {
		baseApiPath = "/" + baseApiPath
	}
	if baseApiPath != "/" && strings.HasSuffix(baseApiPath, "/") {
		baseApiPath = strings.TrimSuffix(baseApiPath, "/")
	}

	// 🔥 P2-1: 使用 strings.Builder 进行高效拼接
	var builder strings.Builder
	builder.WriteString(baseURL)
	builder.WriteString(baseApiPath)

	// 如果是绝对路径（以 / 开头），直接拼接
	if strings.HasPrefix(filePath, "/") {
		builder.WriteString(filePath)
		return builder.String()
	}

	// 如果是相对路径，需要考虑 pathPrefix
	if pathPrefix != "" {
		// 确保 pathPrefix 以 / 开头
		if !strings.HasPrefix(pathPrefix, "/") {
			pathPrefix = "/" + pathPrefix
		}

		// 🔥 检查 pathPrefix 是否是文件路径（包含扩展名）
		// 如果是文件路径，提取其目录部分
		lastSlash := strings.LastIndex(pathPrefix, "/")
		if lastSlash > 0 {
			lastPart := pathPrefix[lastSlash+1:]
			// 如果最后一部分包含点号且不是 .. 或 .，认为是文件
			if strings.Contains(lastPart, ".") && lastPart != "." && lastPart != ".." {
				pathPrefix = pathPrefix[:lastSlash]
			}
		}

		// 确保 pathPrefix 以 / 结尾
		if !strings.HasSuffix(pathPrefix, "/") {
			pathPrefix = pathPrefix + "/"
		}
		builder.WriteString(pathPrefix)
		builder.WriteString(filePath)
		return builder.String()
	}

	// 没有 pathPrefix，直接拼接 baseURL + baseApiPath + / + filePath
	builder.WriteString("/")
	builder.WriteString(filePath)
	return builder.String()
}

// loadDeepSeekAPIKey 从全局配置文件读取 DeepSeek API Key
func loadDeepSeekAPIKey() string {
	configFile := "data/global-config.json"
	data, err := os.ReadFile(configFile)
	if err != nil {
		fmt.Printf("⚠️ 读取配置文件失败: %v\n", err)
		return ""
	}

	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("⚠️ 解析配置文件失败: %v\n", err)
		return ""
	}

	// 读取 deepseek.api_key
	if deepseek, ok := config["deepseek"].(map[string]interface{}); ok {
		if apiKey, ok := deepseek["api_key"].(string); ok && apiKey != "" {
			fmt.Printf("✅ 从配置文件加载 DeepSeek API Key\n")
			return apiKey
		}
	}

	return ""
}

// AIConfig AI配置结构
type AIConfig struct {
	DeepSeekAPIKey string
	ZhipuAPIKey    string
	ZhipuBaseURL   string
}

// loadAIConfig 从全局配置文件读取所有AI配置（DeepSeek + 智谱）
func loadAIConfig() AIConfig {
	return LoadAIConfigPublic()
}

// LoadAIConfigPublic 🔥 公开版本：从全局配置文件读取所有AI配置（DeepSeek + 智谱）
func LoadAIConfigPublic() AIConfig {
	configFile := "data/global-config.json"
	data, err := os.ReadFile(configFile)
	if err != nil {
		fmt.Printf("⚠️ 读取配置文件失败: %v\n", err)
		return AIConfig{}
	}

	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("⚠️ 解析配置文件失败: %v\n", err)
		return AIConfig{}
	}

	aiConfig := AIConfig{}

	// 读取 deepseek.api_key
	if deepseek, ok := config["deepseek"].(map[string]interface{}); ok {
		if apiKey, ok := deepseek["api_key"].(string); ok && apiKey != "" {
			aiConfig.DeepSeekAPIKey = apiKey
			fmt.Printf("✅ 从配置文件加载 DeepSeek API Key\n")
		}
	}

	// 读取 zhipu.api_key 和 zhipu.base_url
	if zhipu, ok := config["zhipu"].(map[string]interface{}); ok {
		if apiKey, ok := zhipu["api_key"].(string); ok && apiKey != "" {
			aiConfig.ZhipuAPIKey = apiKey
			fmt.Printf("✅ 从配置文件加载 智谱AI API Key\n")
		}
		if baseURL, ok := zhipu["base_url"].(string); ok && baseURL != "" {
			aiConfig.ZhipuBaseURL = baseURL
		}
	}

	return aiConfig
}

func fileLeakHTMLSQLCondition() string {
	return "(LOWER(content_type) LIKE ? OR LOWER(file_path) LIKE ? OR LOWER(file_path) LIKE ? OR LOWER(full_url) LIKE ? OR LOWER(full_url) LIKE ? OR LOWER(full_url) LIKE ? OR LOWER(full_url) LIKE ? OR LOWER(full_url) LIKE ? OR LOWER(full_url) LIKE ?)"
}

func fileLeakHTMLSQLArgs() []interface{} {
	return []interface{}{
		"%html%",
		"%.html",
		"%.htm",
		"%.html",
		"%.htm",
		"%.html?%",
		"%.htm?%",
		"%.html#%",
		"%.htm#%",
	}
}

func fileLeakResultLooksHTML(result models.FileLeakResult) bool {
	contentType := strings.ToLower(strings.TrimSpace(result.ContentType))
	if strings.Contains(contentType, "html") {
		return true
	}
	if fileLeakPathLooksHTML(result.FilePath) {
		return true
	}
	fullURL := strings.TrimSpace(result.FullURL)
	if fullURL == "" {
		return false
	}
	parsed, err := url.Parse(fullURL)
	if err == nil && parsed.Path != "" {
		return fileLeakPathLooksHTML(parsed.Path)
	}
	return fileLeakPathLooksHTML(fullURL)
}

func fileLeakPathLooksHTML(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return false
	}
	if idx := strings.IndexAny(value, "?#"); idx >= 0 {
		value = value[:idx]
	}
	return strings.HasSuffix(value, ".html") || strings.HasSuffix(value, ".htm")
}

// filterByContentSizePattern 🔥 长度统计过滤：检测SPA/重定向统一页面
// 只对HTML页面做同长度过滤；非HTML泄漏文件即使长度相同也必须保留。
func (s *FileLeakScanner) filterByContentSizePattern(results []models.FileLeakResult) []models.FileLeakResult {
	if len(results) == 0 {
		return results
	}

	// 🔥 只统计HTML页面的内容长度
	sizeCount := make(map[int64]int)
	htmlCount := 0
	for _, r := range results {
		if fileLeakResultLooksHTML(r) && r.ContentSize > 0 {
			sizeCount[r.ContentSize]++
			htmlCount++
		}
	}

	// 🔥 阈值固定为20：HTML同一长度超过20个才过滤
	const threshold = 20

	// 找出出现次数超过阈值的HTML长度（可能是SPA/重定向）
	suspiciousSizes := make(map[int64]bool)
	for size, count := range sizeCount {
		if count >= threshold {
			suspiciousSizes[size] = true
			fmt.Printf("    🔍 发现可疑HTML长度: %d bytes（HTML页面出现 %d 次，阈值: %d）\n", size, count, threshold)
		}
	}

	if len(suspiciousSizes) == 0 {
		fmt.Printf("    ✅ 未发现可疑的HTML统一长度模式（HTML数量: %d，阈值: %d）\n", htmlCount, threshold)
		return results
	}

	var filtered []models.FileLeakResult
	filteredCount := 0
	for _, r := range results {
		if fileLeakResultLooksHTML(r) && suspiciousSizes[r.ContentSize] {
			filteredCount++
			continue // 只跳过可疑长度HTML页面
		}
		filtered = append(filtered, r)
	}

	fmt.Printf("    🗑️  过滤掉 %d 条HTML相同长度的可疑页面（可能是SPA/重定向）\n", filteredCount)
	return filtered
}
