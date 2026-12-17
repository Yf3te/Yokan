package api

import (
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

// callAPIWithRetry 带重试机制的 API 调用
func (h *MCPHandler) callAPIWithRetry(method, path string, body interface{}, retries int) (map[string]interface{}, error) {
	var lastErr error

	for i := 0; i < retries; i++ {
		result, err := h.callAPI(method, path, body)
		if err == nil {
			if i > 0 {
				log.Printf("[MCP] API 调用成功 (重试 %d 次后): %s %s", i, method, path)
			}
			return result, nil
		}

		lastErr = err
		log.Printf("[MCP] API 调用失败 (尝试 %d/%d): %s %s - %v", i+1, retries, method, path, err)

		// 判断是否需要重试
		if !isRetryableError(err) {
			log.Printf("[MCP] 错误不可重试，停止重试: %v", err)
			return nil, err
		}

		// 指数退避
		if i < retries-1 {
			backoff := time.Duration(i+1) * time.Second
			log.Printf("[MCP] 等待 %v 后重试...", backoff)
			time.Sleep(backoff)
		}
	}

	return nil, fmt.Errorf("重试 %d 次后仍然失败: %v", retries, lastErr)
}

// isRetryableError 判断错误是否可重试
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	errStr := err.Error()

	// 网络错误可重试
	if strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "timeout") ||
		strings.Contains(errStr, "temporary failure") ||
		strings.Contains(errStr, "no such host") {
		return true
	}

	// 检查是否为网络错误类型
	if _, ok := err.(net.Error); ok {
		return true
	}

	// HTTP 5xx 错误可重试
	if strings.Contains(errStr, "HTTP 5") {
		return true
	}

	// HTTP 429 (Too Many Requests) 可重试
	if strings.Contains(errStr, "HTTP 429") {
		return true
	}

	// 其他错误不重试（如参数错误、认证错误等）
	return false
}

// MCPLogger MCP 日志记录器
type MCPLogger struct {
	prefix string
}

// NewMCPLogger 创建日志记录器
func NewMCPLogger(prefix string) *MCPLogger {
	return &MCPLogger{prefix: prefix}
}

// Info 记录信息日志
func (l *MCPLogger) Info(format string, args ...interface{}) {
	log.Printf("[MCP:%s] INFO: "+format, append([]interface{}{l.prefix}, args...)...)
}

// Error 记录错误日志
func (l *MCPLogger) Error(format string, args ...interface{}) {
	log.Printf("[MCP:%s] ERROR: "+format, append([]interface{}{l.prefix}, args...)...)
}

// Warn 记录警告日志
func (l *MCPLogger) Warn(format string, args ...interface{}) {
	log.Printf("[MCP:%s] WARN: "+format, append([]interface{}{l.prefix}, args...)...)
}

// Debug 记录调试日志
func (l *MCPLogger) Debug(format string, args ...interface{}) {
	log.Printf("[MCP:%s] DEBUG: "+format, append([]interface{}{l.prefix}, args...)...)
}

// MCPErrorType 错误类型
type MCPErrorType string

const (
	ErrTypeValidation MCPErrorType = "validation_error"
	ErrTypeNetwork    MCPErrorType = "network_error"
	ErrTypeAPI        MCPErrorType = "api_error"
	ErrTypeTimeout    MCPErrorType = "timeout_error"
	ErrTypeUnknown    MCPErrorType = "unknown_error"
)

// MCPDetailedError 详细错误信息
type MCPDetailedError struct {
	Type    MCPErrorType
	Message string
	Details map[string]interface{}
	Err     error
}

func (e *MCPDetailedError) Error() string {
	return fmt.Sprintf("[%s] %s: %v", e.Type, e.Message, e.Err)
}

// NewMCPError 创建 MCP 错误
func NewMCPError(errType MCPErrorType, message string, err error, details map[string]interface{}) *MCPDetailedError {
	return &MCPDetailedError{
		Type:    errType,
		Message: message,
		Err:     err,
		Details: details,
	}
}

// ClassifyError 分类错误
func ClassifyError(err error) MCPErrorType {
	if err == nil {
		return ErrTypeUnknown
	}

	errStr := err.Error()

	// 参数验证错误
	if strings.Contains(errStr, "required") ||
		strings.Contains(errStr, "invalid") ||
		strings.Contains(errStr, "参数必填") {
		return ErrTypeValidation
	}

	// 网络错误
	if strings.Contains(errStr, "connection") ||
		strings.Contains(errStr, "network") ||
		strings.Contains(errStr, "请求失败") {
		return ErrTypeNetwork
	}

	// 超时错误
	if strings.Contains(errStr, "timeout") ||
		strings.Contains(errStr, "deadline exceeded") {
		return ErrTypeTimeout
	}

	// API 错误
	if strings.Contains(errStr, "HTTP") ||
		strings.Contains(errStr, "API") {
		return ErrTypeAPI
	}

	return ErrTypeUnknown
}

// RateLimiter 简单的速率限制器
type RateLimiter struct {
	tokens    int
	maxTokens int
	refillRate time.Duration
	lastRefill time.Time
}

// NewRateLimiter 创建速率限制器
func NewRateLimiter(maxTokens int, refillRate time.Duration) *RateLimiter {
	return &RateLimiter{
		tokens:     maxTokens,
		maxTokens:  maxTokens,
		refillRate: refillRate,
		lastRefill: time.Now(),
	}
}

// Allow 检查是否允许请求
func (r *RateLimiter) Allow() bool {
	now := time.Now()
	elapsed := now.Sub(r.lastRefill)

	// 补充令牌
	tokensToAdd := int(elapsed / r.refillRate)
	if tokensToAdd > 0 {
		r.tokens = min(r.tokens+tokensToAdd, r.maxTokens)
		r.lastRefill = now
	}

	// 检查是否有可用令牌
	if r.tokens > 0 {
		r.tokens--
		return true
	}

	return false
}

// Wait 等待直到可以发送请求
func (r *RateLimiter) Wait() {
	for !r.Allow() {
		time.Sleep(100 * time.Millisecond)
	}
}

// PerformanceMonitor 性能监控器
type PerformanceMonitor struct {
	startTime time.Time
	metrics   map[string]time.Duration
}

// NewPerformanceMonitor 创建性能监控器
func NewPerformanceMonitor() *PerformanceMonitor {
	return &PerformanceMonitor{
		startTime: time.Now(),
		metrics:   make(map[string]time.Duration),
	}
}

// Start 开始计时
func (pm *PerformanceMonitor) Start(name string) func() {
	start := time.Now()
	return func() {
		pm.metrics[name] = time.Since(start)
	}
}

// GetMetrics 获取性能指标
func (pm *PerformanceMonitor) GetMetrics() map[string]interface{} {
	result := make(map[string]interface{})
	result["total_duration"] = time.Since(pm.startTime).String()

	for name, duration := range pm.metrics {
		result[name] = duration.String()
	}

	return result
}

// LogMetrics 记录性能指标
func (pm *PerformanceMonitor) LogMetrics() {
	log.Printf("[MCP] Performance Metrics:")
	log.Printf("  Total Duration: %v", time.Since(pm.startTime))
	for name, duration := range pm.metrics {
		log.Printf("  %s: %v", name, duration)
	}
}
