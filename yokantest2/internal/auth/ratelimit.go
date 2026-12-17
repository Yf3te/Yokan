package auth

import (
	"sync"
	"time"
)

// LoginAttempt 登录尝试记录
type LoginAttempt struct {
	Count       int
	LastAttempt time.Time
	LockedUntil time.Time
}

// RateLimiter 限流器
type RateLimiter struct {
	attempts map[string]*LoginAttempt
	mu       sync.RWMutex
}

var rateLimiter = &RateLimiter{
	attempts: make(map[string]*LoginAttempt),
}

const maxRateLimitEntries = 10000

// CheckRateLimit 检查是否被限流
// 返回：是否被锁定，剩余锁定时间（秒）
func CheckRateLimit(identifier string) (bool, int) {
	rateLimiter.mu.RLock()
	attempt, exists := rateLimiter.attempts[identifier]
	rateLimiter.mu.RUnlock()

	if !exists {
		return false, 0
	}

	// 检查是否在锁定期内
	if time.Now().Before(attempt.LockedUntil) {
		remaining := int(time.Until(attempt.LockedUntil).Seconds())
		return true, remaining
	}

	return false, 0
}

// RecordFailedAttempt 记录失败的登录尝试
// 返回：是否被锁定，锁定时长（秒）
func RecordFailedAttempt(identifier string) (bool, int) {
	rateLimiter.mu.Lock()
	defer rateLimiter.mu.Unlock()

	if len(rateLimiter.attempts) >= maxRateLimitEntries {
		for key, item := range rateLimiter.attempts {
			if time.Since(item.LastAttempt) > 10*time.Minute {
				delete(rateLimiter.attempts, key)
			}
			if len(rateLimiter.attempts) < maxRateLimitEntries {
				break
			}
		}
	}

	attempt, exists := rateLimiter.attempts[identifier]
	if !exists {
		attempt = &LoginAttempt{
			Count:       0,
			LastAttempt: time.Now(),
		}
		rateLimiter.attempts[identifier] = attempt
	}

	// 如果距离上次尝试超过1小时，重置计数
	if time.Since(attempt.LastAttempt) > time.Hour {
		attempt.Count = 0
	}

	attempt.Count++
	attempt.LastAttempt = time.Now()

	// 根据失败次数设置锁定时间
	var lockDuration time.Duration
	if attempt.Count >= 5 {
		// 5次失败：锁定5分钟
		lockDuration = 5 * time.Minute
	} else if attempt.Count >= 3 {
		// 3次失败：锁定30秒
		lockDuration = 30 * time.Second
	}

	if lockDuration > 0 {
		attempt.LockedUntil = time.Now().Add(lockDuration)
		return true, int(lockDuration.Seconds())
	}

	return false, 0
}

// ResetAttempts 重置登录尝试记录（登录成功后调用）
func ResetAttempts(identifier string) {
	rateLimiter.mu.Lock()
	defer rateLimiter.mu.Unlock()

	delete(rateLimiter.attempts, identifier)
}

// CleanupExpiredAttempts 清理过期的尝试记录
func CleanupExpiredAttempts() {
	rateLimiter.mu.Lock()
	defer rateLimiter.mu.Unlock()

	now := time.Now()
	for identifier, attempt := range rateLimiter.attempts {
		// 如果超过24小时没有尝试，删除记录
		if now.Sub(attempt.LastAttempt) > 24*time.Hour {
			delete(rateLimiter.attempts, identifier)
		}
	}
}

// 启动定期清理任务
func init() {
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()

		for range ticker.C {
			CleanupExpiredAttempts()
		}
	}()
}
