package ai

import (
	"sync"
	"time"
)

// CacheEntry 表示缓存条目
type CacheEntry struct {
	Response  string
	Timestamp time.Time
}

// Cache 是一个简单的内存缓存实现
type Cache struct {
	entries     map[string]CacheEntry
	mu          sync.RWMutex
	ttl         time.Duration
	maxCacheLen int
}

// NewCache 创建一个新的缓存实例
func NewCache(ttl time.Duration, maxCacheLen int) *Cache {
	if ttl == 0 {
		ttl = 24 * time.Hour // 默认缓存24小时
	}
	if maxCacheLen <= 0 {
		maxCacheLen = 1000 // 默认最大缓存1000条
	}
	return &Cache{
		entries:     make(map[string]CacheEntry),
		ttl:         ttl,
		maxCacheLen: maxCacheLen,
	}
}

// Get 从缓存中获取条目
func (c *Cache) Get(key string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, found := c.entries[key]
	if !found {
		return "", false
	}

	// 检查是否过期
	if time.Since(entry.Timestamp) > c.ttl {
		return "", false
	}

	return entry.Response, true
}

// Set 将条目存入缓存
func (c *Cache) Set(key, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// 如果缓存已满，移除最旧的条目
	if len(c.entries) >= c.maxCacheLen {
		var oldestKey string
		var oldestTime time.Time

		// 初始化为当前时间
		oldestTime = time.Now()

		// 找到最旧的条目
		for k, v := range c.entries {
			if v.Timestamp.Before(oldestTime) {
				oldestTime = v.Timestamp
				oldestKey = k
			}
		}

		// 删除最旧的条目
		if oldestKey != "" {
			delete(c.entries, oldestKey)
		}
	}

	c.entries[key] = CacheEntry{
		Response:  value,
		Timestamp: time.Now(),
	}
}

// Clear 清空缓存
func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]CacheEntry)
}
