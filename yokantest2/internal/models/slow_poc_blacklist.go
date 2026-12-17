package models

import (
	"sync"
	"time"
)

// SlowPOCBlacklist 慢POC黑名单
type SlowPOCBlacklist struct {
	mu        sync.RWMutex
	blacklist map[string]time.Time // POC ID -> 加入黑名单的时间
}

var slowPOCBlacklist = &SlowPOCBlacklist{
	blacklist: make(map[string]time.Time),
}

// GetBlacklist 获取黑名单单例
func GetSlowPOCBlacklist() *SlowPOCBlacklist {
	return slowPOCBlacklist
}

// Add 添加慢POC到黑名单
func (b *SlowPOCBlacklist) Add(pocID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blacklist[pocID] = time.Now()
}

// IsBlacklisted 检查POC是否在黑名单中
func (b *SlowPOCBlacklist) IsBlacklisted(pocID string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, exists := b.blacklist[pocID]
	return exists
}

// Remove 从黑名单移除POC
func (b *SlowPOCBlacklist) Remove(pocID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.blacklist, pocID)
}

// GetAll 获取所有黑名单POC
func (b *SlowPOCBlacklist) GetAll() map[string]time.Time {
	b.mu.RLock()
	defer b.mu.RUnlock()
	
	result := make(map[string]time.Time)
	for k, v := range b.blacklist {
		result[k] = v
	}
	return result
}

// Clear 清空黑名单
func (b *SlowPOCBlacklist) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blacklist = make(map[string]time.Time)
}

