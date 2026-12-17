package services

import (
	"sync"
	"time"
	"yokantest2/internal/models"
)

type taskCacheEntry struct {
	results   []models.FileLeakResult
	updatedAt time.Time
}

// TaskCache 任务结果缓存（内存存储）
type TaskCache struct {
	mu      sync.RWMutex
	results map[uint]*taskCacheEntry // taskID -> results
}

var globalTaskCache = &TaskCache{
	results: make(map[uint]*taskCacheEntry),
}

const (
	taskCacheTTL        = 30 * time.Minute
	maxTaskCacheEntries = 1024
)

// GetTaskCache 获取全局任务缓存
func GetTaskCache() *TaskCache {
	return globalTaskCache
}

// AddResult 添加结果到任务
func (tc *TaskCache) AddResult(taskID uint, result models.FileLeakResult) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	entry := tc.results[taskID]
	if entry == nil {
		if len(tc.results) >= maxTaskCacheEntries {
			tc.evictExpiredLocked()
			if len(tc.results) >= maxTaskCacheEntries {
				tc.evictOldestLocked()
			}
		}
		entry = &taskCacheEntry{}
		tc.results[taskID] = entry
	}

	entry.results = append(entry.results, result)
	entry.updatedAt = time.Now()
}

// GetResults 获取任务的所有结果
func (tc *TaskCache) GetResults(taskID uint) []models.FileLeakResult {
	tc.mu.RLock()
	defer tc.mu.RUnlock()

	if entry := tc.results[taskID]; entry != nil {
		return entry.results
	}
	return nil
}

// ClearResults 清空任务结果
func (tc *TaskCache) ClearResults(taskID uint) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	delete(tc.results, taskID)
}

// GetResultCount 获取结果数量
func (tc *TaskCache) GetResultCount(taskID uint) int {
	tc.mu.RLock()
	defer tc.mu.RUnlock()

	if entry := tc.results[taskID]; entry != nil {
		return len(entry.results)
	}
	return 0
}

func (tc *TaskCache) evictExpiredLocked() {
	cutoff := time.Now().Add(-taskCacheTTL)
	for taskID, entry := range tc.results {
		if entry == nil || entry.updatedAt.Before(cutoff) {
			delete(tc.results, taskID)
		}
	}
}

func (tc *TaskCache) evictOldestLocked() {
	var oldestTaskID uint
	var oldestTime time.Time
	found := false

	for taskID, entry := range tc.results {
		if entry == nil {
			oldestTaskID = taskID
			found = true
			break
		}
		if !found || entry.updatedAt.Before(oldestTime) {
			oldestTaskID = taskID
			oldestTime = entry.updatedAt
			found = true
		}
	}

	if found {
		delete(tc.results, oldestTaskID)
	}
}

func (tc *TaskCache) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		tc.mu.Lock()
		tc.evictExpiredLocked()
		tc.mu.Unlock()
	}
}

func init() {
	go globalTaskCache.cleanupLoop()
}
