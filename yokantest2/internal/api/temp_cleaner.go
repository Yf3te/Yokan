package api

import (
	"log"
	"os"
	"path/filepath"
	"time"
)

// TempDirCleaner 临时目录清理器
type TempDirCleaner struct {
	basePaths []string      // 要清理的基础目录
	maxAge    time.Duration // 文件最大保留时间
	interval  time.Duration // 清理间隔
	stopChan  chan struct{} // 停止信号
}

// NewTempDirCleaner 创建清理器
func NewTempDirCleaner() *TempDirCleaner {
	return &TempDirCleaner{
		basePaths: []string{
			"cache/temp_scan_quick",
			"cache/temp_scan_async",
		},
		maxAge:   30 * time.Minute, // 30分钟前的临时文件认为是残留
		interval: 10 * time.Minute, // 每10分钟清理一次
		stopChan: make(chan struct{}),
	}
}

// Start 启动后台清理任务
func (c *TempDirCleaner) Start() {
	log.Printf("🧹 启动临时目录清理器（每%v清理一次，删除%v前的文件）", c.interval, c.maxAge)

	// 立即执行一次清理
	go c.cleanOnce()

	// 定期清理
	ticker := time.NewTicker(c.interval)
	go func() {
		for {
			select {
			case <-ticker.C:
				c.cleanOnce()
			case <-c.stopChan:
				ticker.Stop()
				log.Printf("🛑 临时目录清理器已停止")
				return
			}
		}
	}()
}

// Stop 停止清理任务
func (c *TempDirCleaner) Stop() {
	close(c.stopChan)
}

// cleanOnce 执行一次清理
func (c *TempDirCleaner) cleanOnce() {
	now := time.Now()
	cutoff := now.Add(-c.maxAge)

	totalCleaned := 0
	totalSize := int64(0)

	for _, basePath := range c.basePaths {
		// 检查基础目录是否存在
		if _, err := os.Stat(basePath); os.IsNotExist(err) {
			continue
		}

		// 遍历子目录
		entries, err := os.ReadDir(basePath)
		if err != nil {
			log.Printf("⚠️ 读取目录失败 %s: %v", basePath, err)
			continue
		}

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}

			dirPath := filepath.Join(basePath, entry.Name())

			// 获取目录信息
			info, err := entry.Info()
			if err != nil {
				continue
			}

			// 检查是否超过保留时间
			if info.ModTime().Before(cutoff) {
				// 计算目录大小
				size := getDirSize(dirPath)

				// 删除目录
				if err := os.RemoveAll(dirPath); err != nil {
					log.Printf("⚠️ 清理临时目录失败 %s: %v", dirPath, err)
				} else {
					totalCleaned++
					totalSize += size
					log.Printf("🧹 清理过期临时目录: %s (大小: %.2f MB, 创建于: %s)",
						dirPath, float64(size)/(1024*1024), info.ModTime().Format("2006-01-02 15:04:05"))
				}
			}
		}
	}

	if totalCleaned > 0 {
		log.Printf("✅ 清理完成: 删除 %d 个目录，释放 %.2f MB 空间", totalCleaned, float64(totalSize)/(1024*1024))
	}
}

// getDirSize 计算目录大小
func getDirSize(path string) int64 {
	var size int64
	filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size
}
