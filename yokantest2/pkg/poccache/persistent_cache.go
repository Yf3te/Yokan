package poccache

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"yokantest2/internal/models"

	"gorm.io/gorm"
)

// PersistentCacheManager 持久化POC缓存管理器
type PersistentCacheManager struct {
	DB             *gorm.DB
	CacheDir       string
	mu             sync.RWMutex
	cachedPOCCount int
}

// NewPersistentCacheManager 创建持久化缓存管理器
func NewPersistentCacheManager(db *gorm.DB) *PersistentCacheManager {
	return &PersistentCacheManager{
		DB:       db,
		CacheDir: "cache/nuclei_templates",
	}
}

// SyncAllPOCs 同步所有POC到缓存目录
func (m *PersistentCacheManager) SyncAllPOCs() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	log.Printf("🔄 开始同步所有POC到持久化缓存...")

	// 创建缓存目录
	if err := os.MkdirAll(m.CacheDir, 0755); err != nil {
		return fmt.Errorf("创建缓存目录失败: %v", err)
	}

	// 查询所有POC
	var pocs []models.PocYaml
	if err := m.DB.Find(&pocs).Error; err != nil {
		return fmt.Errorf("查询POC失败: %v", err)
	}

	log.Printf("📊 数据库中共有 %d 个POC", len(pocs))

	// 批量写入（优化性能）
	successCount := 0
	errorCount := 0

	for _, poc := range pocs {
		if err := m.syncPOC(&poc); err != nil {
			errorCount++
			if errorCount <= 10 { // 只显示前10个错误
				log.Printf("⚠️ 同步POC失败 [%s]: %v", poc.TemplateID, err)
			}
		} else {
			successCount++
		}
	}

	m.cachedPOCCount = successCount

	if errorCount > 10 {
		log.Printf("⚠️ 共有 %d 个POC同步失败（仅显示前10个错误）", errorCount)
	}

	log.Printf("✅ POC同步完成: 成功 %d, 失败 %d", successCount, errorCount)
	return nil
}

// syncPOC 同步单个POC
func (m *PersistentCacheManager) syncPOC(poc *models.PocYaml) error {
	if poc.TemplateID == "" {
		return fmt.Errorf("POC缺少TemplateID")
	}

	// 🔥 所有POC都放在根目录，不分子目录（Nuclei更容易识别）
	targetDir := m.CacheDir

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return err
	}

	// 安全的文件名
	safeID := strings.ReplaceAll(poc.TemplateID, "/", "_")
	safeID = strings.ReplaceAll(safeID, "\\", "_")
	safeID = strings.ReplaceAll(safeID, ":", "_")
	filename := safeID + ".yaml"

	filePath := filepath.Join(targetDir, filename)

	// 写入文件
	return os.WriteFile(filePath, []byte(poc.YamlContent), 0644)
}

// SyncPOC 同步单个POC（导入时调用）
func (m *PersistentCacheManager) SyncPOC(poc *models.PocYaml) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncPOC(poc)
}

// DeletePOC 删除POC缓存
func (m *PersistentCacheManager) DeletePOC(templateID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if templateID == "" {
		return nil
	}

	// 🔥 直接在根目录查找
	safeID := strings.ReplaceAll(templateID, "/", "_")
	safeID = strings.ReplaceAll(safeID, "\\", "_")
	safeID = strings.ReplaceAll(safeID, ":", "_")
	filePath := filepath.Join(m.CacheDir, safeID+".yaml")

	if _, err := os.Stat(filePath); err == nil {
		if err := os.Remove(filePath); err != nil {
			log.Printf("⚠️ 删除POC缓存失败 [%s]: %v", templateID, err)
			return err
		} else {
			log.Printf("🗑️ 已删除POC缓存: %s", templateID)
		}
	}

	return nil
}

// GetCacheDir 获取缓存目录
func (m *PersistentCacheManager) GetCacheDir() string {
	return m.CacheDir
}

// GetStats 获取缓存统计
func (m *PersistentCacheManager) GetStats() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return map[string]interface{}{
		"cache_dir":   m.CacheDir,
		"cached_pocs": m.cachedPOCCount,
	}
}

// getSubDir 根据POC内容判断类型
func (m *PersistentCacheManager) getSubDir(poc *models.PocYaml) string {
	content := strings.ToLower(poc.YamlContent)

	// 检查协议类型
	if strings.Contains(content, "http:") || strings.Contains(content, "requests:") {
		return "http"
	}
	if strings.Contains(content, "dns:") {
		return "dns"
	}
	if strings.Contains(content, "tcp:") || strings.Contains(content, "network:") {
		return "tcp"
	}
	if strings.Contains(content, "ssl:") {
		return "ssl"
	}
	if strings.Contains(content, "headless:") {
		return "headless"
	}
	if strings.Contains(content, "javascript:") {
		return "javascript"
	}
	if strings.Contains(content, "file:") {
		return "file"
	}
	if strings.Contains(content, "code:") {
		return "code"
	}

	// 检查标签
	if strings.Contains(poc.Tags, "afrog") {
		return "afrog"
	}

	return "custom"
}
