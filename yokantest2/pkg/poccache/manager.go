package poccache

import (
	"crypto/md5"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
)

// CacheManager POC缓存管理器
type CacheManager struct {
	CacheDir string
	mu       sync.RWMutex
}

// NewCacheManager 创建缓存管理器
func NewCacheManager(cacheDir string) *CacheManager {
	if cacheDir == "" {
		cacheDir = "cache/nuclei_templates"
	}
	return &CacheManager{
		CacheDir: cacheDir,
	}
}

// Initialize 初始化缓存目录
func (m *CacheManager) Initialize() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 创建缓存目录结构
	dirs := []string{
		m.CacheDir,
		filepath.Join(m.CacheDir, "http"),
		filepath.Join(m.CacheDir, "dns"),
		filepath.Join(m.CacheDir, "tcp"),
		filepath.Join(m.CacheDir, "afrog"),
		filepath.Join(m.CacheDir, "custom"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("创建缓存目录失败 %s: %v", dir, err)
		}
	}

	fmt.Printf("✅ POC缓存目录初始化完成: %s\n", m.CacheDir)
	return nil
}

// SyncPOC 同步单个POC到缓存
func (m *CacheManager) SyncPOC(poc *models.PocYaml) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if poc.YamlContent == "" {
		return fmt.Errorf("POC内容为空，无法缓存")
	}

	// 确定缓存子目录
	subDir := m.getSubDir(poc)
	targetDir := filepath.Join(m.CacheDir, subDir)

	// 生成安全的文件名
	filename := m.generateFilename(poc)
	filePath := filepath.Join(targetDir, filename)

	// 写入YAML内容
	if err := os.WriteFile(filePath, []byte(poc.YamlContent), 0644); err != nil {
		return fmt.Errorf("写入缓存文件失败 %s: %v", filename, err)
	}

	fmt.Printf("✅ POC已缓存: %s -> %s\n", poc.Name, filePath)
	return nil
}

// SyncBatch 批量同步POC到缓存
func (m *CacheManager) SyncBatch(pocs []models.PocYaml) (int, error) {
	successCount := 0
	var lastErr error

	for _, poc := range pocs {
		if err := m.SyncPOC(&poc); err != nil {
			fmt.Printf("⚠️ 缓存POC失败 [%s]: %v\n", poc.Name, err)
			lastErr = err
			continue
		}
		successCount++
	}

	fmt.Printf("📊 批量缓存完成: 成功 %d/%d\n", successCount, len(pocs))
	return successCount, lastErr
}

// RemovePOC 从缓存中删除POC
func (m *CacheManager) RemovePOC(poc *models.PocYaml) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	subDir := m.getSubDir(poc)
	filename := m.generateFilename(poc)
	filePath := filepath.Join(m.CacheDir, subDir, filename)

	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("删除缓存文件失败: %v", err)
	}

	fmt.Printf("🗑️ POC缓存已删除: %s\n", filePath)
	return nil
}

// ClearAll 清空所有缓存
func (m *CacheManager) ClearAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.RemoveAll(m.CacheDir); err != nil {
		return fmt.Errorf("清空缓存失败: %v", err)
	}

	// 重新初始化目录
	return m.Initialize()
}

// GetCacheStats 获取缓存统计信息
func (m *CacheManager) GetCacheStats() (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := make(map[string]int)

	err := filepath.Walk(m.CacheDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".yaml") {
			relPath, _ := filepath.Rel(m.CacheDir, path)
			category := filepath.Dir(relPath)
			if category == "." {
				category = "root"
			}
			stats[category]++
			stats["total"]++
		}
		return nil
	})

	return stats, err
}

// getSubDir 根据POC类型确定子目录
func (m *CacheManager) getSubDir(poc *models.PocYaml) string {
	// 根据POC类型判断（简化版）
	yamlLower := strings.ToLower(poc.YamlContent)

	// 检查是否是Afrog POC
	if strings.Contains(yamlLower, "afrog") || strings.Contains(poc.Tags, "afrog") {
		return "afrog"
	}

	// 根据协议类型判断
	if strings.Contains(yamlLower, "dns:") {
		return "dns"
	} else if strings.Contains(yamlLower, "tcp:") {
		return "tcp"
	} else if strings.Contains(yamlLower, "http:") {
		return "http"
	}

	return "custom"
}

// generateFilename 生成安全的文件名
func (m *CacheManager) generateFilename(poc *models.PocYaml) string {
	// 优先使用 template_id
	if poc.TemplateID != "" {
		// 替换路径分隔符和特殊字符
		safeID := strings.ReplaceAll(poc.TemplateID, "/", "_")
		safeID = strings.ReplaceAll(safeID, "\\", "_")
		safeID = strings.ReplaceAll(safeID, ":", "_")
		safeID = strings.ReplaceAll(safeID, " ", "_")
		return fmt.Sprintf("%s.yaml", safeID)
	}

	// 使用POC ID和名称
	safeName := strings.ReplaceAll(poc.Name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	safeName = strings.ReplaceAll(safeName, " ", "_")

	// 限制长度
	if len(safeName) > 100 {
		safeName = safeName[:100]
	}

	return fmt.Sprintf("%d_%s.yaml", poc.ID, safeName)
}

// GetContentHash 计算POC内容的哈希值（用于检测变化）
func (m *CacheManager) GetContentHash(content string) string {
	hash := md5.Sum([]byte(content))
	return fmt.Sprintf("%x", hash)
}

// NeedUpdate 检查缓存是否需要更新
func (m *CacheManager) NeedUpdate(poc *models.PocYaml) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	subDir := m.getSubDir(poc)
	filename := m.generateFilename(poc)
	filePath := filepath.Join(m.CacheDir, subDir, filename)

	// 文件不存在，需要创建
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return true, nil
	}

	// 读取现有文件内容
	existingContent, err := os.ReadFile(filePath)
	if err != nil {
		return true, err
	}

	// 比较内容哈希
	existingHash := m.GetContentHash(string(existingContent))
	newHash := m.GetContentHash(poc.YamlContent)

	return existingHash != newHash, nil
}

// RebuildCache 重建整个缓存
func (m *CacheManager) RebuildCache(pocs []models.PocYaml) error {
	startTime := time.Now()

	fmt.Printf("🔄 开始重建POC缓存...\n")

	// 清空现有缓存
	if err := m.ClearAll(); err != nil {
		return err
	}

	// 重新初始化
	if err := m.Initialize(); err != nil {
		return err
	}

	// 批量同步
	successCount, err := m.SyncBatch(pocs)

	duration := time.Since(startTime)
	fmt.Printf("✅ 缓存重建完成: %d/%d POC, 耗时 %v\n", successCount, len(pocs), duration)

	return err
}
