package api

import (
	"archive/zip"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/pkg/nuclei"
	"yokantest2/pkg/poccache"
)

// POCImportHandler POC导入处理器
type POCImportHandler struct {
	DB                     *gorm.DB
	PersistentCacheManager *poccache.PersistentCacheManager // 🔥 持久化缓存管理器
}

// NewPOCImportHandler 创建POC导入处理器
func NewPOCImportHandler(db *gorm.DB, persistentCacheManager *poccache.PersistentCacheManager) *POCImportHandler {
	// 启动定时清理任务
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			globalProgressManager.CleanupOldProgress()
		}
	}()

	return &POCImportHandler{
		DB:                     db,
		PersistentCacheManager: persistentCacheManager,
	}
}

func (h *POCImportHandler) ensurePOCImportSchema() error {
	return database.AutoMigrate(
		h.DB,
		&models.FingerprintRule{},
		&models.PocYaml{},
		&models.FingerprintRulePocMapping{},
		&models.POCScanTask{},
	)
}

// GetImportProgress 获取导入进度
func (h *POCImportHandler) GetImportProgress(c *gin.Context) {
	taskID := c.Query("task_id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请提供task_id参数",
		})
		return
	}

	progress := globalProgressManager.GetProgress(taskID)
	if progress == nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "未找到该任务",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    progress,
	})
}

// ImportYAML 导入单个YAML POC
func (h *POCImportHandler) ImportYAML(c *gin.Context) {
	// 🔥 检查数据库连接
	if h.DB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "数据库未连接，无法导入POC",
		})
		return
	}
	if err := h.ensurePOCImportSchema(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "初始化POC数据表失败",
			"error":   err.Error(),
		})
		return
	}

	// 从表单获取文件
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "获取文件失败",
			"error":   err.Error(),
		})
		return
	}
	defer file.Close()

	// 读取文件内容
	content, err := io.ReadAll(file)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "读取文件失败",
			"error":   err.Error(),
		})
		return
	}

	// 解析Nuclei模板
	template, err := nuclei.ParseNucleiYAML(string(content))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "解析YAML失败",
			"error":   err.Error(),
		})
		return
	}

	// 转换为数据库模型
	poc := convertTemplateToPOC(template)

	// 🔥 智能去重检测：检查是否已存在相同的POC
	var existingPOC models.PocYaml
	err = h.DB.Where("template_id = ?", poc.TemplateID).First(&existingPOC).Error
	if err == nil {
		// 已存在，返回冲突信息
		c.JSON(http.StatusConflict, gin.H{
			"success": false,
			"message": fmt.Sprintf("POC已存在: %s", poc.TemplateID),
			"data": gin.H{
				"existing_poc":   existingPOC,
				"duplicate_type": "template_id",
			},
		})
		return
	}

	// 保存到数据库
	if err := h.DB.Create(&poc).Error; err != nil {
		// 检查是否是其他类型的重复错误
		if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
			c.JSON(http.StatusConflict, gin.H{
				"success": false,
				"message": fmt.Sprintf("POC已存在（数据库约束）: %s", template.ID),
			})
			return
		}

		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "保存POC失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 同步到持久化缓存
	if h.PersistentCacheManager != nil {
		if err := h.PersistentCacheManager.SyncPOC(&poc); err != nil {
			log.Printf("⚠️ 同步POC到缓存失败 [%s]: %v", poc.TemplateID, err)
			// 不阻断导入，只记录日志
		}
	}

	log.Printf("✅ 成功导入POC: %s (%s)", template.Info.Name, header.Filename)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "导入成功",
		"data":    poc,
	})
}

// ImportZIP 导入ZIP文件（批量导入 - 异步处理）
func (h *POCImportHandler) ImportZIP(c *gin.Context) {
	log.Printf("🔵 收到ZIP导入请求")

	// 🔥 检查数据库连接
	if h.DB == nil {
		log.Printf("❌ 数据库未连接，无法导入POC")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "数据库未连接，无法导入POC。请检查PostgreSQL服务是否正在运行。",
		})
		return
	}
	if err := h.ensurePOCImportSchema(); err != nil {
		log.Printf("❌ 初始化POC数据表失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "初始化POC数据表失败",
			"error":   err.Error(),
		})
		return
	}

	// 从表单获取文件
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		log.Printf("❌ 获取文件失败: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "获取文件失败",
			"error":   err.Error(),
		})
		return
	}
	defer file.Close()

	log.Printf("📦 开始处理ZIP文件: %s (大小: %.2f MB)", header.Filename, float64(header.Size)/1024/1024)

	// 创建临时文件
	tempFile, err := os.CreateTemp("", "poc-*.zip")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建临时文件失败",
			"error":   err.Error(),
		})
		return
	}

	// 将上传的文件内容写入临时文件
	if _, err := io.Copy(tempFile, file); err != nil {
		os.Remove(tempFile.Name())
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "写入临时文件失败",
			"error":   err.Error(),
		})
		return
	}
	tempFile.Close()

	// 生成任务ID
	taskID := fmt.Sprintf("poc-import-%d", time.Now().Unix())

	// 创建进度跟踪
	globalProgressManager.CreateProgress(taskID)

	// 启动异步任务
	go func() {
		defer os.Remove(tempFile.Name())

		log.Printf("🚀 [%s] 开始异步导入POC", taskID)
		stats, err := h.importFromZIPFileWithProgress(tempFile.Name(), taskID)

		if err != nil {
			log.Printf("❌ [%s] 导入失败: %v", taskID, err)
			globalProgressManager.FailProgress(taskID, err.Error())
		} else {
			log.Printf("✅ [%s] 导入完成: 总计=%d, 成功=%d, 失败=%d, 跳过=%d",
				taskID, stats.Total, stats.Success, stats.Failed, stats.Skipped)

			// 🔥 批量同步新导入的POC到持久化缓存
			if h.PersistentCacheManager != nil && stats.Success > 0 {
				log.Printf("🔄 [%s] 开始同步POC到持久化缓存...", taskID)
				// 查询刚导入的POC（最近创建的）
				var recentPOCs []models.PocYaml
				h.DB.Order("created_at DESC").Limit(stats.Success).Find(&recentPOCs)

				syncCount := 0
				for _, poc := range recentPOCs {
					if err := h.PersistentCacheManager.SyncPOC(&poc); err != nil {
						log.Printf("⚠️ [%s] 同步POC失败 [%s]: %v", taskID, poc.TemplateID, err)
					} else {
						syncCount++
					}
				}
				log.Printf("✅ [%s] 缓存同步完成: %d/%d 个POC", taskID, syncCount, len(recentPOCs))
			}

			globalProgressManager.CompleteProgressWithStats(taskID, stats)
		}
	}()

	// 立即返回，告知用户异步处理中
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("已接收文件 %s，正在后台处理，请稍候刷新POC列表查看结果", header.Filename),
		"data": gin.H{
			"task_id": taskID,
			"status":  "processing",
			"tip":     "大文件导入需要较长时间，请耐心等待。可以先关闭此窗口，稍后查看POC列表。",
		},
	})
}

// ImportFolder 导入文件夹（递归扫描 - 异步处理）
func (h *POCImportHandler) ImportFolder(c *gin.Context) {
	if h.DB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "数据库未连接，无法导入POC",
		})
		return
	}
	if err := h.ensurePOCImportSchema(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "初始化POC数据表失败",
			"error":   err.Error(),
		})
		return
	}

	var req struct {
		Path string `json:"path" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 检查路径是否存在
	if _, err := os.Stat(req.Path); os.IsNotExist(err) {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "指定路径不存在",
			"error":   err.Error(),
		})
		return
	}

	// 生成任务ID
	taskID := fmt.Sprintf("poc-import-%d", time.Now().Unix())

	// 启动异步任务
	go func() {
		log.Printf("🚀 [%s] 开始异步导入文件夹: %s", taskID, req.Path)
		stats, err := h.importFromFolder(req.Path)

		if err != nil {
			log.Printf("❌ [%s] 导入失败: %v", taskID, err)
		} else {
			log.Printf("✅ [%s] 导入完成: 总计=%d, 成功=%d, 失败=%d, 跳过=%d",
				taskID, stats.Total, stats.Success, stats.Failed, stats.Skipped)
		}
	}()

	// 立即返回
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("已开始导入 %s，正在后台处理", req.Path),
		"data": gin.H{
			"task_id": taskID,
			"status":  "processing",
			"tip":     "大量文件导入需要较长时间，请耐心等待。可以查看后端日志了解进度。",
		},
	})
}

// ImportStats 导入统计信息
type ImportStats struct {
	Total        int            `json:"total"`
	Success      int            `json:"success"`
	Failed       int            `json:"failed"`
	Skipped      int            `json:"skipped"`
	Errors       []string       `json:"errors,omitempty"`        // 废弃，保留兼容性
	ErrorSummary map[string]int `json:"error_summary,omitempty"` // 错误类型统计汇总
}

func classifyPOCImportError(err error) (category string, skipped bool) {
	errMsg := err.Error()
	switch {
	case strings.Contains(errMsg, "已存在"):
		return "POC已存在", true
	case nuclei.IsNonPOCTemplateError(err) ||
		strings.Contains(errMsg, "模板缺少ID字段") ||
		strings.Contains(errMsg, "模板缺少Name字段") ||
		strings.Contains(errMsg, "模板缺少可支持的请求列表"):
		return "非POC模板YAML", true
	case strings.Contains(errMsg, "不支持的类型"):
		return "不支持的类型(仅支持HTTP/DNS/TCP及Afrog规则)", true
	case strings.Contains(errMsg, "解析YAML失败") || strings.Contains(errMsg, "yaml:"):
		return "YAML解析失败", false
	case strings.Contains(errMsg, "缺少必需字段"):
		return "缺少必需字段(id或name)", false
	case strings.Contains(errMsg, "数据库保存失败"):
		return "数据库保存失败", false
	default:
		return "其他错误", false
	}
}

func (h *POCImportHandler) recordImportError(stats *ImportStats, filename string, err error) {
	category, skipped := classifyPOCImportError(err)
	if skipped {
		stats.Skipped++
	} else {
		stats.Failed++
	}
	stats.ErrorSummary[category]++

	switch category {
	case "YAML解析失败":
		// 只打印前3个解析错误的示例
		if stats.ErrorSummary[category] <= 3 {
			log.Printf("❌ [YAML解析失败] %s: %v", filename, err)
		}
	case "数据库保存失败":
		log.Printf("❌ [数据库错误] %s: %v", filename, err)
	case "其他错误":
		log.Printf("❌ [未知错误] %s: %v", filename, err)
	}
}

// importFromZIPFileWithProgress 从ZIP文件导入POC（带进度更新）
func (h *POCImportHandler) importFromZIPFileWithProgress(zipPath, taskID string) (*ImportStats, error) {
	stats := &ImportStats{
		ErrorSummary: make(map[string]int),
	}

	// 打开ZIP文件
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("打开ZIP文件失败: %v", err)
	}
	defer r.Close()

	// 第一遍：统计YAML文件总数
	totalYAML := 0
	for _, f := range r.File {
		if !f.FileInfo().IsDir() {
			ext := strings.ToLower(filepath.Ext(f.Name))
			if ext == ".yaml" || ext == ".yml" {
				totalYAML++
			}
		}
	}

	log.Printf("📊 ZIP文件包含 %d 个YAML文件", totalYAML)
	globalProgressManager.UpdateProgress(taskID, totalYAML, 0, 0, 0, 0, "正在解析...")

	// 第二遍：处理YAML文件
	processed := 0
	for _, f := range r.File {
		// 跳过目录
		if f.FileInfo().IsDir() {
			continue
		}

		// 只处理YAML/YML文件
		ext := strings.ToLower(filepath.Ext(f.Name))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		stats.Total++
		processed++

		// 更新进度（每10个文件更新一次）
		if processed%10 == 0 || processed == totalYAML {
			globalProgressManager.UpdateProgress(
				taskID,
				totalYAML,
				processed,
				stats.Success,
				stats.Failed,
				stats.Skipped,
				filepath.Base(f.Name),
			)
		}

		// 读取文件内容
		rc, err := f.Open()
		if err != nil {
			stats.Failed++
			if len(stats.Errors) < 50 {
				stats.Errors = append(stats.Errors, fmt.Sprintf("%s: 打开失败", filepath.Base(f.Name)))
			}
			continue
		}

		content, err := io.ReadAll(rc)
		rc.Close()

		if err != nil {
			stats.Failed++
			if len(stats.Errors) < 50 {
				stats.Errors = append(stats.Errors, fmt.Sprintf("%s: 读取失败", filepath.Base(f.Name)))
			}
			continue
		}

		// 导入POC
		if err := h.importPOCFromContent(string(content)); err != nil {
			h.recordImportError(stats, filepath.Base(f.Name), err)
		} else {
			stats.Success++
		}
	}

	log.Printf("✅ ZIP导入完成: 总计=%d, 成功=%d, 失败=%d, 跳过=%d",
		stats.Total, stats.Success, stats.Failed, stats.Skipped)

	return stats, nil
}

// importFromZIPFile 从ZIP文件导入POC（兼容旧方法）
func (h *POCImportHandler) importFromZIPFile(zipPath string) (*ImportStats, error) {
	return h.importFromZIPFileWithProgress(zipPath, "")
}

// importFromFolder 从文件夹递归导入POC
func (h *POCImportHandler) importFromFolder(folderPath string) (*ImportStats, error) {
	stats := &ImportStats{
		ErrorSummary: make(map[string]int),
	}

	// 递归遍历文件夹
	err := filepath.Walk(folderPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// 跳过目录
		if info.IsDir() {
			return nil
		}

		// 只处理YAML/YML文件
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		stats.Total++

		// 读取文件
		content, err := os.ReadFile(path)
		if err != nil {
			stats.Failed++
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: 读取失败", path))
			return nil // 继续处理其他文件
		}

		// 导入POC
		if err := h.importPOCFromContent(string(content)); err != nil {
			category, skipped := classifyPOCImportError(err)
			if skipped {
				stats.Skipped++
			} else {
				stats.Failed++
				stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", path, err))
			}
			stats.ErrorSummary[category]++
		} else {
			stats.Success++
		}

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("遍历文件夹失败: %v", err)
	}

	return stats, nil
}

// importPOCFromContent 从YAML内容导入POC
func (h *POCImportHandler) importPOCFromContent(content string) error {
	// 解析Nuclei模板
	template, err := nuclei.ParseNucleiYAML(content)
	if err != nil {
		return err // 直接返回解析错误
	}

	// 验证模板（仅支持HTTP/DNS/TCP）
	if !template.IsValid() {
		// 区分是缺少字段还是不支持的类型
		if template.ID == "" || template.Info.Name == "" {
			return fmt.Errorf("缺少必需字段(id或name)")
		}
		// 不支持的类型，标记为"跳过"
		return fmt.Errorf("不支持的类型(仅支持HTTP/DNS/TCP及Afrog规则)")
	}

	// 转换为数据库模型
	poc := convertTemplateToPOC(template)

	// 检查是否已存在
	var existing models.PocYaml
	if err := h.DB.Where("template_id = ?", template.ID).First(&existing).Error; err == nil {
		return fmt.Errorf("POC已存在: %s", template.ID)
	}

	// 保存到数据库
	if err := h.DB.Create(&poc).Error; err != nil {
		return fmt.Errorf("数据库保存失败: %v", err)
	}

	// 🔥 同步到持久化缓存
	if h.PersistentCacheManager != nil {
		if err := h.PersistentCacheManager.SyncPOC(&poc); err != nil {
			log.Printf("⚠️ 批量导入：同步POC到缓存失败 [%s]: %v", poc.TemplateID, err)
			// 不阻断导入，只记录日志
		}
	}

	return nil
}

// convertTemplateToPOC 将POC模板转换为数据库模型（兼容Nuclei和Afrog）
func convertTemplateToPOC(template *nuclei.NucleiTemplate) models.PocYaml {
	tags := template.GetTags()
	tagsStr := strings.Join(tags, ",")

	// 根据来源添加标签
	if template.Source != "" && template.Source != "auto" {
		if tagsStr != "" {
			tagsStr = template.Source + "," + tagsStr
		} else {
			tagsStr = template.Source
		}
	}

	return models.PocYaml{
		Name:        template.Info.Name,
		Description: template.Info.Description,
		YamlContent: template.Raw,
		Author:      template.GetAuthor(),
		TemplateID:  template.ID,
		Severity:    strings.ToLower(template.Info.Severity),
		Tags:        tagsStr,
		CVE:         template.GetCVE(),
		Product:     template.ExtractProduct(),
		Reference:   template.GetReference(),
		Confidence:  0.8, // 默认置信度
	}
}
