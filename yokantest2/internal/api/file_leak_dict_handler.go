package api

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

// FileLeakDictHandler 文件泄露字典处理器
type FileLeakDictHandler struct {
	db *gorm.DB
}

// NewFileLeakDictHandler 创建字典处理器
func NewFileLeakDictHandler(db *gorm.DB) *FileLeakDictHandler {
	return &FileLeakDictHandler{db: db}
}

// GetDicts 获取字典列表
func (h *FileLeakDictHandler) GetDicts(c *gin.Context) {
	var dicts []models.FileLeakDict

	query := h.db.Model(&models.FileLeakDict{})

	// 支持按启用状态筛选
	if enabled := c.Query("enabled"); enabled != "" {
		query = query.Where("enabled = ?", enabled == "true")
	}

	if err := query.Order("is_default DESC, created_at DESC").Find(&dicts).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data":    dicts,
	})
}

// GetDict 获取单个字典
func (h *FileLeakDictHandler) GetDict(c *gin.Context) {
	id := c.Param("id")

	var dict models.FileLeakDict
	if err := h.db.First(&dict, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "字典不存在"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "查询失败"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data":    dict,
	})
}

// CreateDict 创建字典
func (h *FileLeakDictHandler) CreateDict(c *gin.Context) {
	var dict models.FileLeakDict
	if err := c.ShouldBindJSON(&dict); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 如果设置为默认，取消其他默认配置
	if dict.IsDefault {
		h.db.Model(&models.FileLeakDict{}).Where("is_default = ?", true).Update("is_default", false)
	}

	if err := h.db.Create(&dict).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "创建成功",
		"data":    dict,
	})
}

// UpdateDict 更新字典
func (h *FileLeakDictHandler) UpdateDict(c *gin.Context) {
	id := c.Param("id")

	var dict models.FileLeakDict
	if err := h.db.First(&dict, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "字典不存在"})
		return
	}

	var updates models.FileLeakDict
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 如果设置为默认，取消其他默认配置
	if updates.IsDefault && !dict.IsDefault {
		h.db.Model(&models.FileLeakDict{}).Where("is_default = ? AND id != ?", true, id).Update("is_default", false)
	}

	if err := h.db.Model(&dict).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "更新成功",
		"data":    dict,
	})
}

// DeleteDict 删除字典
func (h *FileLeakDictHandler) DeleteDict(c *gin.Context) {
	id := c.Param("id")

	if err := h.db.Delete(&models.FileLeakDict{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "删除成功",
	})
}

// GetDefaultDict 获取默认字典
func (h *FileLeakDictHandler) GetDefaultDict(c *gin.Context) {
	var dict models.FileLeakDict
	if err := h.db.Where("is_default = ? AND enabled = ?", true, true).First(&dict).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			// 返回内置默认配置
			defaultModes, _ := json.Marshal([]string{"wayback", "crawler", "smart_dict", "backup"})
			c.JSON(http.StatusOK, gin.H{
				"code":    200,
				"message": "success",
				"data": gin.H{
					"id":           0,
					"name":         "内置默认配置",
					"scan_modes":   string(defaultModes),
					"max_depth":    3,
					"max_workers":  10,
					"threads":      50,
					"timeout":      300,
					"verify_files": true,
					"custom_paths": "",
				},
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data":    dict,
	})
}

// SetDefault 设置默认字典
func (h *FileLeakDictHandler) SetDefault(c *gin.Context) {
	id := c.Param("id")

	// 取消所有默认配置
	h.db.Model(&models.FileLeakDict{}).Where("is_default = ?", true).Update("is_default", false)

	// 设置新的默认配置
	if err := h.db.Model(&models.FileLeakDict{}).Where("id = ?", id).Update("is_default", true).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "设置失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "设置成功",
	})
}

// QuickScan 快速扫描（使用默认或指定配置）
func (h *FileLeakDictHandler) QuickScan(c *gin.Context) {
	var req struct {
		URL    string `json:"url" binding:"required"`
		DictID uint   `json:"dict_id"` // 0表示使用默认配置
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 获取配置
	var dict models.FileLeakDict
	if req.DictID > 0 {
		if err := h.db.First(&dict, req.DictID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "配置不存在"})
			return
		}
	} else {
		// 使用默认配置
		if err := h.db.Where("is_default = ? AND enabled = ?", true, true).First(&dict).Error; err != nil {
			// 使用内置默认值
			defaultModes, _ := json.Marshal([]string{"wayback", "crawler", "smart_dict", "backup"})
			dict = models.FileLeakDict{
				Name:        "内置默认配置",
				ScanModes:   string(defaultModes),
				MaxDepth:    3,
				MaxWorkers:  10,
				Threads:     50,
				Timeout:     300,
				VerifyFiles: true,
			}
		}
	}

	// 调用文件泄露扫描器
	fileLeakHandler := NewFileLeakHandler(h.db)

	var scanModes []string
	json.Unmarshal([]byte(dict.ScanModes), &scanModes)

	scanModesJSON, _ := json.Marshal(scanModes)
	task := &models.FileLeakScanTask{
		TaskName:    "快速扫描 - " + req.URL,
		TargetURL:   req.URL,
		ScanModes:   string(scanModesJSON),
		MaxDepth:    dict.MaxDepth,
		MaxWorkers:  dict.MaxWorkers,
		VerifyFiles: dict.VerifyFiles,
		Status:      "pending",
	}

	if err := h.db.Create(task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建任务失败"})
		return
	}

	// 异步执行扫描
	go func() {
		ctx := c.Request.Context()
		if err := fileLeakHandler.scanner.StartScan(ctx, task); err != nil {
			task.Status = "failed"
			task.ErrorMsg = err.Error()
			h.db.Save(task)
		}
	}()

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "扫描任务已创建",
		"data": gin.H{
			"task_id": task.ID,
			"url":     req.URL,
			"dict":    dict.Name,
		},
	})
}
