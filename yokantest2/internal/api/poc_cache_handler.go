package api

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/pkg/poccache"
)

// POCCacheHandler POC缓存管理处理器
type POCCacheHandler struct {
	DB           *gorm.DB
	CacheManager *poccache.CacheManager
}

// NewPOCCacheHandler 创建缓存管理处理器
func NewPOCCacheHandler(db *gorm.DB, cacheManager *poccache.CacheManager) *POCCacheHandler {
	return &POCCacheHandler{
		DB:           db,
		CacheManager: cacheManager,
	}
}

// GetCacheStats 获取缓存统计信息
func (h *POCCacheHandler) GetCacheStats(c *gin.Context) {
	stats, err := h.CacheManager.GetCacheStats()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取缓存统计失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    stats,
	})
}

// RebuildCache 重建缓存
func (h *POCCacheHandler) RebuildCache(c *gin.Context) {
	// 查询所有POC
	var pocs []models.PocYaml
	if err := h.DB.Find(&pocs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询POC失败",
			"error":   err.Error(),
		})
		return
	}

	// 重建缓存
	if err := h.CacheManager.RebuildCache(pocs); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "重建缓存失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("缓存重建完成，共 %d 个POC", len(pocs)),
	})
}

// ClearCache 清空缓存
func (h *POCCacheHandler) ClearCache(c *gin.Context) {
	if err := h.CacheManager.ClearAll(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "清空缓存失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "缓存已清空",
	})
}

// SyncPOC 同步单个POC到缓存
func (h *POCCacheHandler) SyncPOC(c *gin.Context) {
	var req struct {
		POCID uint `json:"poc_id" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 查询POC
	var poc models.PocYaml
	if err := h.DB.First(&poc, req.POCID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "POC不存在",
			"error":   err.Error(),
		})
		return
	}

	// 同步到缓存
	if err := h.CacheManager.SyncPOC(&poc); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "同步失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "POC已同步到缓存",
	})
}

