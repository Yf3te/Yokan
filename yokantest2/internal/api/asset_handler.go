package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

// AssetHandler 资产管理处理器
type AssetHandler struct {
	DB *gorm.DB
}

// NewAssetHandler 创建资产管理处理器
func NewAssetHandler(db *gorm.DB) *AssetHandler {
	return &AssetHandler{DB: db}
}

// GetAssets 获取资产列表
func (h *AssetHandler) GetAssets(c *gin.Context) {
	// 查询参数
	assetType := c.Query("type")
	group := c.Query("group")
	testStatus := c.Query("test_status")
	search := c.Query("search")
	limit := c.DefaultQuery("limit", "50")
	offset := c.DefaultQuery("offset", "0")

	limitInt, _ := strconv.Atoi(limit)
	offsetInt, _ := strconv.Atoi(offset)

	// 构建查询
	query := h.DB.Model(&models.Asset{})

	if assetType != "" {
		query = query.Where("type = ?", assetType)
	}

	if group != "" {
		query = query.Where("\"group\" = ?", group)
	}

	if testStatus != "" {
		query = query.Where("test_status = ?", testStatus)
	}

	if search != "" {
		query = query.Where("value LIKE ? OR title LIKE ? OR notes LIKE ?",
			"%"+search+"%", "%"+search+"%", "%"+search+"%")
	}

	// 查询总数
	var total int64
	query.Count(&total)

	// 查询列表
	var assets []models.Asset
	if err := query.Order("priority DESC, created_at DESC").
		Limit(limitInt).
		Offset(offsetInt).
		Find(&assets).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询资产失败"})
		return
	}

	// 统计信息
	var stats struct {
		Total      int64 `json:"total"`
		Untested   int64 `json:"untested"`
		Testing    int64 `json:"testing"`
		Tested     int64 `json:"tested"`
		Vulnerable int64 `json:"vulnerable"`
		Safe       int64 `json:"safe"`
	}
	stats.Total = total
	var grouped []struct {
		TestStatus string
		Count      int64
	}
	if err := h.DB.Model(&models.Asset{}).
		Select("test_status, COUNT(*) as count").
		Group("test_status").
		Find(&grouped).Error; err == nil {
		for _, item := range grouped {
			switch item.TestStatus {
			case "untested":
				stats.Untested = item.Count
			case "testing":
				stats.Testing = item.Count
			case "tested":
				stats.Tested = item.Count
			case "vulnerable":
				stats.Vulnerable = item.Count
			case "safe":
				stats.Safe = item.Count
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"assets": assets,
		"total":  total,
		"stats":  stats,
	})
}

// GetAssetGroups 获取资产分组列表
func (h *AssetHandler) GetAssetGroups(c *gin.Context) {
	var groups []struct {
		Group string `json:"group"`
		Count int64  `json:"count"`
	}

	if err := h.DB.Model(&models.Asset{}).
		Select("\"group\", COUNT(*) as count").
		Where("\"group\" != ''").
		Group("\"group\"").
		Order("count DESC").
		Find(&groups).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询分组失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"groups": groups})
}

// CreateAsset 创建资产
func (h *AssetHandler) CreateAsset(c *gin.Context) {
	var asset models.Asset
	if err := c.ShouldBindJSON(&asset); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	// 检查是否已存在
	var existing models.Asset
	if err := h.DB.Where("type = ? AND value = ?", asset.Type, asset.Value).First(&existing).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "资产已存在", "asset": existing})
		return
	}

	if err := h.DB.Create(&asset).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建资产失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "创建成功", "asset": asset})
}

// UpdateAsset 更新资产
func (h *AssetHandler) UpdateAsset(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var asset models.Asset
	if err := c.ShouldBindJSON(&asset); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	asset.ID = uint(id)
	if err := h.DB.Save(&asset).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新资产失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "更新成功", "asset": asset})
}

// UpdateAssetStatus 更新资产测试状态
func (h *AssetHandler) UpdateAssetStatus(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var req struct {
		TestStatus string `json:"test_status" binding:"required"`
		TestedBy   string `json:"tested_by"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	now := time.Now()
	updates := map[string]interface{}{
		"test_status": req.TestStatus,
		"tested_at":   &now,
	}

	if req.TestedBy != "" {
		updates["tested_by"] = req.TestedBy
	}

	if err := h.DB.Model(&models.Asset{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新状态失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "状态更新成功"})
}

// UpdateAssetNotes 更新资产备注
func (h *AssetHandler) UpdateAssetNotes(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var req struct {
		Notes string `json:"notes"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	if err := h.DB.Model(&models.Asset{}).Where("id = ?", id).Update("notes", req.Notes).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新备注失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "备注更新成功"})
}

// DeleteAsset 删除资产
func (h *AssetHandler) DeleteAsset(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	if err := h.DB.Delete(&models.Asset{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// BatchDeleteAssets 批量删除资产
func (h *AssetHandler) BatchDeleteAssets(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	if err := h.DB.Delete(&models.Asset{}, req.IDs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "批量删除失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "批量删除成功"})
}

// ImportAssets 导入资产
func (h *AssetHandler) ImportAssets(c *gin.Context) {
	var req models.AssetImportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	uniqueByType := make(map[string]map[string]models.AssetItem)
	for _, item := range req.Assets {
		item.Type = strings.TrimSpace(item.Type)
		item.Value = strings.TrimSpace(item.Value)
		if item.Type == "" || item.Value == "" {
			continue
		}
		if uniqueByType[item.Type] == nil {
			uniqueByType[item.Type] = make(map[string]models.AssetItem)
		}
		uniqueByType[item.Type][item.Value] = item
	}

	var created, skipped int
	toCreate := make([]models.Asset, 0)
	for assetType, itemsByValue := range uniqueByType {
		values := make([]string, 0, len(itemsByValue))
		for value := range itemsByValue {
			values = append(values, value)
		}

		var existing []models.Asset
		if err := h.DB.Select("type", "value").Where("type = ? AND value IN ?", assetType, values).Find(&existing).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "查询已存在资产失败"})
			return
		}

		existingValues := make(map[string]struct{}, len(existing))
		for _, asset := range existing {
			existingValues[asset.Value] = struct{}{}
		}

		for value, item := range itemsByValue {
			if _, exists := existingValues[value]; exists {
				skipped++
				continue
			}
			toCreate = append(toCreate, models.Asset{
				Type:       item.Type,
				Value:      item.Value,
				Title:      item.Title,
				Tags:       item.Tags,
				Source:     req.Source,
				Group:      req.Group,
				ProjectID:  req.ProjectID,
				TestStatus: "untested",
			})
		}
	}

	if len(toCreate) > 0 {
		if err := h.DB.CreateInBatches(&toCreate, 200).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "批量导入资产失败"})
			return
		}
		created = len(toCreate)
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "导入完成",
		"created": created,
		"skipped": skipped,
		"total":   len(req.Assets),
	})
}

// ExportAssets 导出资产
func (h *AssetHandler) ExportAssets(c *gin.Context) {
	group := c.Query("group")
	testStatus := c.Query("test_status")
	_, limit := parsePagination(c, 1000, 5000)

	query := h.DB.Model(&models.Asset{})

	if group != "" {
		query = query.Where("\"group\" = ?", group)
	}

	if testStatus != "" {
		query = query.Where("test_status = ?", testStatus)
	}

	var assets []models.Asset
	if err := query.Limit(limit).Find(&assets).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "导出失败"})
		return
	}

	// 转换为导出格式
	var exportData []map[string]interface{}
	for _, asset := range assets {
		exportData = append(exportData, map[string]interface{}{
			"type":        asset.Type,
			"value":       asset.Value,
			"title":       asset.Title,
			"group":       asset.Group,
			"tags":        asset.Tags,
			"test_status": asset.TestStatus,
			"notes":       asset.Notes,
			"priority":    asset.Priority,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"assets":    exportData,
		"page_size": limit,
		"truncated": len(assets) >= limit,
		"total":     len(exportData),
	})
}
