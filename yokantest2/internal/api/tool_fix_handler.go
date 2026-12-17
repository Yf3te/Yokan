package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

// ToolFixHandler 工具修复处理器
type ToolFixHandler struct {
	DB *gorm.DB
}

// NewToolFixHandler 创建工具修复处理器
func NewToolFixHandler(db *gorm.DB) *ToolFixHandler {
	return &ToolFixHandler{DB: db}
}

// FixToolExecutionType 修复工具执行类型
func (h *ToolFixHandler) FixToolExecutionType(c *gin.Context) {
	// 修复 external_command -> external
	result := h.DB.Model(&models.Tool{}).
		Where("execution_type = ?", "external_command").
		Update("execution_type", "external")

	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "修复失败",
			"error":   result.Error.Error(),
		})
		return
	}

	// 查询修复后的工具
	var tools []models.Tool
	h.DB.Where("module = ?", "other").Find(&tools)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "修复完成",
		"data": gin.H{
			"fixed_count": result.RowsAffected,
			"tools":       tools,
		},
	})
}


