package services

import (
	"fmt"
	"log"

	"yokantest2/internal/models"

	"gorm.io/gorm"
)

// ToolService 工具服务
type ToolService struct {
	db *gorm.DB
}

// NewToolService 创建工具服务
func NewToolService(db *gorm.DB) *ToolService {
	return &ToolService{
		db: db,
	}
}

// GetToolByID 根据ID获取工具
func (s *ToolService) GetToolByID(id uint) (*models.Tool, error) {
	var tool models.Tool
	if err := s.db.First(&tool, id).Error; err != nil {
		return nil, fmt.Errorf("工具不存在: %v", err)
	}
	return &tool, nil
}

// GetToolByName 根据名称获取工具
func (s *ToolService) GetToolByName(name string) (*models.Tool, error) {
	var tool models.Tool
	if err := s.db.Where("name = ?", name).First(&tool).Error; err != nil {
		return nil, fmt.Errorf("工具不存在: %v", err)
	}
	return &tool, nil
}

// ExecuteTool 执行工具
func (s *ToolService) ExecuteTool(toolID uint, parameters map[string]interface{}) (map[string]interface{}, error) {
	tool, err := s.GetToolByID(toolID)
	if err != nil {
		return nil, err
	}

	log.Printf("🔧 执行工具: %s (ID: %d)", tool.Name, tool.ID)

	// 这里可以根据工具类型调用不同的执行逻辑
	result := map[string]interface{}{
		"tool_id":    tool.ID,
		"tool_name":  tool.Name,
		"success":    true,
		"message":    "工具执行成功",
		"parameters": parameters,
	}

	return result, nil
} 