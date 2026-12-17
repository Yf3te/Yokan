package api

import (
	"yokantest2/internal/auth"

	"gorm.io/gorm"
)

// NewAuthHandler 创建认证处理器
func NewAuthHandler(db *gorm.DB) *auth.Handler {
	service := auth.NewService(db)
	return auth.NewHandler(service)
}
