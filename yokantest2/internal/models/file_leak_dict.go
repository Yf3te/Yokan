
package models

import (
	"time"

	"gorm.io/gorm"
)

// FileLeakDict 文件泄露字典配置
type FileLeakDict struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 基本信息
	Name        string `gorm:"type:varchar(100);not null;uniqueIndex" json:"name"` // 配置名称
	Description string `gorm:"type:varchar(500)" json:"description"`               // 描述

	// 扫描配置
	ScanModes   string `gorm:"type:text" json:"scan_modes"`      // JSON array: ["wayback", "crawler", "smart_dict", "backup"]
	MaxDepth    int    `gorm:"default:3" json:"max_depth"`       // 爬虫最大深度
	MaxWorkers  int    `gorm:"default:10" json:"max_workers"`    // 并发数（Worker数量）
	Threads     int    `gorm:"default:50" json:"threads"`        // 线程数（每个Worker的线程数）
	Timeout     int    `gorm:"default:300" json:"timeout"`       // 超时时间（秒）
	VerifyFiles bool   `gorm:"default:true" json:"verify_files"` // 是否验证文件可访问性

	// 自定义字典（可选，补充smart_dict模式）
	CustomPaths string `gorm:"type:text" json:"custom_paths"` // 自定义路径列表，每行一个

	// 状态
	Enabled   bool `gorm:"default:true;index" json:"enabled"` // 是否启用
	IsDefault bool `gorm:"default:false" json:"is_default"`   // 是否为默认配置
}

// TableName 指定表名
func (FileLeakDict) TableName() string {
	return "file_leak_dicts"
}
