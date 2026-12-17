package models

import (
	"time"

	"gorm.io/gorm"
)

// Notification 任务完成通知
type Notification struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 通知基本信息
	Title   string `gorm:"type:varchar(255);not null" json:"title"`      // 通知标题
	Message string `gorm:"type:text" json:"message"`                     // 通知内容
	Type    string `gorm:"type:varchar(50);not null" json:"type"`        // 通知类型：task_complete, scan_complete, error, warning
	Level   string `gorm:"type:varchar(20);default:'info'" json:"level"` // 级别：info, success, warning, error

	// 关联信息
	TaskType  string `gorm:"type:varchar(100)" json:"task_type"` // 任务类型：port_scan, fingerprint, file_leak, poc_scan, etc.
	TaskID    string `gorm:"type:varchar(100)" json:"task_id"`   // 任务ID
	TargetURL string `gorm:"type:text" json:"target_url"`        // 跳转URL

	// 状态
	IsRead bool `gorm:"default:false" json:"is_read"` // 是否已读
	UserID uint `gorm:"index" json:"user_id"`         // 用户ID（预留）

	// 额外数据
	Metadata string `gorm:"type:jsonb" json:"metadata"` // 额外元数据（JSON格式）
}

// TableName 指定表名
func (Notification) TableName() string {
	return "notifications"
}
