package models

import (
	"time"

	"gorm.io/gorm"
)

// SensitiveInfo 敏感信息发现结果
// 从JS文件中提取的敏感信息（云密钥、Token、内网IP、数据库连接等）
type SensitiveInfo struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 关联任务
	TaskID uint `gorm:"index:idx_sensitive_task;not null" json:"task_id"`

	// 发现来源
	SourceURL string `gorm:"type:varchar(1000)" json:"source_url"` // JS文件URL
	FileName  string `gorm:"type:varchar(255)" json:"file_name"`   // JS文件名

	// 敏感信息详情
	InfoType  string `gorm:"type:varchar(100);index" json:"info_type"`  // 如 Aliyun_AccessKeyId
	InfoValue string `gorm:"type:text" json:"info_value"`               // 匹配到的值
	Context   string `gorm:"type:text" json:"context,omitempty"`        // 上下文片段
	Category  string `gorm:"type:varchar(50);index" json:"category"`    // cloud_key, token, personal, database, endpoint, credential
	RiskLevel string `gorm:"type:varchar(20);index" json:"risk_level"`  // critical, high, medium, low
}

func (SensitiveInfo) TableName() string {
	return "sensitive_infos"
}
