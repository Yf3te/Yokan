package models

import "time"

// EngineConfig 引擎配置模型
type EngineConfig struct {
	ID        uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Engine    string    `json:"engine" gorm:"type:varchar(50);not null;index"`
	UserID    uint      `json:"user_id" gorm:"not null;index"`
	Config    string    `json:"config" gorm:"type:text"`                           // JSON字符串存储配置
	CreatedAt time.Time `json:"created_at" gorm:"autoCreateTime"`
	UpdatedAt time.Time `json:"updated_at" gorm:"autoUpdateTime"`
}

// TableName 指定表名
func (EngineConfig) TableName() string {
	return "engine_configs"
}


