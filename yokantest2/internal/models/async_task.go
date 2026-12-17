package models

import "time"

// AsyncTask 异步任务模型（asynq + Redis 任务的 DB 持久化记录）
type AsyncTask struct {
	ID          string     `gorm:"primaryKey;size:36" json:"id"`
	Type        string     `gorm:"size:50;index" json:"type"`
	Status      string     `gorm:"size:20;index;default:pending" json:"status"`
	Progress    float64    `gorm:"default:0" json:"progress"`
	Message     string     `gorm:"size:500" json:"message"`
	Payload     string     `gorm:"type:text" json:"-"`
	Result      string     `gorm:"type:text" json:"result,omitempty"`
	Error       string     `gorm:"type:text" json:"error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

func (AsyncTask) TableName() string {
	return "async_tasks"
}
