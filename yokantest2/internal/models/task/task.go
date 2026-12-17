package task

import (
	"time"

	"gorm.io/gorm"
)

// Task 任务信息
type Task struct {
	ID          uint           `json:"id" gorm:"primaryKey"`
	ProjectID   uint           `json:"project_id" gorm:"index"`
	Name        string         `json:"name"`
	Type        string         `json:"type" gorm:"index"`       // 任务类型 (info_gathering, vuln_scan, etc.)
	Status      string         `json:"status" gorm:"index"`     // 任务状态 (pending, running, completed, failed)
	Progress    float64        `json:"progress"`                // 进度 (0-100)
	Result      string         `json:"result" gorm:"type:text"` // 任务结果，JSON 格式
	Targets     string         `json:"targets" gorm:"type:text"` // 目标列表，JSON 格式
	Config      string         `json:"config" gorm:"type:text"`  // 任务配置，JSON 格式
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	StartedAt   *time.Time     `json:"started_at"`   // 开始时间
	CompletedAt *time.Time     `json:"completed_at"` // 完成时间
	DeletedAt   gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// TableName 指定表名
func (Task) TableName() string {
	return "tasks"
}
