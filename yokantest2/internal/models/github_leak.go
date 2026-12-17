package models

import (
	"time"

	"gorm.io/gorm"
)

// GitHubLeakTask GitHub 泄露扫描任务
type GitHubLeakTask struct {
	ID             uint           `gorm:"primarykey" json:"id"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	DeletedAt      gorm.DeletedAt `gorm:"index" json:"-"`
	ProjectID      uint           `json:"project_id" gorm:"index"`
	Name           string         `json:"name" gorm:"size:255"`
	Domain         string         `json:"domain" gorm:"size:255;index"`
	Organization   string         `json:"organization" gorm:"size:255"`
	Keywords       string         `json:"keywords" gorm:"type:text"`   // JSON 数组
	FileTypes      string         `json:"file_types" gorm:"type:text"` // JSON 数组
	MaxResults     int            `json:"max_results" gorm:"default:100"`
	IncludePrivate bool           `json:"include_private" gorm:"default:false"`
	SearchMode     string         `json:"search_mode" gorm:"size:50;default:'custom'"` // custom=自定义搜索, system=系统构建搜索
	Status         string         `json:"status" gorm:"size:50;default:'pending'"`     // pending, running, completed, failed
	Progress       int            `json:"progress" gorm:"default:0"`
	TotalResults   int            `json:"total_results" gorm:"default:0"`
	ErrorMessage   string         `json:"error_message" gorm:"type:text"`
	StartedAt      *time.Time     `json:"started_at"`
	CompletedAt    *time.Time     `json:"completed_at"`
}

// GitHubLeakResult GitHub 泄露扫描结果
type GitHubLeakResult struct {
	ID            uint           `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `gorm:"index" json:"-"`
	TaskID        uint           `json:"task_id" gorm:"index"`
	ProjectID     uint           `json:"project_id" gorm:"index"`
	Repository    string         `json:"repository" gorm:"size:500;index"`
	FilePath      string         `json:"file_path" gorm:"size:1000"`
	FileURL       string         `json:"file_url" gorm:"size:1000"`
	LeakType      string         `json:"leak_type" gorm:"size:100;index"`
	Content       string         `json:"content" gorm:"type:text"`
	Severity      string         `json:"severity" gorm:"size:50;index"` // 严重, 高危, 中危, 低危
	Description   string         `json:"description" gorm:"type:text"`
	FoundAt       time.Time      `json:"found_at"`
	Verified      bool           `json:"verified" gorm:"default:false"`
	FalsePositive bool           `json:"false_positive" gorm:"default:false"`
	Notes         string         `json:"notes" gorm:"type:text"`
}

// TableName 指定表名
func (GitHubLeakTask) TableName() string {
	return "github_leak_tasks"
}

// TableName 指定表名
func (GitHubLeakResult) TableName() string {
	return "github_leak_results"
}
