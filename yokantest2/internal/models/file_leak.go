package models

import (
	"time"

	"gorm.io/gorm"
)

// FileLeakScanTask 文件泄露扫描任务
type FileLeakScanTask struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 任务基本信息
	TaskName     string `gorm:"type:varchar(255)" json:"task_name"`
	TargetURL    string `gorm:"type:varchar(500);not null" json:"target_url"`
	FinalURL     string `gorm:"type:varchar(1000)" json:"final_url,omitempty"`
	Status       string `gorm:"type:varchar(50);default:'pending'" json:"status"` // pending, running, completed, failed
	TaskSource   string `gorm:"type:varchar(50);default:'standalone';index" json:"task_source,omitempty"`
	ParentTaskID string `gorm:"type:varchar(100);index" json:"parent_task_id,omitempty"`
	Hidden       bool   `gorm:"default:false;index" json:"hidden"`

	// 扫描配置
	ScanModes   string `gorm:"type:text" json:"scan_modes"` // JSON array: ["wayback", "crawler", "smart_dict", "backup"]
	MaxDepth    int    `gorm:"default:3" json:"max_depth"`
	MaxWorkers  int    `gorm:"default:10" json:"max_workers"`
	VerifyFiles bool   `gorm:"default:true" json:"verify_files"` // 是否验证文件可访问性

	// 统计信息
	TotalPaths    int `gorm:"default:0" json:"total_paths"`    // 总路径数
	VerifiedPaths int `gorm:"default:0" json:"verified_paths"` // 验证可访问的路径数
	Progress      int `gorm:"default:0" json:"progress"`       // 进度百分比

	// 结果关联
	ProjectID uint `gorm:"index" json:"project_id,omitempty"`

	// 错误信息
	ErrorMsg string `gorm:"type:text" json:"error_msg,omitempty"`

	// 🔥 发现的路由/端点（JSON格式存储，不受状态码过滤影响）
	DiscoveredRoutes string `gorm:"type:text" json:"discovered_routes,omitempty"`

	// 内存结果（不存储到数据库）
	Results []FileLeakResult `gorm:"-" json:"results,omitempty"`
}

// FileLeakResult 文件泄露扫描结果
// 🔥 P2-2: 添加复合索引优化查询性能
type FileLeakResult struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `gorm:"index:idx_task_created" json:"created_at"` // 🔥 P2-2: 复合索引 (task_id, created_at)
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 关联任务
	TaskID uint `gorm:"index:idx_task_created;index:idx_task_url;not null" json:"task_id"` // 🔥 P2-2: 多个复合索引

	// 文件信息
	URL      string `gorm:"type:varchar(1000);not null" json:"url"` // 完整URL（数据库兼容字段）
	FilePath string `gorm:"type:varchar(1000);not null" json:"file_path"`
	FullURL  string `gorm:"type:varchar(1000);index:idx_task_url;not null" json:"full_url"` // 🔥 P2-2: 复合索引 (task_id, full_url)
	FileType string `gorm:"type:varchar(50)" json:"file_type"`                              // backup, config, source, log, database, etc.

	// 来源信息
	Source string `gorm:"type:varchar(50);index" json:"source"` // 🔥 P2-2: 单列索引 (source)

	// 风险等级
	RiskLevel string `gorm:"type:varchar(20);not null;default:'low';index" json:"risk_level"` // 🔥 P2-2: 单列索引 (risk_level)

	// 验证信息
	IsVerified  bool   `gorm:"default:false;index" json:"is_verified"` // 🔥 P2-2: 单列索引 (is_verified)
	StatusCode  int    `gorm:"default:0;index" json:"status_code"`     // 🔥 P2-2: 单列索引 (status_code)
	ContentType string `gorm:"type:varchar(100)" json:"content_type"`
	ContentSize int64  `gorm:"default:0" json:"content_size"`

	// 文件内容摘要（可选）
	ContentPreview string `gorm:"type:text" json:"content_preview,omitempty"`

	// 下载信息
	IsDownloaded bool   `gorm:"default:false" json:"is_downloaded"`
	LocalPath    string `gorm:"type:varchar(500)" json:"local_path,omitempty"`

	// 🔥 AI 智能分析字段
	AIComment      string `gorm:"type:text" json:"ai_comment,omitempty"`                 // AI生成的路径注释/描述
	PathCategory   string `gorm:"type:varchar(50);index" json:"path_category,omitempty"` // 🔥 P2-2: 单列索引 (path_category)
	InferredParams string `gorm:"type:text" json:"inferred_params,omitempty"`            // 推断的参数 JSON: [{"name":"id","type":"int","desc":"用户ID"}]
	AIRiskLevel    string `gorm:"type:varchar(20);index" json:"ai_risk_level,omitempty"` // 🔥 P2-2: 单列索引 (ai_risk_level)
}

// FileLeakDiscoveredRoute 文件泄露扫描期间发现的路由/端点候选。
//
// 这张表刻意独立于 FileLeakResult：FileLeakResult 表示“已进入泄露验证流程的结果”，
// 而这里保存“从 HTML/JS/SourceMap/浏览器网络中观察到的路由情报”。这样 JS 路由不会因为
// 状态码、内容长度、静态后缀、SPA HTML 误判等泄露验证过滤而从前端消失。
type FileLeakDiscoveredRoute struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `gorm:"index" json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	TaskID uint `gorm:"not null;index;uniqueIndex:idx_file_leak_route_unique" json:"task_id"`

	Path         string `gorm:"type:text;not null;uniqueIndex:idx_file_leak_route_unique" json:"path"`
	Source       string `gorm:"type:varchar(80);not null;index;uniqueIndex:idx_file_leak_route_unique" json:"source"`
	SourceURL    string `gorm:"type:text" json:"source_url,omitempty"`
	EvidenceType string `gorm:"type:varchar(80);index" json:"evidence_type,omitempty"`
	Context      string `gorm:"type:text" json:"context,omitempty"`
}

// TableName 指定表名
func (FileLeakScanTask) TableName() string {
	return "file_leak_scan_tasks"
}

func (FileLeakResult) TableName() string {
	return "file_leak_results"
}

func (FileLeakDiscoveredRoute) TableName() string {
	return "file_leak_discovered_routes"
}
