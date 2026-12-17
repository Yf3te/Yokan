package models

import (
	"time"

	"gorm.io/gorm"
)

// POCScanTask POC扫描任务
type POCScanTask struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 任务基本信息
	TaskName string `gorm:"size:200" json:"task_name"`      // 任务名称
	TaskKind string `gorm:"size:50;index" json:"task_kind"` // 任务类型: poc_scan, custom_poc_test
	Target   string `gorm:"type:text" json:"target"`        // 扫描目标URL（支持换行分隔的批量目标）
	Status   string `gorm:"size:50;index" json:"status"`    // 任务状态: pending, running, completed, failed, cancelled

	// POC信息
	POCIDs         string `gorm:"type:text" json:"poc_ids"`        // POC ID列表（JSON数组）
	POCCount       int    `json:"poc_count"`                       // POC数量
	SeverityFilter string `gorm:"size:200" json:"severity_filter"` // 严重程度过滤
	CustomPOC      string `gorm:"type:text" json:"-"`              // 自定义POC内容（Nuclei YAML），不直接返回前端
	ScanParams     string `gorm:"type:text" json:"scan_params"`    // 扫描参数快照（JSON）

	// 执行信息
	NucleiToolName string     `gorm:"size:100" json:"nuclei_tool_name"` // Nuclei工具名称
	Command        string     `gorm:"type:text" json:"command"`         // 执行的命令
	StartTime      *time.Time `json:"start_time"`                       // 开始时间
	EndTime        *time.Time `json:"end_time"`                         // 结束时间
	ExecutionTime  float64    `json:"execution_time"`                   // 执行时长（秒）

	// 进度信息
	Progress       int    `json:"progress"`                    // 进度百分比 (0-100)
	CurrentPOC     string `gorm:"size:200" json:"current_poc"` // 当前执行的POC
	ProcessedCount int    `json:"processed_count"`             // 已处理数量
	TotalCount     int    `json:"total_count"`                 // 总数量

	// 结果信息
	VulnCount     int    `json:"vuln_count"`                      // 发现的漏洞数量
	TotalResults  int    `json:"total_results"`                   // 总结果数量
	RawOutput     string `gorm:"type:text" json:"raw_output"`     // 原始输出
	ParsedResults string `gorm:"type:text" json:"parsed_results"` // 解析后的结果（JSON）
	ErrorMessage  string `gorm:"type:text" json:"error_message"`  // 错误信息

	// 关联信息
	FingerprintResultID uint `gorm:"index" json:"fingerprint_result_id"` // 关联的指纹结果ID
	UserID              uint `gorm:"index" json:"user_id,omitempty"`     // 创建任务的用户ID
}

// TableName 指定表名
func (POCScanTask) TableName() string {
	return "poc_scan_tasks"
}
