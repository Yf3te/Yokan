package models

import (
	"time"

	"gorm.io/gorm"
)

// AttackChain 攻击链模型
type AttackChain struct {
	ID          uint           `json:"id" gorm:"primarykey"`
	Name        string         `json:"name" gorm:"not null"`
	Description string         `json:"description"`
	Category    string         `json:"category"`
	TargetType  string         `json:"target_type"`
	Status      string         `json:"status" gorm:"default:'draft'"` // draft, active, inactive
	Type        string         `json:"type" gorm:"default:'modular'"` // modular, traditional
	ToolNodes   string         `json:"tool_nodes" gorm:"type:text"`   // JSON格式存储工具节点数据
	Modules     []AttackModule `json:"modules" gorm:"foreignKey:ChainID;constraint:OnDelete:CASCADE"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"-" gorm:"index"`
}

// AttackModule 攻击模块模型
type AttackModule struct {
	ID              uint               `json:"id" gorm:"primarykey"`
	ChainID         uint               `json:"chain_id" gorm:"not null"`
	Name            string             `json:"name" gorm:"not null"`
	Type            string             `json:"type" gorm:"not null"` // domain, subdomain, ip, port, url, alive, fingerprint, vulnerability
	Description     string             `json:"description"`
	Icon            string             `json:"icon"`
	Color           string             `json:"color"`
	Order           int                `json:"order" gorm:"default:1"`
	Enabled         bool               `json:"enabled" gorm:"default:true"`
	Config          string             `json:"config" gorm:"type:text"`       // JSON配置
	Dependencies    string             `json:"dependencies" gorm:"type:text"` // JSON数组，依赖的模块ID
	Conditions      string             `json:"conditions" gorm:"type:text"`   // JSON数组，执行条件
	Tools           []AttackModuleTool `json:"tools" gorm:"foreignKey:ModuleID;constraint:OnDelete:CASCADE"`
	UniqueToolCount int                `json:"unique_tool_count" gorm:"-"` // 计算字段，不存储到数据库
	Executions      []AttackExecution  `json:"executions,omitempty" gorm:"foreignKey:ModuleID"`
	CreatedAt       time.Time          `json:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at"`
	DeletedAt       gorm.DeletedAt     `json:"-" gorm:"index"`
}

// AttackModuleTool 攻击模块工具关联
type AttackModuleTool struct {
	ID        uint           `json:"id" gorm:"primarykey"`
	ModuleID  uint           `json:"module_id" gorm:"not null"`
	ToolID    uint           `json:"tool_id" gorm:"not null"`
	ToolName  string         `json:"tool_name"`
	Config    string         `json:"config" gorm:"type:text"` // JSON配置
	Order     int            `json:"order" gorm:"default:1"`
	Enabled   bool           `json:"enabled" gorm:"default:true"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `json:"-" gorm:"index"`
}

// AttackExecution 攻击链执行记录
type AttackExecution struct {
	ID              uint                  `json:"id" gorm:"primarykey"`
	ExecUID         string                `json:"exec_uid" gorm:"size:100;index"`                // 运行时生成的唯一ID，形如 exec_xxx
	ProjectID       uint                  `json:"project_id" gorm:"index"`                       // 关联的项目ID
	Source          string                `json:"source" gorm:"size:50;default:'single_target'"` // 来源: single_target(单站渗透), project(项目)
	ChainID         uint                  `json:"chain_id" gorm:"not null"`
	ChainName       string                `json:"chain_name"`
	ModuleID        *uint                 `json:"module_id,omitempty"` // 如果是模块级执行记录
	Target          string                `json:"target"`
	OptionsSnapshot string                `json:"-" gorm:"type:text"`
	GraphSnapshot   string                `json:"-" gorm:"type:text"`
	Status          string                `json:"status" gorm:"default:'pending'"` // pending, queued, running, stopping, force_stopping, completed, failed, stopped
	CurrentStep     int                   `json:"current_step" gorm:"default:0"`
	TotalSteps      int                   `json:"total_steps" gorm:"default:0"`
	Progress        float64               `json:"progress" gorm:"default:0"`
	StartTime       *time.Time            `json:"start_time,omitempty"`
	EndTime         *time.Time            `json:"end_time,omitempty"`
	Results         string                `json:"results" gorm:"type:text"`        // JSON结果数据
	NodesSnapshot   string                `json:"nodes_snapshot" gorm:"type:text"` // 节点状态快照，轻量独立字段
	ErrorMessage    string                `json:"error_message"`
	Steps           []AttackExecutionStep `json:"steps,omitempty" gorm:"foreignKey:ExecutionID;constraint:OnDelete:CASCADE"`
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
	DeletedAt       gorm.DeletedAt        `json:"-" gorm:"index"`
}

// AttackExecutionStep 攻击链执行步骤记录
type AttackExecutionStep struct {
	ID           uint           `json:"id" gorm:"primarykey"`
	ExecutionID  uint           `json:"execution_id" gorm:"not null"`
	ModuleID     uint           `json:"module_id" gorm:"not null"`
	ToolID       *uint          `json:"tool_id,omitempty"`
	ToolName     string         `json:"tool_name"`
	Status       string         `json:"status" gorm:"default:'pending'"` // pending, running, completed, failed, skipped
	StartTime    *time.Time     `json:"start_time,omitempty"`
	EndTime      *time.Time     `json:"end_time,omitempty"`
	InputData    string         `json:"input_data" gorm:"type:text"`  // JSON输入数据
	OutputData   string         `json:"output_data" gorm:"type:text"` // JSON输出数据
	ErrorMessage string         `json:"error_message"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	DeletedAt    gorm.DeletedAt `json:"-" gorm:"index"`
}

// TableName 指定表名
func (AttackChain) TableName() string {
	return "attack_chains"
}

func (AttackModule) TableName() string {
	return "attack_modules"
}

func (AttackModuleTool) TableName() string {
	return "attack_module_tools"
}

func (AttackExecution) TableName() string {
	return "attack_executions"
}

func (AttackExecutionStep) TableName() string {
	return "attack_execution_steps"
}
