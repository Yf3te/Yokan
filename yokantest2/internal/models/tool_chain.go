package models

import (
	"time"

	"gorm.io/gorm"
)

// ToolChain 工具链模型
type ToolChain struct {
	ID          uint           `json:"id" gorm:"primarykey"`
	Name        string         `json:"name" gorm:"not null"`
	Description string         `json:"description"`
	Category    string         `json:"category"`
	Status      string         `json:"status" gorm:"default:'draft'"` // draft, active, inactive
	Config      string         `json:"config" gorm:"type:text"`       // JSON配置
	Nodes       []ToolNode     `json:"nodes" gorm:"foreignKey:ChainID;constraint:OnDelete:CASCADE"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"-" gorm:"index"`
}

// ToolNode 工具节点模型
type ToolNode struct {
	ID          uint           `json:"id" gorm:"primarykey"`
	ChainID     uint           `json:"chain_id" gorm:"not null"`
	NodeID      string         `json:"node_id" gorm:"not null;uniqueIndex:idx_chain_node"` // 前端节点ID
	Name        string         `json:"name" gorm:"not null"`
	ToolType    string         `json:"tool_type" gorm:"not null"`
	Description string         `json:"description"`
	Icon        string         `json:"icon"`
	Color       string         `json:"color"`
	PositionX   int            `json:"position_x"`
	PositionY   int            `json:"position_y"`
	ParentID    string         `json:"parent_id"`                    // 父节点ID
	Children    string         `json:"children" gorm:"type:text"`    // JSON数组，子节点ID列表
	Status      string         `json:"status" gorm:"default:'idle'"` // idle, running, completed, error, paused
	Progress    int            `json:"progress" gorm:"default:0"`
	Enabled     bool           `json:"enabled" gorm:"default:true"`
	Config      string         `json:"config" gorm:"type:text"`      // JSON配置：超时、线程数等
	InputData   string         `json:"input_data" gorm:"type:text"`  // JSON数组，输入数据
	OutputData  string         `json:"output_data" gorm:"type:text"` // JSON数组，输出数据
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"-" gorm:"index"`
}

// ToolChainExecution 工具链执行记录
type ToolChainExecution struct {
	ID             uint            `json:"id" gorm:"primarykey"`
	ChainID        uint            `json:"chain_id" gorm:"not null"`
	Status         string          `json:"status" gorm:"default:'running'"` // running, completed, failed, cancelled
	StartTime      time.Time       `json:"start_time"`
	EndTime        *time.Time      `json:"end_time"`
	TotalNodes     int             `json:"total_nodes"`
	CompletedNodes int             `json:"completed_nodes"`
	FailedNodes    int             `json:"failed_nodes"`
	Results        string          `json:"results" gorm:"type:text"` // JSON格式的执行结果
	NodeExecutions []NodeExecution `json:"node_executions" gorm:"foreignKey:ExecutionID;constraint:OnDelete:CASCADE"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	DeletedAt      gorm.DeletedAt  `json:"-" gorm:"index"`
}

// NodeExecution 节点执行记录
type NodeExecution struct {
	ID          uint           `json:"id" gorm:"primarykey"`
	ExecutionID uint           `json:"execution_id" gorm:"not null"`
	NodeID      string         `json:"node_id" gorm:"not null"`
	Status      string         `json:"status" gorm:"default:'pending'"` // pending, running, completed, failed, skipped
	StartTime   *time.Time     `json:"start_time"`
	EndTime     *time.Time     `json:"end_time"`
	Progress    int            `json:"progress" gorm:"default:0"`
	InputData   string         `json:"input_data" gorm:"type:text"`
	OutputData  string         `json:"output_data" gorm:"type:text"`
	ErrorMsg    string         `json:"error_msg"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"-" gorm:"index"`
}
