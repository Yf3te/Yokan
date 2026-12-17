package models

import "time"

// AttackChainResult 结构化攻击链结果。
// 大体量结果走独立行存储，避免持续膨胀 attack_executions.results 单行 JSON。
type AttackChainResult struct {
	ID uint `json:"id" gorm:"primaryKey"`

	ExecutionDBID uint   `json:"execution_db_id" gorm:"index:idx_attack_chain_results_exec_type_created,priority:1;uniqueIndex:idx_attack_chain_results_exec_type_hash,priority:1"`
	ExecutionUID  string `json:"execution_uid" gorm:"size:100;index:idx_attack_chain_results_exec_uid_type_created,priority:1"`
	ProjectID     uint   `json:"project_id" gorm:"index:idx_attack_chain_results_project_type_created,priority:1"`
	ChainID       uint   `json:"chain_id" gorm:"index"`
	NodeID        string `json:"node_id" gorm:"size:128;index"`
	ToolName      string `json:"tool_name" gorm:"size:255;index"`
	DataType      string `json:"data_type" gorm:"size:64;index:idx_attack_chain_results_exec_type_created,priority:2;index:idx_attack_chain_results_exec_uid_type_created,priority:2;index:idx_attack_chain_results_project_type_created,priority:2;uniqueIndex:idx_attack_chain_results_exec_type_hash,priority:2"`

	ParentID    string `json:"parent_id" gorm:"size:128;index"`
	SourceID    string `json:"source_id" gorm:"size:128;index"`
	ResultKey   string `json:"result_key" gorm:"size:512;index"`
	ResultHash  string `json:"result_hash" gorm:"size:40;uniqueIndex:idx_attack_chain_results_exec_type_hash,priority:3"`
	ResultValue string `json:"result_value" gorm:"type:text"`
	Payload     string `json:"payload" gorm:"type:text"`

	CreatedAt time.Time `json:"created_at" gorm:"index:idx_attack_chain_results_exec_type_created,priority:3;index:idx_attack_chain_results_exec_uid_type_created,priority:3;index:idx_attack_chain_results_project_type_created,priority:3"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (AttackChainResult) TableName() string {
	return "attack_chain_results"
}
