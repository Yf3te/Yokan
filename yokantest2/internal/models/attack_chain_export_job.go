package models

import "time"

// AttackChainExportJob persists CSV export progress for structured attack-chain results.
type AttackChainExportJob struct {
	ID            string     `json:"id" gorm:"primaryKey;size:64"`
	ExecutionID   string     `json:"execution_id" gorm:"size:100;index"`
	ExecutionDBID uint       `json:"execution_db_id" gorm:"index"`
	DataType      string     `json:"data_type" gorm:"size:64;index"`
	Status        string     `json:"status" gorm:"size:32;index"`
	Total         int64      `json:"total"`
	Processed     int64      `json:"processed"`
	FileName      string     `json:"file_name" gorm:"size:255"`
	FilePath      string     `json:"file_path" gorm:"type:text"`
	Error         string     `json:"error" gorm:"type:text"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
}

func (AttackChainExportJob) TableName() string {
	return "attack_chain_export_jobs"
}
