package models

import (
	"time"
)

// PocYaml 表示POC的YAML格式（兼容Nuclei模板）
type PocYaml struct {
	ID          uint    `json:"id" gorm:"primarykey"`
	Name        string  `json:"name" gorm:"type:varchar(255);index"`
	Description string  `json:"description" gorm:"type:text"`
	YamlContent string  `json:"yaml_content" gorm:"type:text"`
	Author      string  `json:"author" gorm:"type:varchar(100)"`
	Confidence  float32 `json:"confidence" gorm:"default:0.5"`

	// Nuclei兼容字段
	TemplateID string `json:"template_id" gorm:"type:varchar(100);uniqueIndex"` // Nuclei模板ID
	Severity   string `json:"severity" gorm:"type:varchar(20);index"`           // 严重程度: info/low/medium/high/critical
	Tags       string `json:"tags" gorm:"type:text"`                            // 标签列表（逗号分隔）
	CVE        string `json:"cve" gorm:"type:varchar(50);index"`                // CVE编号
	Product    string `json:"product" gorm:"type:varchar(100);index"`           // 产品名称（用于指纹匹配）
	Reference  string `json:"reference" gorm:"type:text"`                       // 参考链接

	CreatedAt time.Time `json:"created_at" gorm:"autoCreateTime"`
	UpdatedAt time.Time `json:"updated_at" gorm:"autoUpdateTime"`

	// 关联关系 - 与指纹规则的多对多关系
	FingerprintRules []FingerprintRule `json:"fingerprint_rules" gorm:"many2many:fingerprint_rule_poc_mappings;"`
}

// FingerprintRulePocMapping 表示指纹规则和POC的多对多关系
type FingerprintRulePocMapping struct {
	FingerprintRuleID uint      `json:"fingerprint_rule_id" gorm:"primaryKey"`
	PocYamlID         uint      `json:"poc_yaml_id" gorm:"primaryKey"`
	Confidence        float32   `json:"confidence"`
	CreatedAt         time.Time `json:"created_at"`
}
