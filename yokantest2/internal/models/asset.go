package models

import (
	"time"

	"gorm.io/gorm"
)

// Asset 资产管理
type Asset struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	// 资产基本信息
	Type   string `gorm:"type:varchar(50);not null;index" json:"type"` // 资产类型：url(完整URL), domain(域名), port(IP:端口)
	Value  string `gorm:"type:text;not null" json:"value"`             // 资产值
	Title  string `gorm:"type:varchar(255)" json:"title"`              // 资产标题/描述
	Source string `gorm:"type:varchar(100)" json:"source"`             // 来源：manual, project, scan, import

	// 分组和标签
	Group string `gorm:"type:varchar(100);index" json:"group"` // 分组（如SRC名称）
	Tags  string `gorm:"type:text" json:"tags"`                // 标签（逗号分隔）

	// 测试状态
	TestStatus string     `gorm:"type:varchar(50);default:'untested';index" json:"test_status"` // 测试状态：untested, testing, tested, vulnerable, safe
	TestedAt   *time.Time `json:"tested_at"`                                                    // 测试时间
	TestedBy   string     `gorm:"type:varchar(100)" json:"tested_by"`                           // 测试人

	// 备注和元数据
	Notes    string  `gorm:"type:text" json:"notes"`      // 备注
	Metadata *string `gorm:"type:jsonb" json:"metadata"`  // 额外元数据（JSON格式）
	Priority int     `gorm:"default:0" json:"priority"`   // 优先级（0-10）

	// 关联信息
	ProjectID *uint `gorm:"index" json:"project_id"` // 关联项目ID
	UserID    uint  `gorm:"index" json:"user_id"`    // 用户ID（预留）

	// 统计信息
	ScanCount int `gorm:"default:0" json:"scan_count"` // 扫描次数
	VulnCount int `gorm:"default:0" json:"vuln_count"` // 发现漏洞数
}

// TableName 指定表名
func (Asset) TableName() string {
	return "assets"
}

// AssetImportRequest 资产导入请求
type AssetImportRequest struct {
	Source    string      `json:"source"`     // 来源
	Group     string      `json:"group"`      // 分组
	ProjectID *uint       `json:"project_id"` // 项目ID
	Assets    []AssetItem `json:"assets"`     // 资产列表
}

// AssetItem 资产项
type AssetItem struct {
	Type  string `json:"type"`  // 类型
	Value string `json:"value"` // 值
	Title string `json:"title"` // 标题
	Tags  string `json:"tags"`  // 标签
}
