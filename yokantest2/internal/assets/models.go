package assets

import (
	"time"

	"gorm.io/gorm"
)

// AssetType 资产类型
type AssetType string

const (
	AssetTypeCompany   AssetType = "company"   // 公司
	AssetTypeDomain    AssetType = "domain"    // 域名
	AssetTypeSubdomain AssetType = "subdomain" // 子域名
	AssetTypeIP        AssetType = "ip"        // IP地址
	AssetTypeURL       AssetType = "url"       // URL资产
)

// Asset 基础资产类型
type Asset struct {
	ID         uint           `json:"id" gorm:"primaryKey"`
	ProjectID  uint           `json:"project_id" gorm:"index"` // 关联的项目ID
	Type       AssetType      `json:"type" gorm:"index"`       // 资产类型
	Value      string         `json:"value" gorm:"index"`      // 资产值(域名/IP/公司名)
	Source     string         `json:"source"`                  // 资产来源(用户输入/fofa/hunter/url_constructor/url_alive等)
	Status     string         `json:"status"`                  // 资产状态(active/inactive)
	StatusCode int            `json:"status_code"`             // HTTP状态码(仅URL类型，0表示未测活或连接失败)
	IsAlive    bool           `json:"is_alive" gorm:"index"`   // 是否存活(仅URL类型，用于快速筛选)
	TestedAt   *time.Time     `json:"tested_at"`               // 测活时间(仅URL类型)
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	DeletedAt  gorm.DeletedAt `json:"deleted_at" gorm:"index"`
	Tags       []AssetTag     `json:"tags" gorm:"many2many:asset_tags;"`
}

// AssetTag 资产标签
type AssetTag struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Name      string    `json:"name" gorm:"uniqueIndex"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Company 公司信息
type Company struct {
	ID        uint           `json:"id" gorm:"primaryKey"`
	AssetID   uint           `json:"asset_id" gorm:"index"` // 关联的基础资产
	Name      string         `json:"name" gorm:"index"`     // 公司名称
	ICPInfo   string         `json:"icp_info"`              // ICP备案信息
	Domains   []Domain       `json:"domains" gorm:"-"`      // 关联的域名列表
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// Domain 域名资产
type Domain struct {
	ID              uint           `json:"id" gorm:"primaryKey"`
	AssetID         uint           `json:"asset_id" gorm:"index"`   // 关联的基础资产
	Name            string         `json:"name" gorm:"uniqueIndex"` // 域名名称
	IsPrimary       bool           `json:"is_primary"`              // 是否为主域名
	IP              string         `json:"ip"`                      // 解析的IP地址
	Subdomains      []Domain       `json:"subdomains" gorm:"-"`     // 子域名列表
	WebFingerprints []Fingerprint  `json:"fingerprints" gorm:"-"`   // 指纹信息
	HTTPStatus      int            `json:"http_status"`             // HTTP状态码
	Title           string         `json:"title"`                   // 网页标题
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	DeletedAt       gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// IP 资产
type IP struct {
	ID           uint           `json:"id" gorm:"primaryKey"`
	AssetID      uint           `json:"asset_id" gorm:"index"`      // 关联的基础资产
	Address      string         `json:"address" gorm:"uniqueIndex"` // IP地址
	OpenPorts    []Port         `json:"open_ports" gorm:"-"`        // 开放端口
	Fingerprints []Fingerprint  `json:"fingerprints" gorm:"-"`      // 指纹信息
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	DeletedAt    gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// Port 端口信息
type Port struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	IPID      uint      `json:"ip_id" gorm:"index"` // 关联的IP
	Number    int       `json:"number"`             // 端口号
	Protocol  string    `json:"protocol"`           // 协议(TCP/UDP)
	Service   string    `json:"service"`            // 服务名称
	Banner    string    `json:"banner"`             // 端口banner信息
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// URL 资产
type URL struct {
	ID            uint           `json:"id" gorm:"primaryKey"`
	AssetID       uint           `json:"asset_id" gorm:"index"`      // 关联的基础资产
	Address       string         `json:"address" gorm:"uniqueIndex"` // 完整URL
	Protocol      string         `json:"protocol"`                   // 协议(http/https)
	Domain        string         `json:"domain"`                     // 域名部分
	Path          string         `json:"path"`                       // 路径部分
	HTTPStatus    int            `json:"http_status"`                // HTTP状态码
	Title         string         `json:"title"`                      // 页面标题
	ContentLength int64          `json:"content_length"`             // 响应大小
	Fingerprints  []Fingerprint  `json:"fingerprints" gorm:"-"`      // 指纹信息
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// Fingerprint 指纹信息
type Fingerprint struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	AssetID   uint      `json:"asset_id" gorm:"index"` // 关联的资产ID
	Type      string    `json:"type"`                  // 类型(CMS/框架/语言等)
	Name      string    `json:"name"`                  // 指纹名称
	Version   string    `json:"version"`               // 版本
	Detail    string    `json:"detail"`                // 详细信息
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Project 项目信息
type Project struct {
	ID                 uint           `json:"id" gorm:"primaryKey"`
	Name               string         `json:"name" gorm:"index"`                            // 项目名称
	Description        string         `json:"description"`                                  // 项目描述
	CreatorID          uint           `json:"creator_id" gorm:"index"`                      // 创建者ID
	Status             string         `json:"status" gorm:"default:active"`                 // 项目状态(active/archived/pending/running/completed)
	CurrentStep        string         `json:"current_step"`                                 // 当前执行步骤（如"执行端口扫描工具中"）
	LatestExecutionID  string         `json:"latest_execution_id"`                          // 最新执行的攻击链execution_id（用于跳转进度页面）
	Assets             []Asset        `json:"assets,omitempty" gorm:"foreignKey:ProjectID"` // 关联的资产
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
	DeletedAt          gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// Task 任务信息
type Task struct {
	ID        uint           `json:"id" gorm:"primaryKey"`
	ProjectID uint           `json:"project_id" gorm:"index"` // 关联的项目ID
	Name      string         `json:"name"`                    // 任务名称
	Type      string         `json:"type" gorm:"index"`       // 任务类型
	Status    string         `json:"status" gorm:"index"`     // 任务状态
	Progress  float64        `json:"progress"`                // 进度
	Result    string         `json:"result" gorm:"type:text"` // 结果
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// Vulnerability 漏洞信息
type Vulnerability struct {
	ID          uint           `json:"id" gorm:"primaryKey"`
	ProjectID   uint           `json:"project_id" gorm:"index"` // 关联的项目ID
	AssetID     uint           `json:"asset_id" gorm:"index"`   // 关联的资产ID
	Name        string         `json:"name"`                    // 漏洞名称
	Description string         `json:"description"`             // 漏洞描述
	Severity    string         `json:"severity" gorm:"index"`   // 严重程度
	Status      string         `json:"status" gorm:"index"`     // 状态
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}
