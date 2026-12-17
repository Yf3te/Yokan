package models

import (
	"time"

	"gorm.io/gorm"
)

// FingerprintRule 指纹规则模型
type FingerprintRule struct {
	ID          uint           `json:"id" gorm:"primarykey"`
	Name        string         `json:"name" gorm:"size:100;not null;index:idx_fingerprint_name"` // 指纹名称（如：Apache, Nginx, WordPress）
	Category    string         `json:"category" gorm:"size:50;not null;index:idx_category"`      // 分类（web_app, web_server, database, cms）
	Version     string         `json:"version" gorm:"size:50"`                                   // 版本信息
	Description string         `json:"description" gorm:"size:500;index:idx_description"`        // 描述
	Author      string         `json:"author" gorm:"size:100;index:idx_author"`                  // 作者
	References  string         `json:"references" gorm:"type:text"`                              // 参考链接
	Rules       string         `json:"rules" gorm:"type:text;not null"`                          // 识别规则JSON
	Priority    int            `json:"priority" gorm:"default:1;index:idx_priority"`             // 优先级
	CreatedAt   time.Time      `json:"created_at" gorm:"index:idx_created_at"`
	UpdatedAt   time.Time      `json:"updated_at" gorm:"index:idx_updated_at"`
	DeletedAt   gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// FingerprintResult 指纹识别结果模型
type FingerprintResult struct {
	ID           uint   `json:"id" gorm:"primarykey"`
	URL          string `json:"url" gorm:"size:500;not null"`  // 目标URL
	IP           string `json:"ip" gorm:"size:45"`             // IP地址
	Port         int    `json:"port"`                          // 端口
	Protocol     string `json:"protocol" gorm:"size:10"`       // 协议（http/https）
	Title        string `json:"title" gorm:"size:200"`         // 页面标题
	StatusCode   int    `json:"status_code"`                   // HTTP状态码
	Server       string `json:"server" gorm:"size:100"`        // 服务器信息
	Fingerprints string `json:"fingerprints" gorm:"type:text"` // 识别到的指纹JSON
	Headers      string `json:"headers" gorm:"type:text"`      // HTTP响应头
	Body         string `json:"body" gorm:"type:text"`         // 响应体（截取前1000字符）
	Size         int64  `json:"size"`                          // 响应体大小（字节）
	ResponseTime int64  `json:"response_time"`                 // 响应时间（毫秒）
	Screenshot   string `json:"screenshot" gorm:"size:500"`    // 截图路径
	// Screenshot* 是运行期截图元数据，保留给 API/异步任务返回；数据库仍只持久化 Screenshot。
	ScreenshotURL        string         `json:"screenshot_url,omitempty" gorm:"-"`
	ScreenshotPath       string         `json:"screenshot_path,omitempty" gorm:"-"`
	ScreenshotCapturedAt string         `json:"screenshot_captured_at,omitempty" gorm:"-"`
	ScreenshotError      string         `json:"screenshot_error,omitempty" gorm:"-"`
	ProjectID            uint           `json:"project_id" gorm:"index"` // 所属项目ID
	TaskID               uint           `json:"task_id" gorm:"index"`    // 所属任务ID
	CreatedAt            time.Time      `json:"created_at"`
	UpdatedAt            time.Time      `json:"updated_at"`
	DeletedAt            gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// FingerprintMatch 指纹匹配详情
type FingerprintMatch struct {
	Name       string            `json:"name"`       // 指纹名称
	Category   string            `json:"category"`   // 分类
	Version    string            `json:"version"`    // 版本
	Confidence float64           `json:"confidence"` // 置信度 (0-1)
	Evidence   map[string]string `json:"evidence"`   // 匹配证据
	RuleID     uint              `json:"rule_id"`    // 规则ID
}

// FingerprintRuleData 指纹规则数据结构
type FingerprintRuleData struct {
	Type       string            `json:"type"`        // 规则类型：header, body, title, path, favicon
	Method     string            `json:"method"`      // 匹配方法：regex, contains, equals, md5
	Content    string            `json:"content"`     // 匹配内容
	Headers    map[string]string `json:"headers"`     // 需要的请求头
	Path       string            `json:"path"`        // 请求路径
	Confidence float64           `json:"confidence"`  // 该规则的置信度
	StatusCode string            `json:"status_code"` // 🔥 状态码要求（AND条件），格式："200|302"
}
