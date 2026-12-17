package nuclei

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

var ErrNonPOCTemplate = errors.New("非POC模板YAML")

func IsNonPOCTemplateError(err error) bool {
	return errors.Is(err, ErrNonPOCTemplate)
}

// NucleiTemplate POC模板结构（兼容Nuclei和Afrog）
type NucleiTemplate struct {
	ID       string       `yaml:"id"`
	Info     NucleiInfo   `yaml:"info"`
	HTTP     []NucleiHTTP `yaml:"http,omitempty"`
	Requests []NucleiHTTP `yaml:"requests,omitempty"` // 兼容旧版 Nuclei 模板字段
	DNS      []NucleiDNS  `yaml:"dns,omitempty"`
	TCP      []NucleiTCP  `yaml:"tcp,omitempty"`

	// Afrog格式支持（rules可能是对象或数组）
	Rules interface{} `yaml:"rules,omitempty"` // Afrog的规则格式，可能是AfrogRule或[]AfrogRule

	Raw    string `yaml:"-"` // 原始YAML内容
	Source string `yaml:"-"` // POC来源: nuclei, afrog, auto
}

// AfrogRule Afrog规则结构
type AfrogRule struct {
	Method     string            `yaml:"method,omitempty"`
	Path       interface{}       `yaml:"path,omitempty"` // string或[]string
	Headers    map[string]string `yaml:"headers,omitempty"`
	Body       string            `yaml:"body,omitempty"`
	Expression string            `yaml:"expression,omitempty"` // Afrog的匹配表达式
	Search     string            `yaml:"search,omitempty"`
}

// NucleiInfo 模板信息
type NucleiInfo struct {
	Name           string                 `yaml:"name"`
	Author         interface{}            `yaml:"author"` // 可能是string或[]string
	Severity       string                 `yaml:"severity"`
	Description    string                 `yaml:"description"`
	Reference      interface{}            `yaml:"reference"` // 可能是string或[]string
	Tags           interface{}            `yaml:"tags"`      // 可能是string或[]string
	Classification *NucleiClassification  `yaml:"classification,omitempty"`
	Metadata       map[string]interface{} `yaml:"metadata,omitempty"`
}

// NucleiClassification 分类信息
type NucleiClassification struct {
	CVEID       interface{} `yaml:"cve-id"` // 可能是string或[]string
	CWEID       interface{} `yaml:"cwe-id"`
	CVSSMetrics string      `yaml:"cvss-metrics"`
	CVSSScore   float64     `yaml:"cvss-score"`
}

// NucleiHTTP HTTP请求模板
type NucleiHTTP struct {
	Method            string            `yaml:"method"`
	Path              interface{}       `yaml:"path"` // 可能是string或[]string
	Headers           map[string]string `yaml:"headers,omitempty"`
	Body              string            `yaml:"body,omitempty"`
	Matchers          []NucleiMatcher   `yaml:"matchers,omitempty"`
	MatchersCondition string            `yaml:"matchers-condition,omitempty"`
	Extractors        []NucleiExtractor `yaml:"extractors,omitempty"`
}

// NucleiDNS DNS请求模板
type NucleiDNS struct {
	Name     string          `yaml:"name"`
	Type     string          `yaml:"type"`
	Matchers []NucleiMatcher `yaml:"matchers,omitempty"`
}

// NucleiTCP TCP请求模板
type NucleiTCP struct {
	Host     string          `yaml:"host"`
	Inputs   []string        `yaml:"inputs,omitempty"`
	Matchers []NucleiMatcher `yaml:"matchers,omitempty"`
}

// NucleiMatcher 匹配器
type NucleiMatcher struct {
	Type      string      `yaml:"type"`
	Words     interface{} `yaml:"words,omitempty"`  // 可能是string或[]string
	Regex     interface{} `yaml:"regex,omitempty"`  // 可能是string或[]string
	Status    interface{} `yaml:"status,omitempty"` // 可能是int或[]int
	Condition string      `yaml:"condition,omitempty"`
	Part      string      `yaml:"part,omitempty"`
}

// NucleiExtractor 提取器
type NucleiExtractor struct {
	Type  string      `yaml:"type"`
	Regex interface{} `yaml:"regex,omitempty"`
	Part  string      `yaml:"part,omitempty"`
	Group int         `yaml:"group,omitempty"`
}

// ParseNucleiYAML 解析POC YAML模板（兼容Nuclei和Afrog）
func ParseNucleiYAML(yamlContent string) (*NucleiTemplate, error) {
	template := &NucleiTemplate{
		Raw:    yamlContent,
		Source: "auto", // 自动检测
	}

	err := yaml.Unmarshal([]byte(yamlContent), template)
	if err != nil {
		return nil, fmt.Errorf("解析YAML失败: %v", err)
	}

	// 验证必需字段
	if template.ID == "" {
		return nil, fmt.Errorf("%w: 模板缺少ID字段", ErrNonPOCTemplate)
	}

	if template.Info.Name == "" {
		return nil, fmt.Errorf("%w: 模板缺少Name字段", ErrNonPOCTemplate)
	}

	// 自动检测POC来源
	template.detectSource()

	return template, nil
}

// detectSource 自动检测POC来源
func (t *NucleiTemplate) detectSource() {
	// 如果有rules字段，是Afrog格式
	if t.Rules != nil {
		t.Source = "afrog"
		return
	}

	// 如果有http/dns/tcp字段，是Nuclei格式
	if len(t.HTTP) > 0 || len(t.Requests) > 0 || len(t.DNS) > 0 || len(t.TCP) > 0 {
		t.Source = "nuclei"
		return
	}

	// 根据内容特征判断
	if strings.Contains(strings.ToLower(t.Raw), "expression:") {
		t.Source = "afrog"
	} else {
		t.Source = "nuclei"
	}
}

// GetAfrogRules 获取Afrog规则列表（统一处理对象和数组）
func (t *NucleiTemplate) GetAfrogRules() []AfrogRule {
	if t.Rules == nil {
		return nil
	}

	// 尝试解析为数组
	if rulesArray, ok := t.Rules.([]interface{}); ok {
		rules := make([]AfrogRule, 0, len(rulesArray))
		for _, r := range rulesArray {
			if ruleMap, ok := r.(map[string]interface{}); ok {
				rule := parseAfrogRuleFromMap(ruleMap)
				rules = append(rules, rule)
			}
		}
		return rules
	}

	// 尝试解析为单个对象
	if ruleMap, ok := t.Rules.(map[string]interface{}); ok {
		rule := parseAfrogRuleFromMap(ruleMap)
		return []AfrogRule{rule}
	}

	return nil
}

// parseAfrogRuleFromMap 从map解析AfrogRule
func parseAfrogRuleFromMap(m map[string]interface{}) AfrogRule {
	rule := AfrogRule{}

	if method, ok := m["method"].(string); ok {
		rule.Method = method
	}
	if path, ok := m["path"]; ok {
		rule.Path = path
	}
	if headers, ok := m["headers"].(map[string]interface{}); ok {
		rule.Headers = make(map[string]string)
		for k, v := range headers {
			if s, ok := v.(string); ok {
				rule.Headers[k] = s
			}
		}
	}
	if body, ok := m["body"].(string); ok {
		rule.Body = body
	}
	if expr, ok := m["expression"].(string); ok {
		rule.Expression = expr
	}
	if search, ok := m["search"].(string); ok {
		rule.Search = search
	}

	return rule
}

// GetAuthor 获取作者（统一处理string和[]string）
func (t *NucleiTemplate) GetAuthor() string {
	switch v := t.Info.Author.(type) {
	case string:
		return v
	case []interface{}:
		authors := make([]string, 0, len(v))
		for _, a := range v {
			if s, ok := a.(string); ok {
				authors = append(authors, s)
			}
		}
		return strings.Join(authors, ", ")
	case []string:
		return strings.Join(v, ", ")
	default:
		return ""
	}
}

// GetTags 获取标签列表
func (t *NucleiTemplate) GetTags() []string {
	switch v := t.Info.Tags.(type) {
	case string:
		// 支持逗号分隔的标签
		tags := strings.Split(v, ",")
		result := make([]string, 0, len(tags))
		for _, tag := range tags {
			if trimmed := strings.TrimSpace(tag); trimmed != "" {
				result = append(result, trimmed)
			}
		}
		return result
	case []interface{}:
		result := make([]string, 0, len(v))
		for _, tag := range v {
			if s, ok := tag.(string); ok && s != "" {
				result = append(result, strings.TrimSpace(s))
			}
		}
		return result
	case []string:
		result := make([]string, 0, len(v))
		for _, tag := range v {
			if trimmed := strings.TrimSpace(tag); trimmed != "" {
				result = append(result, trimmed)
			}
		}
		return result
	default:
		return []string{}
	}
}

// GetCVE 获取CVE编号
func (t *NucleiTemplate) GetCVE() string {
	if t.Info.Classification == nil {
		return ""
	}

	switch v := t.Info.Classification.CVEID.(type) {
	case string:
		return v
	case []interface{}:
		if len(v) > 0 {
			if s, ok := v[0].(string); ok {
				return s
			}
		}
	case []string:
		if len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// GetReference 获取参考链接
func (t *NucleiTemplate) GetReference() string {
	switch v := t.Info.Reference.(type) {
	case string:
		return v
	case []interface{}:
		refs := make([]string, 0, len(v))
		for _, r := range v {
			if s, ok := r.(string); ok {
				refs = append(refs, s)
			}
		}
		return strings.Join(refs, "\n")
	case []string:
		return strings.Join(v, "\n")
	default:
		return ""
	}
}

// ExtractProduct 从标签中提取产品名称
func (t *NucleiTemplate) ExtractProduct() string {
	tags := t.GetTags()

	// 常见产品关键词
	products := map[string]string{
		"wordpress":     "WordPress",
		"joomla":        "Joomla",
		"drupal":        "Drupal",
		"apache":        "Apache",
		"nginx":         "Nginx",
		"iis":           "IIS",
		"tomcat":        "Apache Tomcat",
		"jenkins":       "Jenkins",
		"gitlab":        "GitLab",
		"github":        "GitHub",
		"confluence":    "Confluence",
		"jira":          "Jira",
		"sharepoint":    "SharePoint",
		"oracle":        "Oracle",
		"mysql":         "MySQL",
		"postgresql":    "PostgreSQL",
		"mssql":         "MSSQL",
		"mongodb":       "MongoDB",
		"redis":         "Redis",
		"elasticsearch": "Elasticsearch",
		"docker":        "Docker",
		"kubernetes":    "Kubernetes",
	}

	// 检查标签中是否包含已知产品
	for _, tag := range tags {
		tagLower := strings.ToLower(tag)
		for keyword, product := range products {
			if strings.Contains(tagLower, keyword) {
				return product
			}
		}
	}

	return ""
}

// IsValid 验证模板是否有效（支持HTTP/DNS/TCP + Afrog规则）
func (t *NucleiTemplate) IsValid() bool {
	if t.ID == "" || t.Info.Name == "" {
		return false
	}

	// Nuclei格式：HTTP、DNS、TCP
	if len(t.HTTP) > 0 || len(t.Requests) > 0 || len(t.DNS) > 0 || len(t.TCP) > 0 {
		return true
	}

	// Afrog格式：只要有Rules字段就认为是有效的
	// Afrog的规则可能只包含expression，不一定有method/path
	if t.Rules != nil {
		rules := t.GetAfrogRules()
		if len(rules) > 0 {
			return true
		}
	}

	return false
}

// GetTemplateType 获取模板类型
func (t *NucleiTemplate) GetTemplateType() string {
	// Nuclei格式
	if len(t.HTTP) > 0 || len(t.Requests) > 0 {
		return "nuclei-http"
	}
	if len(t.DNS) > 0 {
		return "nuclei-dns"
	}
	if len(t.TCP) > 0 {
		return "nuclei-tcp"
	}

	// Afrog格式
	if t.Rules != nil {
		rules := t.GetAfrogRules()
		if len(rules) > 0 {
			return "afrog-http"
		}
	}

	return "unsupported"
}
