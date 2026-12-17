package fingerprint

import (
	"encoding/json"
	"fmt"
	"strings"
	"yokantest2/internal/models"

	"gopkg.in/yaml.v3"
)

// 指纹文件解析器
type FingerprintParser struct{}

// NewFingerprintParser 创建新的指纹解析器
func NewFingerprintParser() *FingerprintParser {
	return &FingerprintParser{}
}

// 计算指纹优先级
func (p *FingerprintParser) CalculatePriority(name, category string, ruleCount int) int {
	// 根据分类设置基础优先级
	basePriority := map[string]int{
		"web_server":         5,
		"database":           5,
		"cms":                4,
		"framework":          3,
		"frontend_framework": 2,
		"web_app":            2,
		"security_tool":      4,
		"middleware":         3,
		"ci_cd":              3,
		"database_tool":      3,
		"monitoring":         2,
		"other":              1,
	}

	priority := basePriority[category]
	if priority == 0 {
		priority = 1 // 默认优先级
	}

	// 根据规则数量调整优先级（规则越多，匹配越准确，优先级越高）
	if ruleCount >= 5 {
		priority += 1
	} else if ruleCount >= 3 {
		priority += 0
	} else if ruleCount == 1 {
		priority -= 1
		if priority < 1 {
			priority = 1
		}
	}

	// 根据指纹名称调整优先级（知名系统优先级更高）
	highPriorityNames := []string{
		"apache", "nginx", "iis", "tomcat", "wordpress", "drupal", "joomla",
		"spring", "django", "laravel", "react", "vue", "angular", "mysql",
		"postgresql", "oracle", "redis", "elasticsearch", "jenkins", "gitlab",
	}

	for _, highName := range highPriorityNames {
		if strings.Contains(strings.ToLower(name), highName) {
			priority += 1
			break
		}
	}

	// 限制优先级范围
	if priority > 10 {
		priority = 10
	}
	if priority < 1 {
		priority = 1
	}

	return priority
}

// ParseFingerprints 解析指纹文件，支持多种格式(JSON/YAML)
func (p *FingerprintParser) ParseFingerprints(fileContent []byte, fileType string) ([]models.FingerprintRule, error) {
	// 如果是YAML格式,先转换为JSON
	if strings.HasSuffix(strings.ToLower(fileType), ".yaml") || strings.HasSuffix(strings.ToLower(fileType), ".yml") {
		jsonContent, err := p.yamlToJSON(fileContent)
		if err != nil {
			return nil, fmt.Errorf("YAML转JSON失败: %v", err)
		}
		fileContent = jsonContent
		// 转换后按JSON格式处理
		fileType = "auto"
	}

	switch strings.ToLower(fileType) {
	case "ehole", "finger":
		return p.parseEholeFormat(fileContent)
	case "fingerprintHub":
		return p.parseFingerprintHubFormat(fileContent)
	case "web_fingerprint_v4":
		return p.parseWebFingerprintV4Format(fileContent)
	case "auto":
		return p.autoDetectAndParse(fileContent)
	default:
		return p.autoDetectAndParse(fileContent)
	}
}

// yamlToJSON 将YAML内容转换为JSON
func (p *FingerprintParser) yamlToJSON(yamlContent []byte) ([]byte, error) {
	var data interface{}
	if err := yaml.Unmarshal(yamlContent, &data); err != nil {
		return nil, fmt.Errorf("解析YAML失败: %v", err)
	}

	jsonContent, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("转换为JSON失败: %v", err)
	}

	return jsonContent, nil
}

// Ehole/Finger格式解析
type EholeFingerprint struct {
	Fingerprint []struct {
		CMS      string   `json:"cms"`
		Method   string   `json:"method"`
		Location string   `json:"location"`
		Keyword  []string `json:"keyword"`
	} `json:"fingerprint"`
}

func (p *FingerprintParser) parseEholeFormat(content []byte) ([]models.FingerprintRule, error) {
	var ehole EholeFingerprint
	if err := json.Unmarshal(content, &ehole); err != nil {
		return nil, fmt.Errorf("解析Ehole格式失败: %v", err)
	}

	var rules []models.FingerprintRule
	for _, fp := range ehole.Fingerprint {
		if len(fp.Keyword) == 0 {
			continue
		}

		// 构建规则数据
		var ruleData []models.FingerprintRuleData
		for _, keyword := range fp.Keyword {
			var rule models.FingerprintRuleData
			rule.Type = fp.Location
			rule.Method = "contains"
			rule.Content = keyword
			rule.Confidence = 0.8

			// 特殊处理方法
			if fp.Method == "faviconhash" {
				rule.Type = "favicon"
				rule.Method = "hash"
				rule.Confidence = 0.9
			}

			ruleData = append(ruleData, rule)
		}

		rulesJSON, _ := json.Marshal(ruleData)

		category := p.categorizeFingerprint(fp.CMS)
		priority := p.CalculatePriority(fp.CMS, category, len(ruleData))

		rule := models.FingerprintRule{
			Name:        fp.CMS,
			Category:    category,
			Description: fmt.Sprintf("从Ehole指纹库导入: %s", fp.CMS),
			Author:      "Ehole",
			Rules:       string(rulesJSON),
			Priority:    priority,
		}

		rules = append(rules, rule)
	}

	return rules, nil
}

// FingerprintHub格式解析
type FingerprintHubRule struct {
	Name          string            `json:"name"`
	RequestMethod string            `json:"request_method"`
	Keyword       []string          `json:"keyword"`
	Headers       map[string]string `json:"headers"`
	FaviconHash   []string          `json:"favicon_hash"`
}

func (p *FingerprintParser) parseFingerprintHubFormat(content []byte) ([]models.FingerprintRule, error) {
	var hubRules []FingerprintHubRule
	if err := json.Unmarshal(content, &hubRules); err != nil {
		return nil, fmt.Errorf("解析FingerprintHub格式失败: %v", err)
	}

	var rules []models.FingerprintRule
	for _, hub := range hubRules {
		if hub.RequestMethod != "get" {
			continue // 只支持GET请求的指纹
		}

		var ruleData []models.FingerprintRuleData

		// Body关键词
		for _, keyword := range hub.Keyword {
			rule := models.FingerprintRuleData{
				Type:       "body",
				Method:     "contains",
				Content:    keyword,
				Confidence: 0.8,
			}
			ruleData = append(ruleData, rule)
		}

		// Header检测
		for key, value := range hub.Headers {
			rule := models.FingerprintRuleData{
				Type:       "header",
				Method:     "contains",
				Content:    fmt.Sprintf("%s: %s", key, value),
				Confidence: 0.8,
			}
			ruleData = append(ruleData, rule)
		}

		// Favicon hash
		for _, hash := range hub.FaviconHash {
			rule := models.FingerprintRuleData{
				Type:       "favicon",
				Method:     "hash",
				Content:    hash,
				Confidence: 0.9,
			}
			ruleData = append(ruleData, rule)
		}

		if len(ruleData) > 0 {
			rulesJSON, _ := json.Marshal(ruleData)
			category := p.categorizeFingerprint(hub.Name)
			priority := p.CalculatePriority(hub.Name, category, len(ruleData))

			rule := models.FingerprintRule{
				Name:        hub.Name,
				Category:    category,
				Description: fmt.Sprintf("从FingerprintHub指纹库导入: %s", hub.Name),
				Author:      "FingerprintHub",
				Rules:       string(rulesJSON),
				Priority:    priority,
			}

			rules = append(rules, rule)
		}
	}

	return rules, nil
}

// WebFingerprint V4格式解析
type WebFingerprintV4 struct {
	ID   string `json:"id"`
	Info struct {
		Name     string `json:"name"`
		Author   string `json:"author"`
		Tags     string `json:"tags"`
		Severity string `json:"severity"`
		Metadata struct {
			Product   string   `json:"product"`
			Vendor    string   `json:"vendor"`
			Verified  bool     `json:"verified"`
			FofaQuery []string `json:"fofa-query"`
		} `json:"metadata"`
	} `json:"info"`
	HTTP []struct {
		Method   string   `json:"method"`
		Path     []string `json:"path"`
		Matchers []struct {
			Type  string   `json:"type"`
			Words []string `json:"words"`
			Regex []string `json:"regex"`
			Hash  []string `json:"hash"`
			Part  string   `json:"part"`
		} `json:"matchers"`
	} `json:"http"`
}

func (p *FingerprintParser) parseWebFingerprintV4Format(content []byte) ([]models.FingerprintRule, error) {
	var v4Rules []WebFingerprintV4
	if err := json.Unmarshal(content, &v4Rules); err != nil {
		return nil, fmt.Errorf("解析WebFingerprint V4格式失败: %v", err)
	}

	var rules []models.FingerprintRule
	for _, v4 := range v4Rules {
		var ruleData []models.FingerprintRuleData

		for _, httpRule := range v4.HTTP {
			if httpRule.Method != "GET" {
				continue
			}

			for _, matcher := range httpRule.Matchers {
				switch matcher.Type {
				case "word":
					for _, word := range matcher.Words {
						var ruleType string
						switch matcher.Part {
						case "header":
							ruleType = "header"
						default:
							ruleType = "body"
						}

						rule := models.FingerprintRuleData{
							Type:       ruleType,
							Method:     "contains",
							Content:    word,
							Confidence: 0.8,
						}
						ruleData = append(ruleData, rule)
					}
				case "regex":
					for _, regex := range matcher.Regex {
						var ruleType string
						if strings.Contains(regex, "title") {
							ruleType = "title"
						} else {
							ruleType = "body"
						}

						rule := models.FingerprintRuleData{
							Type:       ruleType,
							Method:     "regex",
							Content:    regex,
							Confidence: 0.9,
						}
						ruleData = append(ruleData, rule)
					}
				case "favicon":
					for _, hash := range matcher.Hash {
						rule := models.FingerprintRuleData{
							Type:       "favicon",
							Method:     "hash",
							Content:    hash,
							Confidence: 0.9,
						}
						ruleData = append(ruleData, rule)
					}
				}
			}
		}

		if len(ruleData) > 0 {
			rulesJSON, _ := json.Marshal(ruleData)
			category := p.categorizeFingerprint(v4.Info.Name)
			priority := p.CalculatePriority(v4.Info.Name, category, len(ruleData))

			rule := models.FingerprintRule{
				Name:        v4.Info.Name,
				Category:    category,
				Description: fmt.Sprintf("从WebFingerprint V4指纹库导入: %s", v4.Info.Name),
				Author:      v4.Info.Author,
				Rules:       string(rulesJSON),
				Priority:    priority,
			}

			rules = append(rules, rule)
		}
	}

	return rules, nil
}

// 自动检测格式并解析
func (p *FingerprintParser) autoDetectAndParse(content []byte) ([]models.FingerprintRule, error) {
	// 尝试检测JSON格式
	var temp interface{}
	if err := json.Unmarshal(content, &temp); err != nil {
		return nil, fmt.Errorf("文件格式不受支持或JSON格式错误: %v", err)
	}

	// 🔥 优先检测自导出格式（包含data字段和FingerprintRule模型）
	if strings.Contains(string(content), `"success"`) && strings.Contains(string(content), `"data"`) {
		if result := p.parseExportedFormat(content); result != nil {
			return result, nil
		}
	}

	// 🔥 直接检测FingerprintRule数组格式
	if strings.Contains(string(content), `"识别规则"`) || strings.Contains(string(content), `"创建时间"`) {
		if result := p.parseDirectRuleArrayFormat(content); result != nil {
			return result, nil
		}
	}

	// 🔥 检测单条指纹的原始规则数组格式：
	// [{"type":"title","method":"contains","content":"Nacos",...}, ...]
	if result := p.parseRawRuleDataArrayFormat(content); result != nil {
		return result, nil
	}

	// 🔥 检测被动指纹格式：[{"name":"...","rule":"..."},...]
	if strings.Contains(string(content), `"name"`) && strings.Contains(string(content), `"rule"`) {
		if result, err := p.parsePassiveFingerprintFormat(content); err == nil && len(result) > 0 {
			return result, nil
		}
	}

	// 🔥 检测主动指纹格式：{"AppName":["/path1","/path2"],...}
	if result, err := p.parseActiveFingerprintFormat(content); err == nil && len(result) > 0 {
		return result, nil
	}

	// 检测Ehole格式
	if strings.Contains(string(content), `"fingerprint"`) && strings.Contains(string(content), `"cms"`) {
		return p.parseEholeFormat(content)
	}

	// 检测FingerprintHub格式
	if strings.Contains(string(content), `"request_method"`) && strings.Contains(string(content), `"keyword"`) {
		return p.parseFingerprintHubFormat(content)
	}

	// 检测WebFingerprint V4格式
	if strings.Contains(string(content), `"http"`) && strings.Contains(string(content), `"matchers"`) {
		return p.parseWebFingerprintV4Format(content)
	}

	return nil, fmt.Errorf("无法识别的指纹文件格式")
}

// parsePassiveFingerprintFormat 解析被动指纹格式
// 格式: [{"name":"Apache Tika","rule":"header=\"Apache Tika\""},...]
func (p *FingerprintParser) parsePassiveFingerprintFormat(content []byte) ([]models.FingerprintRule, error) {
	var items []struct {
		Name string `json:"name"`
		Rule string `json:"rule"`
	}
	if err := json.Unmarshal(content, &items); err != nil {
		return nil, err
	}
	if len(items) == 0 || items[0].Name == "" || items[0].Rule == "" {
		return nil, fmt.Errorf("不是被动指纹格式")
	}

	var rules []models.FingerprintRule
	for _, item := range items {
		if item.Name == "" || item.Rule == "" {
			continue
		}
		ruleData := p.parseFofaRule(item.Rule)
		if len(ruleData) == 0 {
			continue
		}
		rulesJSON, _ := json.Marshal(ruleData)
		category := p.categorizeFingerprint(item.Name)
		priority := p.CalculatePriority(item.Name, category, len(ruleData))
		rules = append(rules, models.FingerprintRule{
			Name:        item.Name,
			Category:    category,
			Description: fmt.Sprintf("被动指纹: %s", item.Name),
			Author:      "import",
			Rules:       string(rulesJSON),
			Priority:    priority,
		})
	}
	return rules, nil
}

// parseActiveFingerprintFormat 解析主动指纹格式
// 格式: {"AppName":["/path1","/path2"],...}
func (p *FingerprintParser) parseActiveFingerprintFormat(content []byte) ([]models.FingerprintRule, error) {
	var data map[string][]string
	if err := json.Unmarshal(content, &data); err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("空数据")
	}

	var rules []models.FingerprintRule
	for name, paths := range data {
		if len(paths) == 0 {
			continue
		}
		var ruleData []models.FingerprintRuleData
		for _, path := range paths {
			ruleData = append(ruleData, models.FingerprintRuleData{
				Type:       "path",
				Method:     "contains",
				Content:    path,
				Confidence: 0.8,
			})
		}
		rulesJSON, _ := json.Marshal(ruleData)
		category := p.categorizeFingerprint(name)
		priority := p.CalculatePriority(name, category, len(ruleData))
		rules = append(rules, models.FingerprintRule{
			Name:        name,
			Category:    category,
			Description: fmt.Sprintf("主动指纹: %s", name),
			Author:      "import",
			Rules:       string(rulesJSON),
			Priority:    priority,
		})
	}
	return rules, nil
}

// parseFofaRule 解析FOFA语法规则，提取指纹规则数据
// 支持: header="...", body="...", title="...", icon_hash="..."
func (p *FingerprintParser) parseFofaRule(rule string) []models.FingerprintRuleData {
	var ruleData []models.FingerprintRuleData

	// 按 || 或 && 分割多个条件
	parts := splitFofaRule(rule)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// 去掉外层括号
		for strings.HasPrefix(part, "(") && strings.HasSuffix(part, ")") {
			part = strings.TrimSpace(part[1 : len(part)-1])
		}

		rd := parseSingleFofaCondition(part)
		if rd != nil {
			ruleData = append(ruleData, *rd)
		}
	}
	return ruleData
}

// splitFofaRule 按 || 和 && 分割 FOFA 规则（简单实现，不处理嵌套括号）
func splitFofaRule(rule string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(rule)-1; i++ {
		switch rule[i] {
		case '(':
			depth++
		case ')':
			depth--
		case '|':
			if depth == 0 && rule[i+1] == '|' {
				parts = append(parts, rule[start:i])
				i++
				start = i + 1
			}
		case '&':
			if depth == 0 && rule[i+1] == '&' {
				parts = append(parts, rule[start:i])
				i++
				start = i + 1
			}
		}
	}
	parts = append(parts, rule[start:])
	return parts
}

// parseSingleFofaCondition 解析单个 FOFA 条件
func parseSingleFofaCondition(cond string) *models.FingerprintRuleData {
	cond = strings.TrimSpace(cond)
	// 去掉外层括号
	for strings.HasPrefix(cond, "(") && strings.HasSuffix(cond, ")") {
		cond = strings.TrimSpace(cond[1 : len(cond)-1])
	}

	// 匹配 key="value" 或 key=value
	eqIdx := strings.Index(cond, "=")
	if eqIdx < 0 {
		return nil
	}
	key := strings.TrimSpace(cond[:eqIdx])
	val := strings.TrimSpace(cond[eqIdx+1:])
	// 去掉引号
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		val = val[1 : len(val)-1]
	}
	// 反转义
	val = strings.ReplaceAll(val, `\"`, `"`)
	val = strings.ReplaceAll(val, `\(`, `(`)
	val = strings.ReplaceAll(val, `\)`, `)`)

	if val == "" {
		return nil
	}

	switch key {
	case "header":
		return &models.FingerprintRuleData{Type: "header", Method: "contains", Content: val, Confidence: 0.85}
	case "body":
		return &models.FingerprintRuleData{Type: "body", Method: "contains", Content: val, Confidence: 0.8}
	case "title":
		return &models.FingerprintRuleData{Type: "title", Method: "contains", Content: val, Confidence: 0.9}
	case "icon_hash":
		return &models.FingerprintRuleData{Type: "favicon", Method: "hash", Content: val, Confidence: 0.95}
	case "cert":
		return &models.FingerprintRuleData{Type: "cert", Method: "contains", Content: val, Confidence: 0.85}
	case "server":
		return &models.FingerprintRuleData{Type: "header", Method: "contains", Content: "Server: " + val, Confidence: 0.85}
	default:
		return nil
	}
}

// parseExportedFormat 解析导出的格式（包含success、data等元数据）
func (p *FingerprintParser) parseExportedFormat(content []byte) []models.FingerprintRule {
	var exported struct {
		Success bool                     `json:"success"`
		Data    []models.FingerprintRule `json:"data"`
	}

	if err := json.Unmarshal(content, &exported); err != nil {
		return nil
	}

	if !exported.Success || len(exported.Data) == 0 {
		return nil
	}

	return p.cleanImportedRules(exported.Data)
}

// parseDirectRuleArrayFormat 解析直接的规则数组格式
func (p *FingerprintParser) parseDirectRuleArrayFormat(content []byte) []models.FingerprintRule {
	var rules []models.FingerprintRule

	if err := json.Unmarshal(content, &rules); err != nil {
		return nil
	}

	if len(rules) == 0 {
		return nil
	}

	return p.cleanImportedRules(rules)
}

// parseRawRuleDataArrayFormat 解析单条指纹的原始规则数组格式。
// 这类文件没有 name/category 外壳，只有 FingerprintRuleData 数组；导入时按一条指纹规则保存。
func (p *FingerprintParser) parseRawRuleDataArrayFormat(content []byte) []models.FingerprintRule {
	var rawRules []models.FingerprintRuleData
	if err := json.Unmarshal(content, &rawRules); err != nil {
		return nil
	}
	if len(rawRules) == 0 {
		return nil
	}

	ruleData := make([]models.FingerprintRuleData, 0, len(rawRules))
	for _, rd := range rawRules {
		rd.Type = strings.ToLower(strings.TrimSpace(rd.Type))
		rd.Method = strings.ToLower(strings.TrimSpace(rd.Method))
		rd.Content = strings.TrimSpace(rd.Content)
		rd.Path = strings.TrimSpace(rd.Path)
		rd.StatusCode = strings.TrimSpace(rd.StatusCode)

		if rd.Type == "" || rd.Content == "" {
			continue
		}
		if rd.Method == "" {
			rd.Method = "contains"
		}
		if rd.Confidence <= 0 {
			rd.Confidence = 0.8
		}
		ruleData = append(ruleData, rd)
	}
	if len(ruleData) == 0 {
		return nil
	}

	name := inferFingerprintNameFromRuleData(ruleData)
	if name == "" {
		name = "Imported Fingerprint"
	}
	category := p.categorizeFingerprint(name)
	priority := p.CalculatePriority(name, category, len(ruleData))
	rulesJSON, _ := json.Marshal(ruleData)

	return []models.FingerprintRule{{
		Name:        name,
		Category:    category,
		Description: fmt.Sprintf("从原始规则数组导入: %s", name),
		Author:      "import",
		Rules:       string(rulesJSON),
		Priority:    priority,
	}}
}

func inferFingerprintNameFromRuleData(ruleData []models.FingerprintRuleData) string {
	for _, preferredType := range []string{"title", "body", "header"} {
		for _, rd := range ruleData {
			if rd.Type != preferredType || rd.Content == "" {
				continue
			}
			if name := cleanFingerprintNameCandidate(rd.Content); name != "" {
				return name
			}
		}
	}
	return ""
}

func cleanFingerprintNameCandidate(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "|") {
		parts := strings.Split(value, "|")
		for _, part := range parts {
			if candidate := cleanFingerprintNameCandidate(part); candidate != "" {
				return candidate
			}
		}
	}

	lower := strings.ToLower(value)
	if start := strings.Index(lower, "<title"); start >= 0 {
		if gt := strings.Index(value[start:], ">"); gt >= 0 {
			titleStart := start + gt + 1
			if end := strings.Index(strings.ToLower(value[titleStart:]), "</title>"); end >= 0 {
				value = value[titleStart : titleStart+end]
			}
		}
	}

	replacements := []string{"<title>", "</title>", "\"", "'", "`"}
	for _, old := range replacements {
		value = strings.ReplaceAll(value, old, "")
	}
	value = strings.Trim(value, " \t\r\n<>/:-_")
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		fields := strings.Fields(value)
		if len(fields) == 0 {
			return ""
		}
		value = fields[0]
	}
	if len(value) > 80 {
		value = value[:80]
	}
	return value
}

// cleanImportedRules 清理导入的规则（移除不需要的字段）
func (p *FingerprintParser) cleanImportedRules(rules []models.FingerprintRule) []models.FingerprintRule {
	var cleaned []models.FingerprintRule

	for _, rule := range rules {
		// 🔥 修正Rules字段中的hash规则type
		correctedRules := p.correctHashRuleTypes(rule.Rules)

		// 🔥 创建新规则，只保留核心字段
		cleanRule := models.FingerprintRule{
			// 核心字段
			Name:        rule.Name,
			Category:    rule.Category,
			Version:     rule.Version,
			Description: rule.Description,
			Author:      rule.Author,
			References:  rule.References, // 🔥 修正：字段名是References
			Rules:       correctedRules,  // 🔥 使用修正后的Rules

			// 默认值
			Priority: 5, // 🔥 默认优先级

			// 时间戳会由数据库自动生成
			// ID会由数据库自动生成
		}

		cleaned = append(cleaned, cleanRule)
	}

	return cleaned
}

// correctHashRuleTypes 修正hash规则的type字段（从body改为favicon）
func (p *FingerprintParser) correctHashRuleTypes(rulesJSON string) string {
	// 解析Rules JSON
	var ruleData []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(rulesJSON), &ruleData); err != nil {
		// 如果解析失败，尝试包装格式
		var wrappedRules struct {
			Rules []models.FingerprintRuleData `json:"rules"`
		}
		if err2 := json.Unmarshal([]byte(rulesJSON), &wrappedRules); err2 != nil {
			// 都解析失败，返回原始内容
			return rulesJSON
		}
		ruleData = wrappedRules.Rules
	}

	// 修正hash规则的type
	modified := false
	for i := range ruleData {
		// 如果method是hash相关，且type不是favicon，则修正
		if (ruleData[i].Method == "faviconhash" ||
			ruleData[i].Method == "mmh3" ||
			ruleData[i].Method == "hash" ||
			ruleData[i].Method == "md5") &&
			ruleData[i].Type != "favicon" {

			fmt.Printf("🔧 修正hash规则type: %s (method=%s) %s → favicon\n",
				ruleData[i].Content, ruleData[i].Method, ruleData[i].Type)
			ruleData[i].Type = "favicon"
			modified = true
		}
	}

	// 如果有修改，重新序列化
	if modified {
		correctedJSON, err := json.Marshal(ruleData)
		if err != nil {
			return rulesJSON // 序列化失败，返回原始内容
		}
		return string(correctedJSON)
	}

	return rulesJSON
}

// 指纹分类
func (p *FingerprintParser) categorizeFingerprint(name string) string {
	nameLower := strings.ToLower(name)

	// Web服务器
	if strings.Contains(nameLower, "apache") || strings.Contains(nameLower, "nginx") ||
		strings.Contains(nameLower, "iis") || strings.Contains(nameLower, "tomcat") {
		return "web_server"
	}

	// CMS系统
	if strings.Contains(nameLower, "wordpress") || strings.Contains(nameLower, "drupal") ||
		strings.Contains(nameLower, "joomla") || strings.Contains(nameLower, "cms") {
		return "cms"
	}

	// 开发框架
	if strings.Contains(nameLower, "spring") || strings.Contains(nameLower, "laravel") ||
		strings.Contains(nameLower, "django") || strings.Contains(nameLower, "framework") {
		return "framework"
	}

	// 数据库
	if strings.Contains(nameLower, "mysql") || strings.Contains(nameLower, "oracle") ||
		strings.Contains(nameLower, "mssql") || strings.Contains(nameLower, "mongodb") {
		return "database"
	}

	// 编程语言
	if strings.Contains(nameLower, "php") || strings.Contains(nameLower, "java") ||
		strings.Contains(nameLower, "python") || strings.Contains(nameLower, "node") {
		return "programming_language"
	}

	// 默认为web应用
	return "web_app"
}
