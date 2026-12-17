package services

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"yokantest2/internal/models"
	"yokantest2/pkg/ai"
)

// AIPathAnalyzer AI路径分析器
type AIPathAnalyzer struct {
	aiClient *ai.Client
	useAI    bool // 是否启用AI分析（需要API Key）
}

// PathAnalysisResult 路径分析结果
type PathAnalysisResult struct {
	Path         string          `json:"path"`
	IsUseful     bool            `json:"is_useful"`     // 🔥 核心：是否有价值
	Comment      string          `json:"comment"`       // 路径注释
	Category     string          `json:"category"`      // 路径分类
	RiskLevel    string          `json:"risk_level"`    // 风险等级
	InferredParams []InferredParam `json:"inferred_params"` // 推断的参数
}

// InferredParam 推断的参数
type InferredParam struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Example     string `json:"example"`
}

// NewAIPathAnalyzer 创建AI路径分析器
func NewAIPathAnalyzer(apiKey string) *AIPathAnalyzer {
	return NewAIPathAnalyzerWithZhipu(apiKey, "", "")
}

// NewAIPathAnalyzerWithZhipu 创建支持智谱AI fallback的路径分析器
func NewAIPathAnalyzerWithZhipu(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL string) *AIPathAnalyzer {
	hasDeepSeek := deepseekAPIKey != ""
	hasZhipu := zhipuAPIKey != ""
	
	analyzer := &AIPathAnalyzer{
		useAI: hasDeepSeek || hasZhipu,
	}
	
	if analyzer.useAI {
		analyzer.aiClient = ai.NewClientWithZhipu(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL)
		analyzer.aiClient.SetSystemPrompt(`你是一个专业的Web安全分析师。你的任务是分析URL路径列表，识别出有安全价值的路径，过滤掉无用的路径。

有价值的路径包括：
- API接口（可能存在未授权访问、信息泄露）
- 配置文件（.env, config.*, *.yml等）
- 备份文件（.bak, .sql, .zip等）
- 管理后台（/admin, /manage等）
- 敏感文件（密钥、凭据、日志等）
- 源码泄露（.git/, .svn/等）

无用的路径包括：
- 普通静态资源（图片、字体、样式表）
- 前端框架的chunk文件（webpack hash文件）
- 公开的文档页面
- 明显的404页面路径
- 重复或相似的路径

请严格筛选，只保留真正有安全测试价值的路径。`)
	}
	return analyzer
}

// AnalyzeAndFilterPaths 🔥 核心功能：分析并过滤路径，只保留有价值的
// 🔥 优化：一个目标只请求一次AI，减少API开销
func (a *AIPathAnalyzer) AnalyzeAndFilterPaths(results []models.FileLeakResult) []models.FileLeakResult {
	fmt.Printf("\n🤖 ========== AI路径分析与过滤 ==========\n")
	fmt.Printf("📊 输入路径数: %d\n", len(results))

	if len(results) == 0 {
		return results
	}

	// 第一步：规则引擎快速预过滤（过滤明显无用的路径）
	preFiltered := a.preFilterByRules(results)
	fmt.Printf("📋 规则预过滤后: %d 条\n", len(preFiltered))

	// 第二步：规则引擎分析（添加注释、分类、风险等级）
	for i := range preFiltered {
		analysis := a.analyzeByRules(preFiltered[i].FilePath)
		preFiltered[i].AIComment = analysis.Comment
		preFiltered[i].PathCategory = analysis.Category
		preFiltered[i].AIRiskLevel = analysis.RiskLevel
		if len(analysis.InferredParams) > 0 {
			paramsJSON, _ := json.Marshal(analysis.InferredParams)
			preFiltered[i].InferredParams = string(paramsJSON)
		}
	}

	// 🔥 第三步：如果启用AI，一次性发送所有路径给AI分析（减少API调用次数）
	if a.useAI && a.aiClient != nil && len(preFiltered) > 0 {
		// 🔥 一次性发送所有路径，不再分批
		preFiltered = a.aiFilterPathsOnce(preFiltered)
	}

	fmt.Printf("✅ AI过滤后保留: %d 条有价值路径\n", len(preFiltered))
	fmt.Printf("🗑️  过滤掉: %d 条无用路径\n\n", len(results)-len(preFiltered))

	return preFiltered
}

// preFilterByRules 规则预过滤：快速过滤明显无用的路径
func (a *AIPathAnalyzer) preFilterByRules(results []models.FileLeakResult) []models.FileLeakResult {
	var filtered []models.FileLeakResult

	// 无用路径模式
	uselessPatterns := []string{
		// 图片资源
		".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".bmp",
		// 字体文件
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		// 纯前端资源（非敏感）
		".css.map", ".js.map",
		// 明显的前端框架文件
		"/node_modules/",
		"/__webpack_hmr",
		"/sockjs-node/",
		"/_next/static/chunks/webpack",
		"/_next/static/development/",
		"/hot-update.js",
		"/hot-update.json",
	}

	// Webpack hash 文件模式（纯hash文件名，无语义）
	pureHashPattern := regexp.MustCompile(`^[a-f0-9]{8,32}\.(js|css)$`)
	chunkHashPattern := regexp.MustCompile(`chunk[.-][a-f0-9]{6,}\.(js|css)$`)

	for _, r := range results {
		pathLower := strings.ToLower(r.FilePath)
		fileName := getFileName(r.FilePath)
		
		// 检查是否匹配无用模式
		isUseless := false
		for _, pattern := range uselessPatterns {
			if strings.Contains(pathLower, pattern) {
				isUseless = true
				break
			}
		}

		// 🔥 智能处理 index.html：只过滤主站点根目录的 /index.html，保留子目录的
		// 例如：/index.html 过滤，/defapi/index.html 保留
		if !isUseless && (fileName == "index.html" || fileName == "index.php" || fileName == "index.htm") {
			// 检查是否是根目录的 index 文件
			pathParts := strings.Split(strings.Trim(r.FilePath, "/"), "/")
			if len(pathParts) <= 1 {
				// 根目录的 index 文件，过滤掉
				isUseless = true
				fmt.Printf("    🗑️ 过滤根目录index: %s\n", r.FilePath)
			}
			// 子目录的 index 文件保留（如 /defapi/index.html）
		}

		// 检查是否是纯hash文件
		if !isUseless && (pureHashPattern.MatchString(fileName) || chunkHashPattern.MatchString(fileName)) {
			// 但保留可能有价值的JS（如包含api、config等关键词的）
			if !strings.Contains(pathLower, "api") && 
			   !strings.Contains(pathLower, "config") &&
			   !strings.Contains(pathLower, "admin") &&
			   !strings.Contains(pathLower, "user") {
				isUseless = true
			}
		}

		// 保留有价值的路径
		if !isUseless {
			filtered = append(filtered, r)
		}
	}

	return filtered
}

// aiFilterPathsOnce 🔥 一次性发送所有路径给AI分析（减少API调用，降低开销）
func (a *AIPathAnalyzer) aiFilterPathsOnce(results []models.FileLeakResult) []models.FileLeakResult {
	if a.aiClient == nil || len(results) == 0 {
		return results
	}

	// 🔥 提取所有路径（只发送路径，不发送完整URL，减少token消耗）
	var pathList []string
	for _, r := range results {
		pathList = append(pathList, r.FilePath)
	}

	// 🔥 构建精简的prompt，一次性分析所有路径
	prompt := fmt.Sprintf(`分析以下 %d 个Web路径，筛选出有安全测试价值的路径。

路径列表：
%s

返回JSON格式：
{"useful":[{"path":"路径","comment":"说明","risk":"critical/high/medium/low"}],"useless":["路径1","路径2"]}

筛选标准：
- 有价值：API接口、配置文件、备份文件、管理后台、敏感文件、源码泄露
- 无价值：静态资源、前端chunk、公开文档、404页面

comment不超过20字，严格筛选。`, len(pathList), strings.Join(pathList, "\n"))

	fmt.Printf("🤖 一次性发送 %d 个路径给AI分析...\n", len(pathList))

	answer, err := a.aiClient.Ask(prompt)
	if err != nil {
		fmt.Printf("⚠️ AI分析失败: %v，保留所有路径\n", err)
		return results
	}

	// 解析AI返回的JSON
	type AIFilterResult struct {
		Useful []struct {
			Path    string `json:"path"`
			Comment string `json:"comment"`
			Risk    string `json:"risk"`
		} `json:"useful"`
		Useless []string `json:"useless"`
	}

	// 提取JSON
	jsonStart := strings.Index(answer, "{")
	jsonEnd := strings.LastIndex(answer, "}")
	if jsonStart < 0 || jsonEnd <= jsonStart {
		fmt.Printf("⚠️ AI返回格式异常，保留所有路径\n")
		return results
	}

	jsonStr := answer[jsonStart : jsonEnd+1]
	var aiResult AIFilterResult
	if err := json.Unmarshal([]byte(jsonStr), &aiResult); err != nil {
		fmt.Printf("⚠️ 解析AI结果失败: %v，保留所有路径\n", err)
		return results
	}

	// 构建有价值路径的map
	usefulPaths := make(map[string]struct {
		Comment string
		Risk    string
	})
	for _, u := range aiResult.Useful {
		usefulPaths[u.Path] = struct {
			Comment string
			Risk    string
		}{u.Comment, u.Risk}
	}

	// 过滤结果
	var filtered []models.FileLeakResult
	for i := range results {
		if info, ok := usefulPaths[results[i].FilePath]; ok {
			// AI认为有价值，更新注释和风险等级
			if info.Comment != "" {
				results[i].AIComment = info.Comment
			}
			if info.Risk != "" {
				results[i].AIRiskLevel = info.Risk
			}
			filtered = append(filtered, results[i])
		}
	}

	fmt.Printf("✅ AI一次性筛选完成: %d -> %d（仅1次API调用）\n", len(results), len(filtered))
	return filtered
}

// aiFilterPaths 🔥 调用AI过滤路径（旧版分批方法，保留兼容）
func (a *AIPathAnalyzer) aiFilterPaths(results []models.FileLeakResult) []models.FileLeakResult {
	if a.aiClient == nil || len(results) == 0 {
		return results
	}

	// 构建路径列表
	var pathList []string
	for _, r := range results {
		pathList = append(pathList, r.FilePath)
	}

	prompt := fmt.Sprintf(`请分析以下 %d 个Web路径，筛选出有安全测试价值的路径。

路径列表：
%s

请返回JSON格式，包含两个数组：
1. "useful": 有价值的路径列表，每个元素包含 {"path": "路径", "comment": "简短中文说明", "risk": "风险等级(critical/high/medium/low)"}
2. "useless": 无价值的路径列表（只需要路径字符串）

注意：
- 严格筛选，只保留真正有安全价值的路径
- API接口、配置文件、备份文件、管理后台、敏感文件都是有价值的
- 普通静态资源、前端chunk文件、公开文档是无价值的
- comment要简洁，不超过30字
`, len(pathList), strings.Join(pathList, "\n"))

	fmt.Printf("🤖 调用AI分析 %d 个路径...\n", len(pathList))

	answer, err := a.aiClient.Ask(prompt)
	if err != nil {
		fmt.Printf("⚠️ AI分析失败: %v，保留所有路径\n", err)
		return results
	}

	// 解析AI返回的JSON
	type AIFilterResult struct {
		Useful []struct {
			Path    string `json:"path"`
			Comment string `json:"comment"`
			Risk    string `json:"risk"`
		} `json:"useful"`
		Useless []string `json:"useless"`
	}

	// 提取JSON
	jsonStart := strings.Index(answer, "{")
	jsonEnd := strings.LastIndex(answer, "}")
	if jsonStart < 0 || jsonEnd <= jsonStart {
		fmt.Printf("⚠️ AI返回格式异常，保留所有路径\n")
		return results
	}

	jsonStr := answer[jsonStart : jsonEnd+1]
	var aiResult AIFilterResult
	if err := json.Unmarshal([]byte(jsonStr), &aiResult); err != nil {
		fmt.Printf("⚠️ 解析AI结果失败: %v，保留所有路径\n", err)
		return results
	}

	// 构建有价值路径的map
	usefulPaths := make(map[string]struct {
		Comment string
		Risk    string
	})
	for _, u := range aiResult.Useful {
		usefulPaths[u.Path] = struct {
			Comment string
			Risk    string
		}{u.Comment, u.Risk}
	}

	// 过滤结果
	var filtered []models.FileLeakResult
	for i := range results {
		if info, ok := usefulPaths[results[i].FilePath]; ok {
			// AI认为有价值，更新注释和风险等级
			if info.Comment != "" {
				results[i].AIComment = info.Comment
			}
			if info.Risk != "" {
				results[i].AIRiskLevel = info.Risk
			}
			filtered = append(filtered, results[i])
		}
	}

	fmt.Printf("✅ AI筛选完成: %d -> %d\n", len(results), len(filtered))
	return filtered
}

// analyzeByRules 基于规则的分析（添加注释、分类等）
func (a *AIPathAnalyzer) analyzeByRules(filePath string) PathAnalysisResult {
	result := PathAnalysisResult{
		Path:      filePath,
		IsUseful:  true,
		Category:  "unknown",
		RiskLevel: "low",
	}

	pathLower := strings.ToLower(filePath)

	// 路径分类规则
	categoryRules := []struct {
		patterns []string
		category string
		comment  string
		risk     string
	}{
		{[]string{"/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/graphql"}, "api", "API接口", "medium"},
		{[]string{".env", "config.", ".yml", ".yaml", ".ini", ".conf", ".properties"}, "config", "配置文件", "high"},
		{[]string{".bak", ".backup", ".old", ".sql", ".zip", ".tar", ".gz"}, "backup", "备份文件", "critical"},
		{[]string{".log", "error_log", "access_log", "/logs/"}, "log", "日志文件", "high"},
		{[]string{".git/", ".svn/", ".hg/", ".DS_Store"}, "source", "源码泄露", "critical"},
		{[]string{"/admin", "/manage", "/dashboard", "/console", "phpmyadmin"}, "admin", "管理后台", "high"},
		{[]string{"passwd", "shadow", "id_rsa", "secret", "credential", "token", "apikey"}, "sensitive", "敏感文件", "critical"},
		{[]string{".sql", ".db", ".sqlite", "database", "dump"}, "database", "数据库", "critical"},
	}

	for _, rule := range categoryRules {
		for _, pattern := range rule.patterns {
			if strings.Contains(pathLower, pattern) {
				result.Category = rule.category
				result.Comment = rule.comment
				result.RiskLevel = rule.risk
				break
			}
		}
		if result.Category != "unknown" {
			break
		}
	}

	// 生成详细注释
	result.Comment = a.generateComment(filePath, result.Category)
	
	// 推断参数
	result.InferredParams = a.inferParams(filePath)

	return result
}

// generateComment 生成注释
func (a *AIPathAnalyzer) generateComment(filePath, category string) string {
	pathLower := strings.ToLower(filePath)

	// 特定文件注释
	specificComments := map[string]string{
		".env":                    "环境变量，可能含数据库密码/API密钥",
		".git/config":            "Git配置，可能泄露仓库信息",
		".git/HEAD":              "Git引用，可克隆仓库",
		"wp-config.php":          "WordPress配置，含数据库信息",
		"config.php":             "PHP配置，可能含凭据",
		"database.yml":           "数据库配置",
		"application.properties": "Spring配置，可能含敏感信息",
		"settings.py":            "Django配置，含SECRET_KEY",
		"phpinfo.php":            "PHP信息页，泄露服务器配置",
		"robots.txt":             "爬虫规则，可能暴露隐藏目录",
		"swagger":                "API文档，暴露所有接口",
		"actuator":               "Spring监控，暴露应用信息",
		"/debug":                 "调试端点",
		"/trace":                 "追踪端点",
		"/metrics":               "指标端点",
	}

	for pattern, comment := range specificComments {
		if strings.Contains(pathLower, pattern) {
			return comment
		}
	}

	// 分类通用注释
	categoryComments := map[string]string{
		"api":       "API接口，检查未授权访问",
		"config":    "配置文件，可能含凭据",
		"backup":    "备份文件，可能含源码/数据",
		"log":       "日志文件，可能含敏感信息",
		"source":    "源码泄露",
		"admin":     "管理后台",
		"sensitive": "敏感文件",
		"database":  "数据库文件",
	}

	if comment, ok := categoryComments[category]; ok {
		return comment
	}

	return ""
}

// inferParams 推断参数
func (a *AIPathAnalyzer) inferParams(filePath string) []InferredParam {
	var params []InferredParam
	pathLower := strings.ToLower(filePath)

	// API路径参数推断
	if strings.Contains(pathLower, "/api/") || strings.Contains(pathLower, "/v1/") {
		if strings.Contains(pathLower, "user") {
			params = append(params, InferredParam{Name: "id", Type: "int", Description: "用户ID", Example: "1"})
		}
		if strings.Contains(pathLower, "search") || strings.Contains(pathLower, "query") {
			params = append(params, InferredParam{Name: "keyword", Type: "string", Description: "关键词", Example: "test"})
		}
		if strings.Contains(pathLower, "list") {
			params = append(params, InferredParam{Name: "page", Type: "int", Description: "页码", Example: "1"})
			params = append(params, InferredParam{Name: "size", Type: "int", Description: "每页数量", Example: "10"})
		}
		if strings.Contains(pathLower, "download") || strings.Contains(pathLower, "export") {
			params = append(params, InferredParam{Name: "file", Type: "string", Description: "文件路径", Example: "../../../etc/passwd"})
		}
	}

	// 检测路径中的参数占位符
	paramPatterns := []*regexp.Regexp{
		regexp.MustCompile(`:(\w+)`),
		regexp.MustCompile(`\{(\w+)\}`),
	}

	for _, pattern := range paramPatterns {
		matches := pattern.FindAllStringSubmatch(filePath, -1)
		for _, match := range matches {
			if len(match) > 1 {
				params = append(params, InferredParam{
					Name:        match[1],
					Type:        "string",
					Description: "路径参数",
					Example:     "1",
				})
			}
		}
	}

	return params
}

// getFileName 获取文件名
func getFileName(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return path
}

// AnalyzePaths 兼容旧接口（直接调用新的过滤功能）
func (a *AIPathAnalyzer) AnalyzePaths(results []models.FileLeakResult) []models.FileLeakResult {
	return a.AnalyzeAndFilterPaths(results)
}

// AnalyzePathsOnly 🔥 只做AI分析，不做过滤（保留所有路径，只添加注释/分类/风险等级）
func (a *AIPathAnalyzer) AnalyzePathsOnly(results []models.FileLeakResult) []models.FileLeakResult {
	fmt.Printf("\n🤖 ========== AI路径分析（仅分析，不过滤） ==========\n")
	fmt.Printf("📊 输入路径数: %d\n", len(results))

	if len(results) == 0 {
		return results
	}

	// 使用规则引擎分析（添加注释、分类、风险等级）
	for i := range results {
		analysis := a.analyzeByRules(results[i].FilePath)
		results[i].AIComment = analysis.Comment
		results[i].PathCategory = analysis.Category
		results[i].AIRiskLevel = analysis.RiskLevel
		if len(analysis.InferredParams) > 0 {
			paramsJSON, _ := json.Marshal(analysis.InferredParams)
			results[i].InferredParams = string(paramsJSON)
		}
	}

	// 🔥 如果启用AI，调用AI增强分析（只更新注释，不过滤）
	if a.useAI && a.aiClient != nil && len(results) > 0 {
		results = a.aiAnalyzePathsOnly(results)
	}

	fmt.Printf("✅ AI分析完成: %d 条路径（全部保留）\n\n", len(results))
	return results
}

// aiAnalyzePathsOnly 🔥 调用AI只做分析，不过滤（保留所有路径）
func (a *AIPathAnalyzer) aiAnalyzePathsOnly(results []models.FileLeakResult) []models.FileLeakResult {
	if a.aiClient == nil || len(results) == 0 {
		return results
	}

	// 提取所有路径
	var pathList []string
	for _, r := range results {
		pathList = append(pathList, r.FilePath)
	}

	// 构建分析prompt（只要求分析，不要求过滤）
	prompt := fmt.Sprintf(`分析以下 %d 个Web路径，为每个路径提供安全分析。

路径列表：
%s

返回JSON格式：
{"analysis":[{"path":"路径","comment":"安全说明","risk":"critical/high/medium/low","category":"分类"}]}

分类包括：api/config/backup/log/source/admin/sensitive/database/unknown
comment不超过20字，描述该路径的安全价值或风险。`, len(pathList), strings.Join(pathList, "\n"))

	fmt.Printf("🤖 调用AI分析 %d 个路径（仅分析，不过滤）...\n", len(pathList))

	answer, err := a.aiClient.Ask(prompt)
	if err != nil {
		fmt.Printf("⚠️ AI分析失败: %v，使用规则分析结果\n", err)
		return results
	}

	// 解析AI返回的JSON
	type AIAnalysisResult struct {
		Analysis []struct {
			Path     string `json:"path"`
			Comment  string `json:"comment"`
			Risk     string `json:"risk"`
			Category string `json:"category"`
		} `json:"analysis"`
	}

	// 提取JSON
	jsonStart := strings.Index(answer, "{")
	jsonEnd := strings.LastIndex(answer, "}")
	if jsonStart < 0 || jsonEnd <= jsonStart {
		fmt.Printf("⚠️ AI返回格式异常，使用规则分析结果\n")
		return results
	}

	jsonStr := answer[jsonStart : jsonEnd+1]
	var aiResult AIAnalysisResult
	if err := json.Unmarshal([]byte(jsonStr), &aiResult); err != nil {
		fmt.Printf("⚠️ 解析AI结果失败: %v，使用规则分析结果\n", err)
		return results
	}

	// 构建路径分析map
	analysisMap := make(map[string]struct {
		Comment  string
		Risk     string
		Category string
	})
	for _, a := range aiResult.Analysis {
		analysisMap[a.Path] = struct {
			Comment  string
			Risk     string
			Category string
		}{a.Comment, a.Risk, a.Category}
	}

	// 更新结果（不过滤，只更新AI分析信息）
	for i := range results {
		if info, ok := analysisMap[results[i].FilePath]; ok {
			if info.Comment != "" {
				results[i].AIComment = info.Comment
			}
			if info.Risk != "" {
				results[i].AIRiskLevel = info.Risk
			}
			if info.Category != "" {
				results[i].PathCategory = info.Category
			}
		}
	}

	fmt.Printf("✅ AI分析完成: %d 条路径（全部保留，仅1次API调用）\n", len(results))
	return results
}
