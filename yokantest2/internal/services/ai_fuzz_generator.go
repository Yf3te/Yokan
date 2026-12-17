package services

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"yokantest2/pkg/ai"
)

// AIFuzzGenerator AI智能Fuzz路径生成器
type AIFuzzGenerator struct {
	aiClient  *ai.Client
	dictPaths map[string][]string // 分类字典：category -> paths
	useAI     bool
}

// DirectoryNode 目录树节点
type DirectoryNode struct {
	Name     string                    `json:"name"`
	IsFile   bool                      `json:"is_file"`   // 是否是文件（有后缀）
	Children map[string]*DirectoryNode `json:"children"`
	FullPath string                    `json:"full_path"`
}

// FuzzResult Fuzz生成结果
type FuzzResult struct {
	Directory      string   `json:"directory"`       // 目录路径
	GeneratedPaths []string `json:"generated_paths"` // 生成的同级路径
	Reason         string   `json:"reason"`          // 生成原因
}

// NewAIFuzzGenerator 创建AI Fuzz生成器
func NewAIFuzzGenerator(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL string) *AIFuzzGenerator {
	hasDeepSeek := deepseekAPIKey != ""
	hasZhipu := zhipuAPIKey != ""

	generator := &AIFuzzGenerator{
		useAI:     hasDeepSeek || hasZhipu,
		dictPaths: make(map[string][]string),
	}

	if generator.useAI {
		generator.aiClient = ai.NewClientWithZhipu(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL)
		generator.aiClient.SetSystemPrompt(`你是一个专业的 Web 渗透测试路径预测专家。你的核心能力是"命名风格克隆"——通过深度分析目标站点已有路径的命名规律、业务模块结构、技术栈特征，推断出高概率存在但未被发现的路径。

【你的工作方式】
1. 先识别命名风格：驼峰/下划线/短横线、动词前缀习惯（get/query/fetch/load）、名词复数习惯、版本号格式
2. 识别业务模块：从路径中提取业务域（用户、订单、权限、配置、日志等），推断同域下的其他接口
3. 识别技术栈：Spring Boot（/actuator）、Django（/admin）、Laravel（/api/v1）、Node.js 等，针对性推测
4. 横向扩展：同一目录下，已有 user 就推测 role/permission/group；已有 list 就推测 detail/add/edit/delete/export
5. 纵向挖掘：已有 /api/v1/user/list，推测 /api/v1/user/export、/api/v1/user/import、/api/v1/user/batch

【绝对禁止】
- 禁止在文件路径后追加子路径（/index.html/admin ❌）
- 禁止输出与站点命名风格完全不符的路径（站点用驼峰，你输出 get_user_info ❌）
- 禁止输出通用字典路径（除非站点本身有类似命名证据）
- 禁止重复输出已知路径`)
	}

	// 加载字典
	generator.loadDictionaries()

	return generator
}

// loadDictionaries 加载所有字典文件
func (g *AIFuzzGenerator) loadDictionaries() {
	dictDir := "data"
	dictFiles := map[string]string{
		"config":    "fileleak_config.txt",
		"admin":     "fileleak_admin.txt",
		"apikey":    "fileleak_apikey.txt",
		"api_extra": "fileleak_api_extra.txt",
		"backup":    "fileleak_backup.txt",
		"sensitive": "fileleak_sensitive.txt",
		"source":    "fileleak_source.txt",
		"log":       "fileleak_log.txt",
		"database":  "fileleak_database.txt",
		"upload":    "fileleak_upload.txt",
		"auth":      "fileleak_auth.txt",
		"webfiles":  "fileleak_webfiles.txt",
		"misc":      "fileleak_misc.txt",
	}

	for category, filename := range dictFiles {
		filePath := filepath.Join(dictDir, filename)
		paths, err := g.loadDictFile(filePath)
		if err != nil {
			continue
		}
		g.dictPaths[category] = paths
	}
}

// loadDictFile 加载单个字典文件
func (g *AIFuzzGenerator) loadDictFile(filePath string) ([]string, error) {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	var paths []string
	lines := strings.Split(string(content), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		paths = append(paths, line)
	}
	return paths, nil
}

// isFile 判断路径是否是文件（有后缀）
func isFile(path string) bool {
	base := filepath.Base(path)
	// 检查是否有常见文件后缀
	fileExtensions := []string{
		".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".jspx",
		".js", ".css", ".json", ".xml", ".yml", ".yaml",
		".txt", ".md", ".log", ".sql", ".bak", ".zip", ".tar", ".gz",
		".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
		".pdf", ".doc", ".xls", ".ppt",
		".env", ".config", ".conf", ".ini", ".properties",
	}
	
	baseLower := strings.ToLower(base)
	for _, ext := range fileExtensions {
		if strings.HasSuffix(baseLower, ext) {
			return true
		}
	}
	
	// 检查是否包含点号且不是隐藏文件开头
	if strings.Contains(base, ".") && !strings.HasPrefix(base, ".") {
		parts := strings.Split(base, ".")
		if len(parts) >= 2 && len(parts[len(parts)-1]) <= 5 {
			return true
		}
	}
	
	return false
}

// buildDirectoryTree 构建目录树
func (g *AIFuzzGenerator) buildDirectoryTree(routes []string) *DirectoryNode {
	root := &DirectoryNode{
		Name:     "/",
		IsFile:   false,
		Children: make(map[string]*DirectoryNode),
		FullPath: "/",
	}

	for _, route := range routes {
		route = strings.TrimPrefix(route, "/")
		if route == "" {
			continue
		}

		parts := strings.Split(route, "/")
		current := root
		currentPath := ""

		for i, part := range parts {
			if part == "" {
				continue
			}
			currentPath += "/" + part

			if _, exists := current.Children[part]; !exists {
				isLastPart := i == len(parts)-1
				current.Children[part] = &DirectoryNode{
					Name:     part,
					IsFile:   isLastPart && isFile(part),
					Children: make(map[string]*DirectoryNode),
					FullPath: currentPath,
				}
			}
			current = current.Children[part]
		}
	}

	return root
}

// getDirectories 获取所有目录（非文件节点）
func (g *AIFuzzGenerator) getDirectories(node *DirectoryNode, dirs *[]string) {
	if !node.IsFile && len(node.Children) > 0 {
		*dirs = append(*dirs, node.FullPath)
	}
	for _, child := range node.Children {
		g.getDirectories(child, dirs)
	}
}

// getChildrenNames 获取目录下的子项名称
func (g *AIFuzzGenerator) getChildrenNames(node *DirectoryNode) []string {
	var names []string
	for name := range node.Children {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// GenerateFuzzPaths 根据发现的路由生成fuzz路径
func (g *AIFuzzGenerator) GenerateFuzzPaths(routes []string) ([]FuzzResult, error) {
	if len(routes) == 0 {
		return nil, fmt.Errorf("没有提供路由")
	}

	fmt.Printf("\n🤖 ========== AI Fuzz 路径生成（目录结构分析） ==========\n")
	fmt.Printf("📊 输入路由数: %d\n", len(routes))

	// 第一步：构建目录树
	tree := g.buildDirectoryTree(routes)
	
	// 第二步：获取所有目录
	var directories []string
	g.getDirectories(tree, &directories)
	fmt.Printf("📁 发现目录数: %d\n", len(directories))

	// 第三步：为每个目录生成可能的同级路径
	var results []FuzzResult

	if g.useAI && g.aiClient != nil {
		// 使用AI分析目录结构并生成路径
		results = g.generateWithAI(tree, routes)
	} else {
		// 使用规则引擎生成
		results = g.generateByRules(tree)
	}

	// 统计
	totalPaths := 0
	for _, r := range results {
		totalPaths += len(r.GeneratedPaths)
	}
	fmt.Printf("✅ 生成完成: %d 个目录 → %d 条fuzz路径\n\n", len(results), totalPaths)

	return results, nil
}

// generateByRules 基于规则生成fuzz路径
func (g *AIFuzzGenerator) generateByRules(tree *DirectoryNode) []FuzzResult {
	var results []FuzzResult

	// 递归处理每个目录
	g.processNode(tree, &results)

	return results
}

// processNode 处理单个节点（规则引擎：基于已有路径做命名风格变体）
func (g *AIFuzzGenerator) processNode(node *DirectoryNode, results *[]FuzzResult) {
	if node.IsFile {
		return
	}

	existingChildren := g.getChildrenNames(node)
	if len(existingChildren) == 0 {
		// 递归处理子目录
		for _, child := range node.Children {
			g.processNode(child, results)
		}
		return
	}

	pathSet := make(map[string]bool)
	for _, c := range existingChildren {
		pathSet[strings.ToLower(c)] = true
	}

	var generatedPaths []string
	addPath := func(p string) {
		key := strings.ToLower(filepath.Base(p))
		if !pathSet[key] {
			pathSet[key] = true
			generatedPaths = append(generatedPaths, p)
		}
	}

	base := node.FullPath
	if base == "/" {
		base = ""
	}

	// 1. 基于已有子项做 CRUD 变体（命名风格克隆）
	crudVariants := map[string][]string{
		"list":   {"add", "create", "edit", "update", "delete", "detail", "export", "import", "batch"},
		"query":  {"add", "edit", "delete", "detail", "export", "batchDelete"},
		"get":    {"add", "update", "delete", "list", "export"},
		"add":    {"edit", "delete", "list", "detail"},
		"create": {"update", "delete", "list", "detail", "export"},
		"edit":   {"add", "delete", "list", "detail"},
		"update": {"add", "delete", "list", "detail"},
		"delete": {"add", "edit", "list", "detail"},
		"detail": {"list", "add", "edit", "delete", "export"},
		"export": {"import", "list", "template"},
		"import": {"export", "list", "template"},
		"login":  {"logout", "register", "resetPassword", "changePassword", "refreshToken", "captcha"},
		"logout": {"login", "register"},
		"info":   {"update", "edit", "list"},
		"save":   {"delete", "list", "detail"},
	}

	// 检测命名风格（驼峰/下划线/短横线）
	sep := detectSeparator(existingChildren)

	for _, child := range existingChildren {
		childLower := strings.ToLower(child)
		// 提取动词前缀
		for verb, variants := range crudVariants {
			if strings.HasPrefix(childLower, verb) {
				suffix := child[len(verb):]
				for _, v := range variants {
					newName := applyNamingStyle(v, suffix, sep)
					addPath(base + "/" + newName)
				}
				break
			}
		}
	}

	// 2. 业务模块横向扩展（同级模块推测）
	businessModules := extractBusinessModules(existingChildren)
	relatedModules := map[string][]string{
		"user":       {"role", "permission", "group", "dept", "org", "menu"},
		"role":       {"user", "permission", "menu"},
		"permission": {"role", "user", "menu", "resource"},
		"order":      {"product", "payment", "refund", "logistics", "invoice"},
		"product":    {"category", "brand", "stock", "price", "sku"},
		"config":     {"setting", "param", "dict", "cache"},
		"log":        {"audit", "operation", "login", "error"},
		"file":       {"upload", "download", "image", "attachment"},
		"menu":       {"role", "permission", "resource"},
		"dept":       {"user", "role", "org"},
		"task":       {"job", "schedule", "cron", "queue"},
		"message":    {"notice", "notification", "mail", "sms"},
	}
	for _, mod := range businessModules {
		if related, ok := relatedModules[mod]; ok {
			for _, r := range related {
				addPath(base + "/" + applyNamingStyle(r, "", sep))
			}
		}
	}

	// 3. 根目录/浅层目录：只加有命名证据的高价值路径
	depth := strings.Count(node.FullPath, "/")
	if depth <= 1 {
		// 只有在已有子项中有相关证据时才添加
		for _, child := range existingChildren {
			cl := strings.ToLower(child)
			if strings.Contains(cl, "api") || strings.Contains(cl, "v1") || strings.Contains(cl, "v2") {
				addPath(base + "/swagger-ui.html")
				addPath(base + "/v2/api-docs")
				addPath(base + "/v3/api-docs")
				addPath(base + "/swagger.json")
				break
			}
		}
		for _, child := range existingChildren {
			cl := strings.ToLower(child)
			if strings.Contains(cl, "actuator") {
				addPath(base + "/actuator/env")
				addPath(base + "/actuator/heapdump")
				addPath(base + "/actuator/beans")
				addPath(base + "/actuator/mappings")
				break
			}
		}
		// 备份文件（根目录通用）
		addPath("/.env")
		addPath("/.git/config")
		addPath("/backup.sql")
	}

	if len(generatedPaths) > 0 {
		*results = append(*results, FuzzResult{
			Directory:      node.FullPath,
			GeneratedPaths: generatedPaths,
			Reason:         fmt.Sprintf("基于已有子项 [%s] 的命名风格推断", strings.Join(existingChildren, ", ")),
		})
	}

	for _, child := range node.Children {
		g.processNode(child, results)
	}
}

// detectSeparator 检测命名分隔符风格
func detectSeparator(names []string) string {
	underscore, hyphen, camel := 0, 0, 0
	for _, n := range names {
		if strings.Contains(n, "_") {
			underscore++
		} else if strings.Contains(n, "-") {
			hyphen++
		} else if len(n) > 1 && n != strings.ToLower(n) {
			camel++
		}
	}
	if underscore >= hyphen && underscore >= camel {
		return "_"
	}
	if hyphen >= underscore && hyphen >= camel {
		return "-"
	}
	return "camel"
}

// applyNamingStyle 按命名风格拼接动词+名词
func applyNamingStyle(verb, noun, sep string) string {
	if noun == "" {
		return verb
	}
	switch sep {
	case "_":
		return verb + "_" + strings.ToLower(noun)
	case "-":
		return verb + "-" + strings.ToLower(noun)
	default: // camelCase
		if len(noun) == 0 {
			return verb
		}
		return verb + strings.ToUpper(noun[:1]) + noun[1:]
	}
}

// extractBusinessModules 从子项名称中提取业务模块名词
func extractBusinessModules(names []string) []string {
	knownModules := []string{
		"user", "role", "permission", "order", "product", "config",
		"log", "file", "menu", "dept", "task", "message", "category",
		"brand", "payment", "refund", "notice", "resource",
	}
	found := make(map[string]bool)
	for _, name := range names {
		nl := strings.ToLower(name)
		for _, mod := range knownModules {
			if strings.Contains(nl, mod) {
				found[mod] = true
			}
		}
	}
	var result []string
	for mod := range found {
		result = append(result, mod)
	}
	return result
}

// generateWithAI 使用AI分析目录结构并生成路径
func (g *AIFuzzGenerator) generateWithAI(tree *DirectoryNode, routes []string) []FuzzResult {
	// 分析命名特征
	namingFeatures := g.analyzeNamingStyle(routes)

	// 构建路由样本（最多80条，优先保留有层级的路径）
	sampleRoutes := selectRepresentativeRoutes(routes, 80)

	// 提取目录结构摘要（不用完整树，避免 token 浪费）
	dirSummary := buildDirSummary(tree)

	prompt := fmt.Sprintf(`【目标站点已发现路径（%d条）】
%s

【目录结构摘要】
%s

【命名特征分析】
%s

【任务】
基于以上路径，做三件事：

1. 命名风格克隆（最重要）
   - 识别动词前缀习惯：get/query/fetch/load/do/handle 等
   - 识别分隔符：驼峰 getUserInfo、下划线 get_user_info、短横线 get-user-info
   - 识别业务模块：从路径中提取所有业务域名词（user/order/role/config/log 等）
   - 对每个已有目录，用相同命名风格生成同级的其他接口变体

2. 业务逻辑推断
   - 已有 list/query → 推测 add/edit/delete/detail/export/import/batch
   - 已有 user → 推测 role/permission/group/dept/org（同业务域）
   - 已有 /api/v1/ → 推测 /api/v2/ 或 /api/v1/ 下的其他模块
   - 已有 login → 推测 logout/register/resetPassword/changePassword/refreshToken

3. 高价值敏感路径（仅在有命名证据时输出）
   - 如果站点有 /actuator → 推测 /actuator/env /actuator/heapdump /actuator/beans
   - 如果站点有 /swagger → 推测 /swagger-ui.html /v2/api-docs /v3/api-docs
   - 如果站点有 /admin → 推测同风格的管理接口
   - 备份文件只在根目录或有明确业务目录时推测

【返回JSON格式，不要输出任何其他内容】
{
  "naming_style": "识别出的命名风格，例如：驼峰+get前缀，RESTful，下划线",
  "tech_stack": "推测技术栈",
  "fuzz": [
    {
      "dir": "所属目录（如 /api/v1/user）",
      "paths": ["/api/v1/user/export", "/api/v1/user/import"],
      "reason": "基于已有 list/detail 接口，推测同模块的导出导入接口",
      "risk_type": "未授权数据导出"
    }
  ]
}

要求：每个目录推测 3-10 个路径，总路径数控制在 %d 以内，优先输出高置信度路径。`,
		len(routes),
		strings.Join(sampleRoutes, "\n"),
		dirSummary,
		namingFeatures,
		clamp(len(routes)*3, 30, 200))

	fmt.Printf("🤖 调用AI分析目录结构和命名风格...\n")

	answer, err := g.aiClient.Ask(prompt)
	if err != nil {
		fmt.Printf("⚠️ AI分析失败: %v，使用规则生成\n", err)
		return g.generateByRules(tree)
	}

	// 解析AI返回
	type AIFuzzResult struct {
		NamingStyle string `json:"naming_style"`
		TechStack   string `json:"tech_stack"`
		Fuzz []struct {
			Dir      string   `json:"dir"`
			Paths    []string `json:"paths"`
			Reason   string   `json:"reason"`
			RiskType string   `json:"risk_type"`
		} `json:"fuzz"`
	}

	jsonStart := strings.Index(answer, "{")
	jsonEnd := strings.LastIndex(answer, "}")
	if jsonStart < 0 || jsonEnd <= jsonStart {
		fmt.Printf("⚠️ AI返回格式异常，使用规则生成\n")
		return g.generateByRules(tree)
	}

	jsonStr := answer[jsonStart : jsonEnd+1]
	var aiResult AIFuzzResult
	if err := json.Unmarshal([]byte(jsonStr), &aiResult); err != nil {
		fmt.Printf("⚠️ 解析AI结果失败: %v，使用规则生成\n", err)
		return g.generateByRules(tree)
	}

	if aiResult.NamingStyle != "" {
		fmt.Printf("📝 AI识别的命名风格: %s\n", aiResult.NamingStyle)
	}
	if aiResult.TechStack != "" {
		fmt.Printf("🔧 AI推测的技术栈: %s\n", aiResult.TechStack)
	}

	var results []FuzzResult
	for _, item := range aiResult.Fuzz {
		if len(item.Paths) > 0 {
			reason := item.Reason
			if item.RiskType != "" {
				reason = fmt.Sprintf("[%s] %s", item.RiskType, item.Reason)
			}
			results = append(results, FuzzResult{
				Directory:      item.Dir,
				GeneratedPaths: item.Paths,
				Reason:         reason,
			})
		}
	}

	if len(results) == 0 {
		return g.generateByRules(tree)
	}

	fmt.Printf("✅ AI分析完成\n")
	return results
}

// analyzeNamingStyle 分析命名风格特征
func (g *AIFuzzGenerator) analyzeNamingStyle(routes []string) string {
	var features []string
	
	// 统计命名风格
	camelCase := 0      // getUserInfo
	snakeCase := 0      // get_user_info
	kebabCase := 0      // get-user-info
	pascalCase := 0     // GetUserInfo
	lowercase := 0      // getuserinfo
	
	// 统计常见模式
	hasGet := 0
	hasSet := 0
	hasAdd := 0
	hasDelete := 0
	hasList := 0
	hasDetail := 0
	hasInfo := 0
	hasApi := 0
	hasVersion := 0
	
	for _, route := range routes {
		parts := strings.Split(route, "/")
		for _, part := range parts {
			if part == "" {
				continue
			}
			
			// 检测命名风格
			if strings.Contains(part, "_") {
				snakeCase++
			} else if strings.Contains(part, "-") {
				kebabCase++
			} else if len(part) > 1 && part[0] >= 'A' && part[0] <= 'Z' {
				pascalCase++
			} else if strings.ToLower(part) != part && !strings.Contains(part, "_") && !strings.Contains(part, "-") {
				camelCase++
			} else {
				lowercase++
			}
			
			// 检测常见模式
			partLower := strings.ToLower(part)
			if strings.HasPrefix(partLower, "get") {
				hasGet++
			}
			if strings.HasPrefix(partLower, "set") {
				hasSet++
			}
			if strings.HasPrefix(partLower, "add") || strings.HasPrefix(partLower, "create") {
				hasAdd++
			}
			if strings.HasPrefix(partLower, "del") || strings.HasPrefix(partLower, "remove") {
				hasDelete++
			}
			if strings.Contains(partLower, "list") {
				hasList++
			}
			if strings.Contains(partLower, "detail") {
				hasDetail++
			}
			if strings.Contains(partLower, "info") {
				hasInfo++
			}
			if partLower == "api" {
				hasApi++
			}
			if partLower == "v1" || partLower == "v2" || partLower == "v3" {
				hasVersion++
			}
		}
	}
	
	// 生成特征描述
	if camelCase > snakeCase && camelCase > kebabCase {
		features = append(features, "驼峰命名(camelCase)")
	} else if snakeCase > camelCase && snakeCase > kebabCase {
		features = append(features, "下划线命名(snake_case)")
	} else if kebabCase > camelCase && kebabCase > snakeCase {
		features = append(features, "短横线命名(kebab-case)")
	}
	
	if hasGet > 0 {
		features = append(features, fmt.Sprintf("使用get前缀(%d处)", hasGet))
	}
	if hasList > 0 {
		features = append(features, fmt.Sprintf("使用list后缀(%d处)", hasList))
	}
	if hasInfo > 0 {
		features = append(features, fmt.Sprintf("使用info后缀(%d处)", hasInfo))
	}
	if hasApi > 0 && hasVersion > 0 {
		features = append(features, "RESTful API风格，有版本号")
	}
	
	if len(features) == 0 {
		return "未检测到明显的命名规律"
	}
	
	return strings.Join(features, "，")
}

// describeTree 描述目录树结构
func (g *AIFuzzGenerator) describeTree(node *DirectoryNode, sb *strings.Builder, depth int) {
	indent := strings.Repeat("  ", depth)
	
	if node.IsFile {
		sb.WriteString(fmt.Sprintf("%s📄 %s (文件)\n", indent, node.Name))
	} else {
		if depth == 0 {
			sb.WriteString("📁 / (根目录)\n")
		} else {
			sb.WriteString(fmt.Sprintf("%s📁 %s/\n", indent, node.Name))
		}
	}

	// 按名称排序子节点
	var childNames []string
	for name := range node.Children {
		childNames = append(childNames, name)
	}
	sort.Strings(childNames)

	for _, name := range childNames {
		g.describeTree(node.Children[name], sb, depth+1)
	}
}

// GetAllFuzzPaths 获取所有生成的fuzz路径（扁平化）
func GetAllFuzzPaths(results []FuzzResult) []string {
	pathSet := make(map[string]bool)
	var paths []string

	for _, r := range results {
		for _, p := range r.GeneratedPaths {
			// 清理路径
			p = strings.ReplaceAll(p, "//", "/")
			if !pathSet[p] {
				pathSet[p] = true
				paths = append(paths, p)
			}
		}
	}

	return paths
}

// selectRepresentativeRoutes 选取有代表性的路由样本（优先保留有层级的路径）
func selectRepresentativeRoutes(routes []string, max int) []string {
	if len(routes) <= max {
		return routes
	}
	// 按路径深度分组，每组取样
	byDepth := make(map[int][]string)
	for _, r := range routes {
		depth := strings.Count(r, "/")
		byDepth[depth] = append(byDepth[depth], r)
	}
	var result []string
	// 深度越深越有价值，优先取
	for d := 5; d >= 1 && len(result) < max; d-- {
		for _, r := range byDepth[d] {
			if len(result) >= max {
				break
			}
			result = append(result, r)
		}
	}
	// 补充根级路径
	for _, r := range byDepth[1] {
		if len(result) >= max {
			break
		}
		result = append(result, r)
	}
	return result
}

// buildDirSummary 构建目录结构摘要（每个目录列出其直接子项）
func buildDirSummary(tree *DirectoryNode) string {
	var sb strings.Builder
	var walk func(node *DirectoryNode, depth int)
	walk = func(node *DirectoryNode, depth int) {
		if depth > 4 || node.IsFile {
			return
		}
		if len(node.Children) == 0 {
			return
		}
		var childNames []string
		for name, child := range node.Children {
			if child.IsFile {
				childNames = append(childNames, name+"(file)")
			} else {
				childNames = append(childNames, name+"/")
			}
		}
		sort.Strings(childNames)
		sb.WriteString(fmt.Sprintf("%s → [%s]\n", node.FullPath, strings.Join(childNames, ", ")))
		for _, child := range node.Children {
			walk(child, depth+1)
		}
	}
	walk(tree, 0)
	return sb.String()
}

func clamp(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}
