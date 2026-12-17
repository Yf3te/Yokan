package services

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"

	"gorm.io/gorm"
)

// GitHubLeakScanner GitHub 泄露扫描器
type GitHubLeakScanner struct {
	db         *gorm.DB
	httpClient *http.Client
	apiToken   string // GitHub API Token (可选，提高速率限制)
}

// NewGitHubLeakScanner 创建 GitHub 泄露扫描器
func NewGitHubLeakScanner(db *gorm.DB, apiToken string) *GitHubLeakScanner {
	client := utils.CreateHTTPClient(30 * time.Second)

	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.MaxIdleConns = 100
		transport.MaxIdleConnsPerHost = 10
	}

	return &GitHubLeakScanner{
		db:         db,
		httpClient: client,
		apiToken:   apiToken,
	}
}

// GitHubSearchResult GitHub 搜索结果
type GitHubSearchResult struct {
	TotalCount int `json:"total_count"`
	Items      []struct {
		Name       string `json:"name"`
		Path       string `json:"path"`
		HTMLURL    string `json:"html_url"`
		Repository struct {
			FullName    string `json:"full_name"`
			Description string `json:"description"`
			HTMLURL     string `json:"html_url"`
			Private     bool   `json:"private"`
		} `json:"repository"`
		Score float64 `json:"score"`
	} `json:"items"`
}

// ScanConfig 扫描配置
type GitHubScanConfig struct {
	Keywords       []string `json:"keywords"`        // 搜索关键词
	Domain         string   `json:"domain"`          // 目标域名
	Organization   string   `json:"organization"`    // 组织名称
	MaxResults     int      `json:"max_results"`     // 最大结果数
	IncludePrivate bool     `json:"include_private"` // 是否包含私有仓库
	FileTypes      []string `json:"file_types"`      // 文件类型过滤
	SearchMode     string   `json:"search_mode"`     // 搜索模式: custom=自定义, system=系统构建
}

// LeakResult 泄露结果
type LeakResult struct {
	Repository  string    `json:"repository"`
	FilePath    string    `json:"file_path"`
	FileURL     string    `json:"file_url"`
	LeakType    string    `json:"leak_type"`
	Content     string    `json:"content"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	FoundAt     time.Time `json:"found_at"`
}

// ExecuteScan 执行 GitHub 泄露扫描
func (s *GitHubLeakScanner) ExecuteScan(ctx context.Context, config GitHubScanConfig) ([]LeakResult, error) {
	fmt.Printf("\n🔍 ========== GitHub 泄露扫描开始 ==========\n")
	fmt.Printf("📍 目标: %s\n", config.Domain)
	fmt.Printf("🔑 关键词: %v\n\n", config.Keywords)

	var allResults []LeakResult
	var mu sync.Mutex

	// 构建搜索查询
	queries := s.buildSearchQueries(config)

	fmt.Printf("📊 生成了 %d 个搜索查询\n\n", len(queries))

	// 并发执行搜索
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3) // 限制并发数，避免触发 GitHub API 限制

	for i, query := range queries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		wg.Add(1)
		select {
		case <-ctx.Done():
			wg.Done()
			return nil, ctx.Err()
		case sem <- struct{}{}:
		}

		go func(idx int, q string) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}

			fmt.Printf("🔍 [%d/%d] 搜索: %s\n", idx+1, len(queries), q)

			results, err := s.searchGitHub(ctx, q, config.MaxResults)
			if err != nil {
				fmt.Printf("    ⚠️  搜索失败: %v\n", err)
				return
			}

			fmt.Printf("    ✅ 找到 %d 个结果\n", len(results.Items))

			// 分析每个结果
			for _, item := range results.Items {
				if ctx.Err() != nil {
					return
				}
				leaks := s.analyzeFile(item, config)
				mu.Lock()
				allResults = append(allResults, leaks...)
				mu.Unlock()
			}
		}(i, query)
	}

	wg.Wait()

	fmt.Printf("\n📊 扫描完成，共发现 %d 个潜在泄露\n", len(allResults))
	fmt.Printf("🎉 ========== GitHub 泄露扫描结束 ==========\n\n")

	return allResults, nil
}

// buildSearchQueries 构建搜索查询（优化版：更精准，减少误报）
func (s *GitHubLeakScanner) buildSearchQueries(config GitHubScanConfig) []string {
	var queries []string

	// 🔥 自定义搜索模式：直接使用用户输入的关键词作为搜索语法
	if config.SearchMode == "custom" {
		fmt.Printf("📍 使用自定义搜索模式\n")
		for _, keyword := range config.Keywords {
			keyword = strings.TrimSpace(keyword)
			if keyword != "" {
				queries = append(queries, keyword)
			}
		}
		// 限制查询数量
		if len(queries) > 30 {
			queries = queries[:30]
		}
		return queries
	}

	// 🔥 系统构建搜索模式：自动构建搜索语法
	fmt.Printf("📍 使用系统构建搜索模式\n")

	// 高价值敏感文件（只搜索最可能泄露的文件）
	highValueFiles := []string{
		".env",
		".env.local",
		".env.production",
		".env.test",
		".env.dev",
		"credentials",
		"secrets",
		"id_rsa",
		"id_ed25519",
		".npmrc",
		".netrc",
		".git-credentials",
		".pypirc",
		"application.yml",
		"application.yaml",
		"application.properties",
		"bootstrap.yml",
		"docker-compose.yml",
		"docker-compose.yaml",
		"kubeconfig",
		"config.json",
		"config.yaml",
		"settings.py",
		"terraform.tfvars",
	}

	// 高价值敏感关键词组合（必须同时出现才有意义）
	sensitivePatterns := []string{
		"password=",
		"passwd=",
		"api_key=",
		"apikey=",
		"secret_key=",
		"access_token=",
		"private_key",
		"aws_access_key_id",
		"aws_secret_access_key",
		"database_url=",
		"mysql://",
		"postgres://",
		"mongodb://",
		"redis://",
		"BEGIN PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
		"github_pat_",
		"ghp_",
		"xoxb-",
		"xoxp-",
		"authorization: bearer",
		"jdbc:mysql://",
		"jdbc:postgresql://",
		"aliyun_access_key",
		"tencent_secret_id",
	}

	domain := config.Domain
	organization := config.Organization

	// 🔥 策略1: 基于域名的精准搜索（最有效）
	if domain != "" {
		// 搜索包含完整域名的敏感文件
		for _, file := range highValueFiles {
			queries = append(queries, fmt.Sprintf(`"%s" filename:%s`, domain, file))
		}
		// 搜索域名+敏感模式组合
		for _, pattern := range sensitivePatterns[:8] { // 限制数量
			queries = append(queries, fmt.Sprintf(`"%s" "%s"`, domain, pattern))
		}
		// 搜索邮箱后缀（高价值）
		if strings.Contains(domain, ".") {
			queries = append(queries, fmt.Sprintf(`"@%s" password`, domain))
			queries = append(queries, fmt.Sprintf(`"@%s" secret`, domain))
			queries = append(queries, fmt.Sprintf(`"%s" "BEGIN PRIVATE KEY"`, domain))
			queries = append(queries, fmt.Sprintf(`"%s" "github_pat_"`, domain))
		}
	}

	// 🔥 策略2: 基于组织名的搜索
	if organization != "" {
		// 搜索组织的公开仓库中的敏感文件
		queries = append(queries, fmt.Sprintf(`org:%s filename:.env`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s filename:credentials`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s filename:secrets`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s filename:application.yml`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s filename:docker-compose.yml`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s "password="`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s "api_key="`, organization))
		queries = append(queries, fmt.Sprintf(`org:%s "BEGIN PRIVATE KEY"`, organization))
	}

	// 🔥 策略3: 基于关键词的精准搜索（减少误报）
	for _, keyword := range config.Keywords {
		keyword = strings.TrimSpace(keyword)
		if keyword == "" {
			continue
		}

		// 判断关键词类型
		isDomain := strings.Contains(keyword, ".") && (strings.HasSuffix(keyword, ".com") ||
			strings.HasSuffix(keyword, ".cn") || strings.HasSuffix(keyword, ".net") ||
			strings.HasSuffix(keyword, ".org") || strings.HasSuffix(keyword, ".io"))

		isEmail := strings.Contains(keyword, "@")

		if isDomain {
			// 域名类型：搜索敏感文件
			for _, file := range highValueFiles[:min(len(highValueFiles), 8)] {
				queries = append(queries, fmt.Sprintf(`"%s" filename:%s`, keyword, file))
			}
			queries = append(queries, fmt.Sprintf(`"%s" password=`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "api_key="`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "BEGIN PRIVATE KEY"`, keyword))
		} else if isEmail {
			// 邮箱类型：直接搜索
			queries = append(queries, fmt.Sprintf(`"%s" password`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" secret`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "token"`, keyword))
		} else {
			// 普通关键词：必须组合敏感模式才搜索（避免误报）
			// 只搜索关键词+高价值敏感文件的组合
			queries = append(queries, fmt.Sprintf(`"%s" filename:.env`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" filename:credentials`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" filename:application.yml`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" filename:docker-compose.yml`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "password="`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "api_key="`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "secret_key="`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "BEGIN PRIVATE KEY"`, keyword))
			queries = append(queries, fmt.Sprintf(`"%s" "ghp_"`, keyword))
		}
	}

	// 🔥 策略4: 文件类型过滤
	if len(config.FileTypes) > 0 {
		target := domain
		if target == "" && len(config.Keywords) > 0 {
			target = config.Keywords[0]
		}
		if target != "" {
			for _, fileType := range config.FileTypes {
				queries = append(queries, fmt.Sprintf(`"%s" extension:%s password`, target, fileType))
			}
		}
	}

	// 去重并限制查询数量（避免API限制）
	uniqueQueries := make(map[string]bool)
	var result []string
	for _, q := range queries {
		if !uniqueQueries[q] && len(result) < 30 { // 限制最多30个查询
			uniqueQueries[q] = true
			result = append(result, q)
		}
	}

	return result
}

// searchGitHub 搜索 GitHub
func (s *GitHubLeakScanner) searchGitHub(ctx context.Context, query string, maxResults int) (*GitHubSearchResult, error) {
	// GitHub Code Search API
	apiURL := "https://api.github.com/search/code"

	// 构建查询参数
	params := url.Values{}
	params.Add("q", query)
	params.Add("per_page", fmt.Sprintf("%d", min(maxResults, 100))) // GitHub API 限制每页最多 100

	fullURL := fmt.Sprintf("%s?%s", apiURL, params.Encode())

	req, err := http.NewRequestWithContext(ctx, "GET", fullURL, nil)
	if err != nil {
		return nil, err
	}

	// 设置请求头
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	// 如果有 API Token，添加认证
	if s.apiToken != "" {
		req.Header.Set("Authorization", fmt.Sprintf("token %s", s.apiToken))
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// 检查速率限制
	if resp.StatusCode == 403 {
		remaining := resp.Header.Get("X-RateLimit-Remaining")
		resetTime := resp.Header.Get("X-RateLimit-Reset")
		return nil, fmt.Errorf("GitHub API 速率限制 (剩余: %s, 重置时间: %s)", remaining, resetTime)
	}

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("GitHub API 返回错误: %d - %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result GitHubSearchResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return &result, nil
}

// analyzeFile 分析文件内容，检测泄露（优化版：增加相关性评分，过滤误报）
func (s *GitHubLeakScanner) analyzeFile(item struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	HTMLURL    string `json:"html_url"`
	Repository struct {
		FullName    string `json:"full_name"`
		Description string `json:"description"`
		HTMLURL     string `json:"html_url"`
		Private     bool   `json:"private"`
	} `json:"repository"`
	Score float64 `json:"score"`
}, config GitHubScanConfig) []LeakResult {

	var results []LeakResult

	fileName := strings.ToLower(item.Name)
	filePath := strings.ToLower(item.Path)
	repoName := strings.ToLower(item.Repository.FullName)
	repoDesc := strings.ToLower(item.Repository.Description)

	// 🔥 相关性评分：检查结果是否与目标相关
	relevanceScore := 0
	targetKeywords := []string{}

	// 收集所有目标关键词
	if config.Domain != "" {
		targetKeywords = append(targetKeywords, strings.ToLower(config.Domain))
		// 提取域名的主要部分（如 xinchao.com -> xinchao）
		parts := strings.Split(config.Domain, ".")
		if len(parts) > 0 {
			targetKeywords = append(targetKeywords, parts[0])
		}
	}
	if config.Organization != "" {
		targetKeywords = append(targetKeywords, strings.ToLower(config.Organization))
	}
	for _, kw := range config.Keywords {
		targetKeywords = append(targetKeywords, strings.ToLower(kw))
	}

	// 计算相关性评分
	for _, kw := range targetKeywords {
		if kw == "" {
			continue
		}
		// 仓库名包含关键词：+30分
		if strings.Contains(repoName, kw) {
			relevanceScore += 30
		}
		// 仓库描述包含关键词：+20分
		if strings.Contains(repoDesc, kw) {
			relevanceScore += 20
		}
		// 文件路径包含关键词：+25分
		if strings.Contains(filePath, kw) {
			relevanceScore += 25
		}
		// 文件名包含关键词：+15分
		if strings.Contains(fileName, kw) {
			relevanceScore += 15
		}
	}

	// 高价值敏感文件检测规则
	rules := []struct {
		pattern     *regexp.Regexp
		leakType    string
		severity    string
		description string
		baseScore   int // 基础危险分数
	}{
		{
			pattern:     regexp.MustCompile(`(^|/)\.env($|\.|_)`),
			leakType:    "环境变量文件",
			severity:    "高危",
			description: "发现 .env 文件，可能包含敏感配置信息",
			baseScore:   80,
		},
		{
			pattern:     regexp.MustCompile(`(^|/)(credentials|secrets|\.credentials|\.secrets|\.git-credentials|\.pypirc)`),
			leakType:    "凭证文件",
			severity:    "高危",
			description: "发现凭证相关文件",
			baseScore:   85,
		},
		{
			pattern:     regexp.MustCompile(`(^|/)(id_rsa|id_ed25519)|\.(pem|key|p12|pfx)$`),
			leakType:    "私钥文件",
			severity:    "严重",
			description: "发现私钥文件，可能导致严重安全问题",
			baseScore:   95,
		},
		{
			pattern:     regexp.MustCompile(`(^|/)(\.git-credentials|\.netrc|\.npmrc)$`),
			leakType:    "凭证配置",
			severity:    "高危",
			description: "发现版本控制或包管理器凭证文件",
			baseScore:   85,
		},
		{
			pattern:     regexp.MustCompile(`(^|/)wp-config\.php$`),
			leakType:    "WordPress配置",
			severity:    "高危",
			description: "发现 WordPress 配置文件",
			baseScore:   75,
		},
		{
			pattern:     regexp.MustCompile(`(^|/)(database|db|application|bootstrap)\.(yml|yaml|json|properties)$`),
			leakType:    "数据库配置",
			severity:    "高危",
			description: "发现数据库配置文件",
			baseScore:   80,
		},
		{
			pattern:     regexp.MustCompile(`(^|/)(config|docker-compose)\.(json|yml|yaml)$|(^|/)settings\.py$|(^|/)terraform\.tfvars$|(^|/)kubeconfig$`),
			leakType:    "配置文件",
			severity:    "中危",
			description: "发现配置文件，可能包含敏感信息",
			baseScore:   50,
		},
	}

	matchedHighValueFile := false
	for _, rule := range rules {
		if rule.pattern.MatchString(filePath) || rule.pattern.MatchString(fileName) {
			matchedHighValueFile = true
			break
		}
	}

	// 🔥 仅对非高价值文件做低相关性过滤，避免漏掉真实命中的敏感文件
	if !matchedHighValueFile && relevanceScore < 10 && len(targetKeywords) > 0 {
		fmt.Printf("    ⏭️  跳过低相关性结果: %s (评分: %d)\n", item.Path, relevanceScore)
		return results
	}

	// 应用检测规则
	for _, rule := range rules {
		if rule.pattern.MatchString(filePath) || rule.pattern.MatchString(fileName) {
			// 计算最终危险分数 = 基础分数 + 相关性分数
			finalScore := rule.baseScore + relevanceScore

			result := LeakResult{
				Repository:  item.Repository.FullName,
				FilePath:    item.Path,
				FileURL:     item.HTMLURL,
				LeakType:    rule.leakType,
				Content:     fmt.Sprintf("文件: %s (相关性: %d, 危险度: %d)", item.Name, relevanceScore, finalScore),
				Severity:    rule.severity,
				Description: rule.description,
				FoundAt:     time.Now(),
			}
			results = append(results, result)
			fmt.Printf("    🎯 发现泄露: %s [%s] 相关性:%d 危险度:%d\n", item.Path, rule.leakType, relevanceScore, finalScore)
			break // 每个文件只记录一次
		}
	}

	// 如果没有匹配到规则，但相关性很高（>=50分），也记录
	if len(results) == 0 && relevanceScore >= 50 {
		result := LeakResult{
			Repository:  item.Repository.FullName,
			FilePath:    item.Path,
			FileURL:     item.HTMLURL,
			LeakType:    "高相关性文件",
			Content:     fmt.Sprintf("文件: %s (相关性: %d)", item.Name, relevanceScore),
			Severity:    "低危",
			Description: "文件与目标高度相关，建议人工审查",
			FoundAt:     time.Now(),
		}
		results = append(results, result)
		fmt.Printf("    📌 高相关性文件: %s 相关性:%d\n", item.Path, relevanceScore)
	}

	return results
}

// SaveResults 保存扫描结果到数据库
func (s *GitHubLeakScanner) SaveResults(taskID uint, projectID uint, results []LeakResult) error {
	if len(results) == 0 {
		return nil
	}

	// 转换为数据库模型
	var dbResults []models.GitHubLeakResult
	for _, r := range results {
		dbResults = append(dbResults, models.GitHubLeakResult{
			TaskID:      taskID,
			ProjectID:   projectID,
			Repository:  r.Repository,
			FilePath:    r.FilePath,
			FileURL:     r.FileURL,
			LeakType:    r.LeakType,
			Content:     r.Content,
			Severity:    r.Severity,
			Description: r.Description,
			FoundAt:     r.FoundAt,
		})
	}

	// 批量插入
	return s.db.Create(&dbResults).Error
}

// GetStatistics 获取统计信息
func (s *GitHubLeakScanner) GetStatistics(results []LeakResult) map[string]interface{} {
	stats := map[string]interface{}{
		"total": len(results),
		"by_severity": map[string]int{
			"严重": 0,
			"高危": 0,
			"中危": 0,
			"低危": 0,
		},
		"by_type":      make(map[string]int),
		"repositories": make(map[string]int),
	}

	severityMap := stats["by_severity"].(map[string]int)
	typeMap := stats["by_type"].(map[string]int)
	repoMap := stats["repositories"].(map[string]int)

	for _, r := range results {
		// 按严重程度统计
		severityMap[r.Severity]++

		// 按类型统计
		typeMap[r.LeakType]++

		// 按仓库统计
		repoMap[r.Repository]++
	}

	return stats
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
