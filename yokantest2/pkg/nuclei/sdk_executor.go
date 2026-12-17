package nuclei

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	lib "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"yokantest2/internal/utils"
)

// SDKExecutor Nuclei SDK执行器
type SDKExecutor struct {
	engine      *lib.NucleiEngine
	mu          sync.Mutex
	initialized bool
	cacheDir    string // 模板缓存目录（绝对路径，内部使用）
	displayPath string // 显示路径（相对路径，用于前端展示）
}

// testInteractshServer 测试单个Interactsh服务器是否可用
func testInteractshServer(server string) bool {
	// 测试服务器是否可访问（简单的HTTP GET请求）
	testURL := fmt.Sprintf("https://%s", server)
	client := utils.CreateHTTPClient(3 * time.Second)
	resp, err := client.Get(testURL)
	if err != nil {
		fmt.Printf("   ❌ %s - 不可用 (%v)\n", server, err)
		return false
	}
	defer resp.Body.Close()

	// 只要能连接就算可用（不要求200状态码，因为Interactsh可能返回其他状态）
	fmt.Printf("   ✅ %s - 可用 (状态: %d)\n", server, resp.StatusCode)
	return true
}

// getAvailableInteractshServers 获取可用的Interactsh服务器列表
func getAvailableInteractshServers() string {
	allServers := []string{
		"oast.live",
		"oast.pro",
		"oast.site",
		"oast.online",
		"oast.fun",
		"oast.me",
	}

	fmt.Printf("🔍 测试 Interactsh 服务器可用性...\n")

	var availableServers []string
	for _, server := range allServers {
		if testInteractshServer(server) {
			availableServers = append(availableServers, server)
		}
	}

	if len(availableServers) == 0 {
		fmt.Printf("⚠️  所有 Interactsh 服务器都不可用，使用默认列表\n")
		return strings.Join(allServers, ",")
	}

	result := strings.Join(availableServers, ",")
	fmt.Printf("✅ 可用的 Interactsh 服务器 (%d/%d): %s\n", len(availableServers), len(allServers), result)
	return result
}

// ScanResult 扫描结果
type ScanResult struct {
	TemplateID       string                 `json:"template_id"`
	TemplateName     string                 `json:"template_name"`
	Severity         string                 `json:"severity"`
	Host             string                 `json:"host"`
	MatcherName      string                 `json:"matcher_name"`
	Type             string                 `json:"type"`
	ExtractedResults []string               `json:"extracted_results,omitempty"`
	Metadata         map[string]interface{} `json:"metadata,omitempty"`
	Timestamp        time.Time              `json:"timestamp"`
	RawOutput        string                 `json:"raw_output"`
}

// ProgressCallback 进度回调函数
type ProgressCallback func(current, total int, message string)

// ResultCallback 结果回调函数
type ResultCallback func(result *ScanResult)

type ScanRuntimeOptions struct {
	RateLimit int
}

// NewSDKExecutor 创建Nuclei SDK执行器
func NewSDKExecutor(cacheDir string) (*SDKExecutor, error) {
	return &SDKExecutor{
		cacheDir:    cacheDir,
		displayPath: cacheDir, // 默认显示路径与缓存路径相同
		initialized: false,
	}, nil
}

// Initialize 初始化引擎（延迟初始化）
func (e *SDKExecutor) Initialize() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.initialized {
		return nil
	}

	// 🔥 检查模板目录中是否有有效的 YAML 文件
	// 如果没有，SDK 会尝试自动下载，这在 Docker 环境中会失败
	hasTemplates := false
	if entries, err := os.ReadDir(e.cacheDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				name := entry.Name()
				if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
					// 跳过占位文件
					if name != ".placeholder.yaml" {
						hasTemplates = true
						break
					}
				}
			}
		}
	}

	// 🔥 如果目录中没有有效模板，延迟初始化（等到有模板时再初始化）
	if !hasTemplates {
		return fmt.Errorf("模板目录为空，延迟初始化（等待模板导入）")
	}

	proxyOptions, _, err := nucleiManagedProxyOptions(nil)
	if err != nil {
		return fmt.Errorf("Nuclei代理配置不可用，已阻止直连: %w", err)
	}

	// 创建Nuclei引擎
	engineOptions := []lib.NucleiSDKOptions{
		lib.WithTemplatesOrWorkflows(lib.TemplateSources{
			Templates: []string{e.cacheDir},
		}),
		lib.DisableUpdateCheck(),
		lib.WithTemplateUpdateCallback(true, nil),
	}
	engineOptions = append(engineOptions, proxyOptions...)
	ne, err := lib.NewNucleiEngine(engineOptions...)

	if err != nil {
		return fmt.Errorf("创建Nuclei引擎失败: %w", err)
	}

	e.engine = ne
	e.initialized = true

	return nil
}

// ScanWithTemplateIDs 使用指定的模板ID扫描目标
func (e *SDKExecutor) ScanWithTemplateIDs(
	ctx context.Context,
	target string,
	templateIDs []string,
	resultCallback ResultCallback,
	progressCallback ProgressCallback,
) ([]ScanResult, error) {
	return e.ScanWithTemplateIDsWithOptions(ctx, target, templateIDs, resultCallback, progressCallback, ScanRuntimeOptions{})
}

func nucleiRuntimeOptions(ctx context.Context, options ScanRuntimeOptions) []lib.NucleiSDKOptions {
	if options.RateLimit <= 0 {
		return nil
	}
	return []lib.NucleiSDKOptions{lib.WithGlobalRateLimitCtx(ctx, options.RateLimit, time.Second)}
}

func nucleiManagedProxyOptions(cfg *utils.ProxyConfig) ([]lib.NucleiSDKOptions, utils.ProxyDecision, error) {
	if cfg == nil {
		cfg = utils.LoadProxyConfig()
	}
	decision, err := utils.ResolveManagedProxyDecision(cfg, utils.ProxyClassTargetProbe, false)
	if err != nil {
		return nil, decision, err
	}
	if !decision.UseProxy || strings.TrimSpace(decision.ProxyURL) == "" {
		return nil, decision, nil
	}
	decision = utils.ApplyManagedProxyGatewayDecision(decision)
	fmt.Printf("🌐 [ProxyPool] traffic=%s proxy=%s\n", decision.TrafficClass, utils.RedactProxyURL(decision.ProxyURL))
	return []lib.NucleiSDKOptions{lib.WithProxy([]string{decision.ProxyURL}, true)}, decision, nil
}

// ScanWithTemplateIDsWithOptions 使用指定的模板ID和运行参数扫描目标
func (e *SDKExecutor) ScanWithTemplateIDsWithOptions(
	ctx context.Context,
	target string,
	templateIDs []string,
	resultCallback ResultCallback,
	progressCallback ProgressCallback,
	options ScanRuntimeOptions,
) ([]ScanResult, error) {
	// 🔥 检查模板目录中是否有有效的模板文件
	hasTemplates := false
	if entries, err := os.ReadDir(e.cacheDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				name := entry.Name()
				if (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) && name != ".placeholder.yaml" {
					hasTemplates = true
					break
				}
			}
		}
	}

	if !hasTemplates {
		return nil, fmt.Errorf("模板目录为空，无法执行扫描。请先导入 POC 模板到 %s", e.cacheDir)
	}

	// 🔥 如果之前初始化失败（目录为空），现在有模板了，尝试重新初始化
	if !e.initialized {
		if err := e.Initialize(); err != nil {
			// 如果还是失败，返回错误
			if strings.Contains(err.Error(), "模板目录为空") {
				return nil, fmt.Errorf("模板目录为空，无法执行扫描。请先导入 POC 模板")
			}
			return nil, fmt.Errorf("初始化Nuclei引擎失败: %w", err)
		}
	}

	// 🔥 每次扫描都创建新的引擎实例，以便应用模板ID过滤
	var ne *lib.NucleiEngine
	var err error

	fmt.Printf("🔧 SDK准备扫描:\n")
	fmt.Printf("  - 缓存目录: %s\n", e.cacheDir)
	fmt.Printf("  - 目标: %s\n", target)
	fmt.Printf("  - 模板ID数量: %d\n", len(templateIDs))
	if len(templateIDs) > 0 {
		fmt.Printf("  - 模板ID列表: %v\n", templateIDs)
	}

	runtimeOptions := nucleiRuntimeOptions(ctx, options)
	proxyOptions, _, err := nucleiManagedProxyOptions(nil)
	if err != nil {
		return nil, fmt.Errorf("Nuclei代理配置不可用，已阻止直连: %w", err)
	}

	// 🔥 每次扫描前先测试Interactsh服务器可用性
	availableServers := getAvailableInteractshServers()

	if len(templateIDs) > 0 {
		// 🔥 使用绝对路径的模板，并通过ID过滤
		fmt.Printf("🔄 创建Nuclei引擎（带模板ID过滤）...\n")
		fmt.Printf("📁 模板目录: %s\n", e.cacheDir)
		fmt.Printf("🎯 过滤模板ID: %v\n", templateIDs)

		// 🔥 检查模板文件是否存在
		for _, templateID := range templateIDs {
			templateFile := fmt.Sprintf("%s/%s.yaml", e.cacheDir, templateID)
			if _, err := os.Stat(templateFile); err == nil {
				fmt.Printf("  ✅ 模板文件存在: %s.yaml\n", templateID)
			} else {
				fmt.Printf("  ❌ 模板文件不存在: %s.yaml\n", templateID)
			}
		}

		engineOptions := []lib.NucleiSDKOptions{
			lib.WithTemplatesOrWorkflows(lib.TemplateSources{
				Templates: []string{e.cacheDir}, // 使用绝对路径
			}),
			lib.WithTemplateFilters(lib.TemplateFilters{
				IDs: templateIDs, // 只加载指定的模板ID
			}),
			lib.DisableUpdateCheck(),
			lib.WithTemplateUpdateCallback(true, nil),
			// 🔥 使用动态测试后的可用Interactsh服务器
			lib.WithInteractshOptions(lib.InteractshOpts{
				ServerURL:      availableServers, // 🔥 使用测试后的可用服务器
				CacheSize:      5000,             // 5000（默认）
				Eviction:       60,               // 60秒（默认，OOB回调需要足够时间）
				PollDuration:   5,                // 5秒（默认）
				CooldownPeriod: 5,                // 5秒（默认）
				NoInteractsh:   false,            // 启用Interactsh
				NoColor:        true,             // 禁用颜色
			}),
		}
		engineOptions = append(engineOptions, runtimeOptions...)
		engineOptions = append(engineOptions, proxyOptions...)
		// 🔥 不设置WithConcurrency，使用SDK默认值避免版本兼容问题（与test_nuclei_sdk.go一致）
		ne, err = lib.NewNucleiEngine(engineOptions...)
	} else {
		// 加载cache目录的所有模板
		fmt.Printf("🔄 创建Nuclei引擎（加载所有模板）...\n")
		engineOptions := []lib.NucleiSDKOptions{
			lib.WithTemplatesOrWorkflows(lib.TemplateSources{
				Templates: []string{e.cacheDir},
			}),
		}
		engineOptions = append(engineOptions, runtimeOptions...)
		engineOptions = append(engineOptions, proxyOptions...)
		engineOptions = append(engineOptions,
			lib.DisableUpdateCheck(),
			lib.WithTemplateUpdateCallback(true, nil),
		)
		ne, err = lib.NewNucleiEngine(engineOptions...)
	}

	if err != nil {
		return nil, fmt.Errorf("创建Nuclei引擎失败: %w", err)
	}
	defer ne.Close()

	if options.RateLimit > 0 {
		fmt.Printf("ℹ️ SDK RateLimit=%d 已接收；当前SDK封装保留该参数用于后续引擎选项适配\n", options.RateLimit)
	}

	fmt.Printf("✅ Nuclei引擎创建成功\n")

	// 🔥 尝试获取引擎统计信息（如果SDK支持）
	fmt.Printf("🔍 引擎初始化完成，准备加载目标...\n")

	// 🔥 处理目标：如果target包含换行符，拆分成多个目标
	var targets []string
	if strings.Contains(target, "\n") {
		lines := strings.Split(target, "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				targets = append(targets, trimmed)
			}
		}
	} else {
		targets = []string{strings.TrimSpace(target)}
	}

	// 加载目标
	fmt.Printf("🎯 加载目标 (共%d个):\n", len(targets))
	for i, t := range targets {
		fmt.Printf("  [%d] %s\n", i+1, t)
	}
	ne.LoadTargets(targets, false)

	// 存储结果
	var results []ScanResult
	var mu sync.Mutex
	resultKeys := make(map[string]bool) // 🔥 去重：记录已处理的结果键

	totalTemplates := len(templateIDs)
	processedCount := 0 // 用于进度回调

	fmt.Printf("🚀 开始执行扫描（预期%d个模板）...\n", totalTemplates)

	// 执行扫描（带回调）
	scanStartTime := time.Now() // 🔥 记录扫描开始时间

	// 🔥 添加一个简单的计数器来确认回调函数被调用
	callbackCount := 0

	// 🔥 使用父context，不设置超时（让SDK自己控制）
	scanCtx := ctx

	// 🔥 禁用Watchdog（避免干扰扫描）
	scanDone := make(chan bool, 1)

	// 🔥 启动简单的进度监控（仅显示进度，不干预扫描）
	progressTicker := time.NewTicker(10 * time.Second)
	defer progressTicker.Stop()

	go func() {
		for {
			select {
			case <-progressTicker.C:
				elapsed := time.Since(scanStartTime).Seconds()
				fmt.Printf("⏳ [%.0fs] 扫描进行中... 已发现 %d 个漏洞\n",
					elapsed, len(results))
			case <-scanDone:
				return
			}
		}
	}()

	// 🔥 启动一个goroutine来执行扫描，这样我们可以在外部监控context超时
	scanComplete := make(chan bool, 1)
	go func() {
		ne.ExecuteCallbackWithCtx(scanCtx, func(event *output.ResultEvent) {
			callbackCount++

			// 🔥 简化日志：只输出关键信息
			elapsedTime := time.Since(scanStartTime).Seconds()
			fmt.Printf("🔍 [+%.2fs] 发现漏洞: %s - %s (%s)\n",
				elapsedTime,
				event.TemplateID,
				event.Info.Name,
				event.Info.SeverityHolder.Severity.String())

			// 🔥 构建完整的匹配URL
			matchedURL := event.Matched // 优先使用Matched字段（完整匹配URL）
			if matchedURL == "" {
				matchedURL = event.URL // 其次使用URL字段
			}
			if matchedURL == "" {
				matchedURL = event.Host // 最后fallback到Host
			}

			// 🔥 如果 Info.Name 为空，使用 TemplateID 作为 fallback
			templateName := event.Info.Name
			if templateName == "" {
				templateName = event.TemplateID
				fmt.Printf("⚠️  TemplateName为空，使用TemplateID作为fallback: %s\n", event.TemplateID)
			}

			// 🔥 去重检查：基于 TemplateID + Name + Matched + MatcherName 生成唯一键（双因素+细节）
			// 这样可以区分同一POC的不同匹配器结果，同时避免Interactsh重复回调
			resultKey := fmt.Sprintf("%s|%s|%s|%s",
				event.TemplateID,
				templateName,
				matchedURL,
				event.MatcherName)

			mu.Lock()
			if resultKeys[resultKey] {
				mu.Unlock()
				// 🔥 静默跳过重复（OOB回调可能导致同一漏洞多次触发，这是正常现象）
				return
			}
			resultKeys[resultKey] = true
			mu.Unlock()

			fmt.Printf("✅ 新结果已记录: TemplateID=%s, Name=%s, Matcher=%s\n",
				event.TemplateID, templateName, event.MatcherName)

			// 构建结果
			result := &ScanResult{
				TemplateID:       event.TemplateID,
				TemplateName:     templateName,
				Severity:         event.Info.SeverityHolder.Severity.String(),
				Host:             matchedURL, // 🔥 使用完整URL
				MatcherName:      event.MatcherName,
				Type:             event.Type,
				ExtractedResults: event.ExtractedResults,
				Timestamp:        time.Now(),
				RawOutput:        formatResultOutput(event),
			}

			// 添加元数据
			result.Metadata = map[string]interface{}{
				"template_path": event.TemplatePath,
				"curl_command":  event.CURLCommand,
				"matched_url":   matchedURL,     // 保存完整URL
				"http_request":  event.Request,  // 🔥 原始HTTP请求包
				"http_response": event.Response, // 🔥 原始HTTP响应包
			}

			// 保存结果
			mu.Lock()
			results = append(results, *result)
			mu.Unlock()

			// 回调
			if resultCallback != nil {
				resultCallback(result)
			}

			// 更新进度
			processedCount++
			if progressCallback != nil {
				progressCallback(processedCount, totalTemplates, fmt.Sprintf("扫描模板: %s", event.TemplateID))
			}
		})
		scanComplete <- true
	}()

	// 🔥 等待扫描完成或context超时
	select {
	case <-scanComplete:
		// 扫描正常完成
		fmt.Printf("✅ Nuclei SDK 扫描正常完成\n")
	case <-scanCtx.Done():
		// Context被取消或超时
		if scanCtx.Err() == context.DeadlineExceeded {
			fmt.Printf("⚠️  扫描超时，强制结束\n")
		} else {
			fmt.Printf("⚠️  扫描被取消\n")
		}
	}

	// 🔥 停止进度更新goroutine
	scanDone <- true

	// 🔥 检查扫描结束原因
	if scanCtx.Err() == context.DeadlineExceeded {
		fmt.Printf("⚠️  扫描超时，强制结束。已发现 %d 个漏洞，已处理 %d/%d 个模板\n",
			len(results), processedCount, totalTemplates)
	} else if scanCtx.Err() == context.Canceled {
		fmt.Printf("⚠️  扫描被取消。已发现 %d 个漏洞，已处理 %d/%d 个模板\n",
			len(results), processedCount, totalTemplates)
	} else {
		// 🔥 正常完成
		fmt.Printf("✅ Nuclei SDK 扫描完成（ExecuteCallbackWithCtx返回）\n")
	}

	fmt.Printf("✅ SDK扫描执行完成，回调函数被调用%d次，收到%d个事件回调，累积%d个结果\n", callbackCount, processedCount, len(results))

	// 🔥 如果没有收到任何回调，提供诊断信息
	if callbackCount == 0 {
		fmt.Printf("❌ 诊断：没有收到任何事件回调，可能的原因：\n")
		fmt.Printf("   1. 模板文件不存在或格式错误\n")
		fmt.Printf("   2. 模板ID过滤失效\n")
		fmt.Printf("   3. 目标URL无法访问\n")
		fmt.Printf("   4. 模板与目标不匹配\n")
		fmt.Printf("   5. Nuclei SDK配置问题\n")
	}

	return results, nil
}

// ScanAll 扫描所有模板
func (e *SDKExecutor) ScanAll(
	ctx context.Context,
	target string,
	resultCallback ResultCallback,
	progressCallback ProgressCallback,
) ([]ScanResult, error) {
	return e.ScanWithTemplateIDs(ctx, target, nil, resultCallback, progressCallback)
}

// Close 关闭引擎
func (e *SDKExecutor) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.engine != nil {
		e.engine.Close()
		e.engine = nil
	}
	e.initialized = false
}

// GetCacheDir 获取缓存目录路径（内部使用的绝对路径）
func (e *SDKExecutor) GetCacheDir() string {
	return e.cacheDir
}

// SetDisplayPath 设置显示路径（用于前端展示的相对路径）
func (e *SDKExecutor) SetDisplayPath(path string) {
	e.displayPath = path
}

// GetDisplayPath 获取显示路径（用于前端展示）
func (e *SDKExecutor) GetDisplayPath() string {
	if e.displayPath == "" {
		return e.cacheDir // fallback to cacheDir
	}
	return e.displayPath
}

// formatResultOutput 格式化结果输出
func formatResultOutput(event *output.ResultEvent) string {
	output := fmt.Sprintf("[%s] [%s] %s\n",
		event.Info.SeverityHolder.Severity.String(),
		event.Type,
		event.TemplateID,
	)

	if event.MatcherName != "" {
		output += fmt.Sprintf("  Matcher: %s\n", event.MatcherName)
	}

	if len(event.ExtractedResults) > 0 {
		output += "  Extracted:\n"
		for _, extracted := range event.ExtractedResults {
			output += fmt.Sprintf("    - %s\n", extracted)
		}
	}

	if event.CURLCommand != "" {
		output += fmt.Sprintf("  CURL: %s\n", event.CURLCommand)
	}

	return output
}
