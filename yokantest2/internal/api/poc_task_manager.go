package api

import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
	"yokantest2/pkg/nuclei"

	"gorm.io/gorm"
)

// getMapKeys 获取map的所有键（用于调试）
func getMapKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func extractPOCTemplateID(yamlContent string) string {
	for _, line := range strings.Split(yamlContent, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "id:") {
			id := strings.TrimSpace(strings.TrimPrefix(trimmed, "id:"))
			id = strings.Trim(id, `"'`)
			if id != "" {
				return id
			}
		}
	}
	sum := sha1.Sum([]byte(yamlContent))
	return fmt.Sprintf("custom-poc-%x", sum[:6])
}

func normalizePOCSDKResult(sdkResult nuclei.ScanResult, fallbackTarget string) map[string]interface{} {
	target := sdkResult.Host
	if target == "" {
		target = fallbackTarget
	}
	metadata := sdkResult.Metadata
	if metadata == nil {
		metadata = map[string]interface{}{}
	}

	request := ""
	if value, ok := metadata["http_request"].(string); ok {
		request = value
	}
	response := ""
	if value, ok := metadata["http_response"].(string); ok {
		response = value
	}
	curlCommand := ""
	if value, ok := metadata["curl_command"].(string); ok {
		curlCommand = value
	}

	return map[string]interface{}{
		"target":            target,
		"matched":           true,
		"template_id":       sdkResult.TemplateID,
		"name":              sdkResult.TemplateName,
		"severity":          sdkResult.Severity,
		"host":              target,
		"matcher_name":      sdkResult.MatcherName,
		"type":              sdkResult.Type,
		"extracted_results": sdkResult.ExtractedResults,
		"timestamp":         sdkResult.Timestamp.Format(time.RFC3339),
		"request":           request,
		"response":          response,
		"http_request":      request,
		"http_response":     response,
		"curl_command":      curlCommand,
		"metadata":          metadata,
	}
}

func mergeCustomPOCTestResult(task *models.POCScanTask, result map[string]interface{}) {
	var existing map[string]interface{}
	if task.ParsedResults != "" {
		_ = json.Unmarshal([]byte(task.ParsedResults), &existing)
	}
	if existing == nil {
		existing = map[string]interface{}{
			"kind":            "custom_poc_test",
			"scan_results":    []interface{}{},
			"vulnerabilities": []interface{}{},
		}
	}

	scanResults, _ := existing["scan_results"].([]interface{})
	vulnerabilities, _ := existing["vulnerabilities"].([]interface{})
	scanResults = append(scanResults, result)
	vulnerabilities = append(vulnerabilities, map[string]interface{}{
		"id":          fmt.Sprintf("%s-%d", result["template_id"], len(vulnerabilities)+1),
		"template_id": result["template_id"],
		"name":        result["name"],
		"severity":    result["severity"],
		"matched_at":  result["target"],
		"host":        result["host"],
		"type":        result["type"],
		"metadata":    result["metadata"],
		"request":     result["request"],
		"response":    result["response"],
	})

	existing["scan_results"] = scanResults
	existing["vulnerabilities"] = vulnerabilities
	existing["vuln_count"] = len(scanResults)
	existing["total_results"] = len(scanResults)

	resultJSON, _ := json.Marshal(existing)
	task.ParsedResults = strings.ReplaceAll(string(resultJSON), "\x00", "")
	task.VulnCount = len(scanResults)
	task.TotalResults = len(scanResults)
}

func (m *POCTaskManager) executeCustomPOCTest(ctx context.Context, task *models.POCScanTask) {
	if strings.TrimSpace(task.CustomPOC) == "" {
		m.failTask(task, "自定义POC内容为空")
		return
	}

	task.TotalCount = 1
	task.Progress = 10
	m.updateTask(task)

	tempDir := filepath.Join("cache", "temp_pocs")
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		m.failTask(task, fmt.Sprintf("创建临时目录失败: %v", err))
		return
	}

	templateID := extractPOCTemplateID(task.CustomPOC)
	tempFile := filepath.Join(tempDir, fmt.Sprintf("custom_task_%d.yaml", task.ID))
	if err := os.WriteFile(tempFile, []byte(task.CustomPOC), 0644); err != nil {
		m.failTask(task, fmt.Sprintf("保存POC文件失败: %v", err))
		return
	}
	defer func() {
		if err := os.Remove(tempFile); err != nil && !os.IsNotExist(err) {
			log.Printf("⚠️ 删除临时POC文件失败 [%s]: %v", tempFile, err)
		}
	}()

	tempSDK, err := nuclei.NewSDKExecutor(tempDir)
	if err != nil {
		m.failTask(task, fmt.Sprintf("创建SDK Executor失败: %v", err))
		return
	}
	defer tempSDK.Close()

	task.Command = fmt.Sprintf("Nuclei SDK自定义POC测试: task=%d template=%s targets=%d", task.ID, templateID, len(strings.Split(strings.TrimSpace(task.Target), "\n")))
	task.Progress = 20
	m.updateTask(task)

	resultMap := map[string]interface{}{
		"kind":            "custom_poc_test",
		"scan_results":    []interface{}{},
		"vulnerabilities": []interface{}{},
		"full_result": map[string]interface{}{
			"template_id": templateID,
		},
	}
	initialJSON, _ := json.Marshal(resultMap)
	task.ParsedResults = string(initialJSON)
	m.updateTask(task)

	var scanParams struct {
		RateLimit int `json:"rateLimit"`
	}
	if task.ScanParams != "" {
		_ = json.Unmarshal([]byte(task.ScanParams), &scanParams)
	}

	results, err := tempSDK.ScanWithTemplateIDsWithOptions(
		ctx,
		task.Target,
		nil,
		func(result *nuclei.ScanResult) {
			if result == nil {
				return
			}
			normalized := normalizePOCSDKResult(*result, task.Target)
			mergeCustomPOCTestResult(task, normalized)
			if task.Progress < 85 {
				task.Progress += 5
			}
			m.updateTask(task)
			log.Printf("📋 自定义POC任务[%d] 实时发现漏洞: %s on %s", task.ID, result.TemplateID, result.Host)
		},
		func(current, total int, message string) {
			if total <= 0 {
				return
			}
			newProgress := int(20 + 65*(float64(current)/float64(total)))
			if newProgress > 85 {
				newProgress = 85
			}
			if newProgress > task.Progress {
				task.Progress = newProgress
				task.CurrentPOC = message
				task.ProcessedCount = current
				task.TotalCount = total
				m.updateTask(task)
			}
		},
		nuclei.ScanRuntimeOptions{RateLimit: scanParams.RateLimit},
	)
	if err != nil {
		m.failTask(task, fmt.Sprintf("POC测试失败: %v", err))
		return
	}

	// 如果SDK只在返回值中给出结果而没有触发回调，兜底合并一次。
	if task.TotalResults == 0 && len(results) > 0 {
		for _, result := range results {
			mergeCustomPOCTestResult(task, normalizePOCSDKResult(result, task.Target))
		}
	}

	task.Status = "completed"
	task.Progress = 100
	m.updateTask(task)
	log.Printf("✅ 自定义POC任务[%d] 执行完成: 发现 %d 个漏洞", task.ID, task.VulnCount)
}

// POCTaskManager POC扫描任务管理器
type POCTaskManager struct {
	DB          *gorm.DB
	Executor    *UnifiedToolExecutor
	SDKExecutor *nuclei.SDKExecutor // 🔥 添加Nuclei SDK执行器

	// 任务执行控制
	runningTasks map[uint]context.CancelFunc // 正在运行的任务
	mutex        sync.RWMutex                // 互斥锁

	// 进度回调
	progressCallbacks map[uint][]func(task *models.POCScanTask) // 进度回调函数
	callbackMutex     sync.RWMutex
}

// NewPOCTaskManager 创建任务管理器
func NewPOCTaskManager(db *gorm.DB, executor *UnifiedToolExecutor) *POCTaskManager {
	// 🔥 确保模板目录存在（避免 SDK 自动下载模板）
	cacheDir := "./cache/nuclei_templates"

	// 获取绝对路径
	absCacheDir, err := filepath.Abs(cacheDir)
	if err != nil {
		log.Printf("⚠️ 无法获取模板目录绝对路径: %v，使用相对路径", err)
		absCacheDir = cacheDir
	}

	// 确保目录存在（即使为空，也要创建，防止 SDK 尝试自动下载）
	if err := os.MkdirAll(absCacheDir, 0755); err != nil {
		log.Printf("⚠️ 创建模板目录失败: %v，SDK 可能无法正常工作", err)
	} else {
		log.Printf("✅ 模板目录已准备: %s", absCacheDir)

		// 🔥 检查目录中是否有 YAML 文件
		entries, err := os.ReadDir(absCacheDir)
		hasYAML := false
		if err == nil {
			for _, entry := range entries {
				if !entry.IsDir() {
					name := entry.Name()
					if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
						hasYAML = true
						break
					}
				}
			}
		}

		// 🔥 如果目录中没有 YAML 文件，创建一个空的占位模板文件
		// 这样 SDK 会认为目录有内容，不会尝试自动下载
		if !hasYAML {
			placeholderFile := filepath.Join(absCacheDir, ".placeholder.yaml")
			placeholderContent := `id: placeholder-template
info:
  name: Placeholder Template
  author: Yokan System
  severity: info
  description: This is a placeholder template to prevent auto-download
`
			if err := os.WriteFile(placeholderFile, []byte(placeholderContent), 0644); err != nil {
				log.Printf("⚠️ 创建占位模板文件失败: %v", err)
			} else {
				log.Printf("✅ 已创建占位模板文件，防止 SDK 自动下载模板")
			}
		}
	}

	// 🔥 初始化Nuclei SDK执行器（使用绝对路径）
	sdkExecutor, err := nuclei.NewSDKExecutor(absCacheDir)
	if err != nil {
		log.Printf("⚠️ 创建Nuclei SDK执行器失败: %v，将使用命令行工具", err)
		sdkExecutor = nil
	} else {
		// 🔥 尝试初始化，如果失败（比如目录为空），不阻止程序启动
		if err := sdkExecutor.Initialize(); err != nil {
			// 检查是否是"目录为空"的错误，如果是，只记录信息，不当作错误
			if strings.Contains(err.Error(), "模板目录为空") || strings.Contains(err.Error(), "延迟初始化") {
				log.Printf("ℹ️  Nuclei SDK 延迟初始化: %v（等待模板导入后自动启用）", err)
			} else {
				log.Printf("⚠️ 初始化Nuclei SDK引擎失败: %v，将使用命令行工具", err)
			}
			// 🔥 不设置为 nil，保留执行器，以便后续有模板时重新尝试初始化
		} else {
			log.Printf("✅ Nuclei SDK初始化成功（模板目录: %s）", absCacheDir)
		}
	}

	return &POCTaskManager{
		DB:                db,
		Executor:          executor,
		SDKExecutor:       sdkExecutor,
		runningTasks:      make(map[uint]context.CancelFunc),
		progressCallbacks: make(map[uint][]func(task *models.POCScanTask)),
	}
}

// SubmitTask 提交扫描任务
func (m *POCTaskManager) SubmitTask(task *models.POCScanTask) error {
	// 保存任务到数据库
	task.Status = "pending"
	task.Progress = 0
	if err := m.DB.Create(task).Error; err != nil {
		return fmt.Errorf("创建任务失败: %v", err)
	}

	// 启动后台执行
	go m.executeTask(task.ID)

	return nil
}

// executeTask 执行任务（后台运行）
func (m *POCTaskManager) executeTask(taskID uint) {
	// 获取任务
	var task models.POCScanTask
	if err := m.DB.First(&task, taskID).Error; err != nil {
		log.Printf("❌ 任务[%d] 获取失败: %v", taskID, err)
		return
	}

	// 创建可取消的上下文
	ctx, cancel := context.WithCancel(context.Background())

	m.mutex.Lock()
	m.runningTasks[taskID] = cancel
	m.mutex.Unlock()

	// 确保清理
	defer func() {
		m.mutex.Lock()
		delete(m.runningTasks, taskID)
		m.mutex.Unlock()
	}()

	// 更新任务状态为运行中
	startTime := time.Now()
	task.Status = "running"
	task.StartTime = &startTime
	task.Progress = 5
	m.updateTask(&task)

	log.Printf("🚀 任务[%d] 开始执行: %s", taskID, task.Target)

	if task.TaskKind == "custom_poc_test" || strings.TrimSpace(task.CustomPOC) != "" {
		m.executeCustomPOCTest(ctx, &task)
		return
	}

	// 解析POC IDs
	var pocIDs []uint
	if err := json.Unmarshal([]byte(task.POCIDs), &pocIDs); err != nil {
		m.failTask(&task, fmt.Sprintf("解析POC IDs失败: %v", err))
		return
	}

	task.TotalCount = len(pocIDs)
	task.Progress = 10
	m.updateTask(&task)

	// 检查是否被取消
	select {
	case <-ctx.Done():
		m.cancelTask(&task)
		return
	default:
	}

	// 🔥 查询POC内容（与同步扫描一致）
	var pocs []models.PocYaml
	if err := m.DB.Where("id IN ?", pocIDs).Find(&pocs).Error; err != nil {
		m.failTask(&task, fmt.Sprintf("查询POC失败: %v", err))
		return
	}

	if len(pocs) == 0 {
		m.failTask(&task, "未找到任何POC")
		return
	}

	log.Printf("📋 任务[%d] 找到 %d 个POC", taskID, len(pocs))

	// 🔥 使用持久化缓存（不需要创建临时文件）
	// 提取所有template ID，并过滤黑名单中的慢POC
	blacklist := models.GetSlowPOCBlacklist()
	var templateIDs []string
	var skippedPOCs []string

	for _, poc := range pocs {
		if poc.TemplateID != "" {
			// 检查是否在黑名单中
			if blacklist.IsBlacklisted(poc.TemplateID) {
				skippedPOCs = append(skippedPOCs, poc.TemplateID)
				log.Printf("⏭️  任务[%d] 跳过慢POC（黑名单）: %s", taskID, poc.TemplateID)
				continue
			}
			templateIDs = append(templateIDs, poc.TemplateID)
		}
	}

	if len(skippedPOCs) > 0 {
		log.Printf("⚠️  任务[%d] 已跳过 %d 个慢POC: %v", taskID, len(skippedPOCs), skippedPOCs)
	}

	if len(templateIDs) == 0 {
		m.failTask(&task, "未找到有效的POC模板ID（所有POC都在黑名单中）")
		return
	}

	log.Printf("📝 任务[%d] 将使用 %d 个POC模板ID: %v", taskID, len(templateIDs), templateIDs)

	task.Progress = 20
	m.updateTask(&task)

	// 🔥 使用Nuclei SDK执行扫描（分批并发）
	var result map[string]interface{}
	var err error

	if m.SDKExecutor != nil {
		// 🔥 统计目标数量（支持批量：换行符分隔）
		targetLines := strings.Split(task.Target, "\n")
		var validTargets []string
		for _, line := range targetLines {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				validTargets = append(validTargets, trimmed)
			}
		}
		targetCount := len(validTargets)

		log.Printf("🚀 任务[%d] 使用Nuclei SDK执行扫描（批量模式：%d个目标）", taskID, targetCount)

		// 🔥 保存SDK执行信息（用于前端显示）
		var fullCommand string
		if targetCount == 1 {
			fullCommand = fmt.Sprintf("Nuclei SDK扫描: %s (模板: %s)", task.Target, strings.Join(templateIDs, ","))
		} else {
			fullCommand = fmt.Sprintf("Nuclei SDK批量扫描: %d个目标 (模板: %s)", targetCount, strings.Join(templateIDs, ","))
		}
		task.Command = fullCommand
		m.updateTask(&task)

		log.Printf("📋 任务[%d] SDK扫描: %s", taskID, fullCommand)

		// 🔥 批量扫描策略：一次性传入所有目标和所有POC，让SDK并发扫描
		// 优势：
		// 1. Interactsh客户端只初始化一次，稳定可靠
		// 2. 避免多引擎实例竞争
		// 3. SDK内部会按模板顺序执行，确保OOB回调正确
		// 4. 扫描速度更快（无批次切换开销）
		totalTemplates := len(templateIDs)
		log.Printf("📊 任务[%d] 批量扫描: %d个目标 × %d个POC",
			taskID, targetCount, totalTemplates)

		// 🔥 一次性扫描所有POC（保持Interactsh client一致性）
		allResults, err := m.SDKExecutor.ScanWithTemplateIDs(
			ctx,
			task.Target,
			templateIDs, // 传入所有POC
			func(result *nuclei.ScanResult) {
				if result != nil {
					log.Printf("📋 任务[%d] 发现漏洞: %s", taskID, result.TemplateID)
				}
			},
			func(current, total int, message string) {
				// 🔥 SDK回调时更新进度（基于实际扫描的POC数）
				overallProgress := float64(current) / float64(total)
				newProgress := int(20 + 60*overallProgress)
				if newProgress > task.Progress {
					task.Progress = newProgress
					m.updateTask(&task)
					log.Printf("📊 任务[%d] 进度: %d/%d 完成 (%d%%)", taskID, current, total, newProgress)
				}
			},
		)

		if err != nil {
			log.Printf("❌ 任务[%d] 扫描失败: %v", taskID, err)
		} else {
			log.Printf("✅ 任务[%d] 扫描完成，共收集 %d 个结果", taskID, len(allResults))
		}

		// 🔥 转换SDK结果为Nuclei标准格式
		var nucleiResults []map[string]interface{}
		for _, sdkResult := range allResults {
			nucleiResult := map[string]interface{}{
				"template-id": sdkResult.TemplateID,
				"info": map[string]interface{}{
					"name":     sdkResult.TemplateName,
					"severity": sdkResult.Severity,
				},
				"type":         sdkResult.Type,
				"host":         sdkResult.Host,
				"matched-at":   sdkResult.Host, // 匹配位置
				"matcher-name": sdkResult.MatcherName,
				"timestamp":    sdkResult.Timestamp.Format("2006-01-02T15:04:05.000Z07:00"),
			}

			// 添加提取的结果
			if len(sdkResult.ExtractedResults) > 0 {
				nucleiResult["extracted-results"] = sdkResult.ExtractedResults
			}

			// 添加元数据
			if sdkResult.Metadata != nil {
				nucleiResult["metadata"] = sdkResult.Metadata
			}

			nucleiResults = append(nucleiResults, nucleiResult)
		}

		result = map[string]interface{}{
			"data": map[string]interface{}{
				"data": nucleiResults,
			},
			"output": fmt.Sprintf("Nuclei SDK扫描完成，发现 %d 个漏洞（单目标扫描）", len(nucleiResults)),
		}

		// 🔥 调试：确认SDK结果转换
		log.Printf("🔍 任务[%d] SDK扫描完成: %d个结果 -> %d个nuclei格式结果",
			taskID, len(allResults), len(nucleiResults))
	} else {
		log.Printf("⚠️ 任务[%d] SDK不可用，回退到命令行工具", taskID)

		// 🔥 构建Nuclei参数（使用持久化缓存）
		nucleiArgs := []string{
			"-u", task.Target,
			"-jsonl",
			"-t", "cache/nuclei_templates", // 使用持久化缓存目录
			"-id", strings.Join(templateIDs, ","), // 指定模板ID
			"-c", "10",
			"-rl", "150",
			"-timeout", "30",
			"-ni", // no-interaction
		}

		// 🔥 保存完整的执行命令（用于前端显示）
		fullCommand := fmt.Sprintf("%s %s", task.NucleiToolName, strings.Join(nucleiArgs, " "))
		task.Command = fullCommand
		m.updateTask(&task)

		log.Printf("📋 任务[%d] 执行命令: %s", taskID, fullCommand)

		// 🔥 直接调用外部工具执行，避免走内部工具路径造成死循环
		var toolInfo models.Tool
		if err := m.DB.Where("name = ?", task.NucleiToolName).First(&toolInfo).Error; err != nil {
			m.failTask(&task, fmt.Sprintf("查询工具信息失败: %v", err))
			return
		}

		// 构建执行参数 - 直接传递命令行参数
		params := map[string]interface{}{
			"args": strings.Join(nucleiArgs, " "),
		}

		// 🔥 直接调用 executeExternalTool，绕过 ExecuteTool 的内部工具判断
		result, err = m.Executor.ExecuteExternalTool(&toolInfo, params)
	}

	endTime := time.Now()
	task.EndTime = &endTime
	task.ExecutionTime = endTime.Sub(*task.StartTime).Seconds()

	if err != nil {
		m.failTask(&task, fmt.Sprintf("执行失败: %v", err))
		return
	}

	// 检查执行结果
	if result == nil {
		m.failTask(&task, "执行结果为空")
		return
	}

	// 保存原始输出
	if output, ok := result["output"].(string); ok {
		// 🔥 修复：清理NULL字节，防止PostgreSQL编码错误
		task.RawOutput = strings.ReplaceAll(output, "\x00", "")
	}

	// 注意：Command已经在执行前保存，不再从result中读取

	// 解析结果
	task.Progress = 90
	m.updateTask(&task)

	// 保存解析后的结果
	log.Printf("🔍 任务[%d] 开始处理SDK结果", taskID)

	// 🔥 调试：打印result的完整结构
	debugJSON, _ := json.MarshalIndent(result, "", "  ")
	log.Printf("📋 任务[%d] result完整结构: %s", taskID, string(debugJSON))

	// 🔥 简化：直接使用SDK转换后的结果，不需要复杂解析
	var vulnerabilities []map[string]interface{}
	var vulnCount int

	if data, ok := result["data"].(map[string]interface{}); ok {
		log.Printf("✅ 任务[%d] 成功获取data字段，类型: map[string]interface{}", taskID)
		log.Printf("📋 任务[%d] data字段的keys: %v", taskID, getMapKeys(data))

		// 🔥 调试：检查data["data"]的实际类型
		innerData, exists := data["data"]
		if !exists {
			log.Printf("❌ 任务[%d] data[\"data\"]不存在", taskID)
		} else {
			log.Printf("🔍 任务[%d] data[\"data\"]存在，类型: %T", taskID, innerData)

			// 🔥 尝试多种类型断言
			var dataArray []interface{}

			// 尝试1: []interface{}
			if arr, ok := innerData.([]interface{}); ok {
				dataArray = arr
				log.Printf("✅ 任务[%d] 类型断言成功: []interface{}", taskID)
			} else if arr, ok := innerData.([]map[string]interface{}); ok {
				// 尝试2: []map[string]interface{} - 转换为 []interface{}
				dataArray = make([]interface{}, len(arr))
				for i, v := range arr {
					dataArray[i] = v
				}
				log.Printf("✅ 任务[%d] 类型断言成功: []map[string]interface{} (已转换)", taskID)
			} else {
				log.Printf("❌ 任务[%d] 无法将data[\"data\"]断言为数组类型，实际类型: %T", taskID, innerData)
			}

			if len(dataArray) > 0 {
				log.Printf("🔍 任务[%d] 找到SDK结果数组，长度: %d", taskID, len(dataArray))
				task.TotalResults = len(dataArray)

				// 直接将每个结果作为漏洞处理（SDK已经过滤）
				for _, item := range dataArray {
					if itemMap, ok := item.(map[string]interface{}); ok {
						// 检查是否有必要的字段
						if templateID, hasTemplate := itemMap["template-id"].(string); hasTemplate && templateID != "" {
							vulnCount++

							// 构建前端需要的漏洞格式
							vuln := map[string]interface{}{
								"id":          fmt.Sprintf("%s-%d", templateID, vulnCount),
								"template_id": templateID,
								"name":        "",
								"severity":    "unknown",
								"matched_at":  "",
								"host":        "",
								"type":        "http",
							}

							// 提取info信息
							if info, ok := itemMap["info"].(map[string]interface{}); ok {
								if name, ok := info["name"].(string); ok {
									vuln["name"] = name
								}
								if severity, ok := info["severity"].(string); ok {
									vuln["severity"] = severity
								}
							}

							// 提取其他字段
							if host, ok := itemMap["host"].(string); ok {
								vuln["host"] = host
							}
							if matchedAt, ok := itemMap["matched-at"].(string); ok {
								vuln["matched_at"] = matchedAt
							}
							if vulnType, ok := itemMap["type"].(string); ok {
								vuln["type"] = vulnType
							}

							// 🔥 提取metadata（包含curl_command等详细信息）
							if metadata, ok := itemMap["metadata"].(map[string]interface{}); ok {
								vuln["metadata"] = metadata
								log.Printf("🔍 任务[%d] 漏洞 %d metadata: %+v", taskID, vulnCount, metadata)
							}

							vulnerabilities = append(vulnerabilities, vuln)
							log.Printf("✅ 任务[%d] 漏洞 %d: %s - %s (%s)",
								taskID, vulnCount, templateID, vuln["name"], vuln["severity"])
						}
					}
				}
			} else {
				log.Printf("⚠️ 任务[%d] data[\"data\"]数组为空", taskID)
			}
		}
	} else {
		log.Printf("❌ 任务[%d] 无法获取data字段", taskID)
	}

	task.VulnCount = vulnCount
	log.Printf("📊 任务[%d] 处理完成: 发现 %d 个漏洞 / 共 %d 条记录", taskID, vulnCount, task.TotalResults)

	// 构建前端期待的数据结构
	parsedResultsForFrontend := map[string]interface{}{
		"vulnerabilities": vulnerabilities,
		"full_result":     result, // 保留完整结果用于调试
	}

	// 保存解析后的结果
	resultJSON, _ := json.Marshal(parsedResultsForFrontend)

	// 🔥 修复：清理NULL字节，防止PostgreSQL编码错误
	cleanedJSON := strings.ReplaceAll(string(resultJSON), "\x00", "")
	task.ParsedResults = cleanedJSON

	// 完成任务
	task.Status = "completed"
	task.Progress = 100
	m.updateTask(&task)

	log.Printf("✅ 任务[%d] 执行完成: 发现 %d 个漏洞 / 共 %d 条记录",
		taskID, task.VulnCount, task.TotalResults)
}

// updateTask 更新任务状态
func (m *POCTaskManager) updateTask(task *models.POCScanTask) {
	if err := m.DB.Save(task).Error; err != nil {
		log.Printf("⚠️ 更新任务[%d]失败: %v", task.ID, err)
		return
	}

	// 触发进度回调
	m.callbackMutex.RLock()
	callbacks, exists := m.progressCallbacks[task.ID]
	m.callbackMutex.RUnlock()

	if exists {
		log.Printf("📡 任务[%d] 触发 %d 个进度回调 (状态: %s, 进度: %d%%)",
			task.ID, len(callbacks), task.Status, task.Progress)
		for _, callback := range callbacks {
			callback(task)
		}
	}
}

// failTask 标记任务失败
func (m *POCTaskManager) failTask(task *models.POCScanTask, errorMsg string) {
	endTime := time.Now()
	task.Status = "failed"
	task.EndTime = &endTime
	task.ErrorMessage = errorMsg
	task.Progress = 0

	if task.StartTime != nil {
		task.ExecutionTime = endTime.Sub(*task.StartTime).Seconds()
	}

	m.updateTask(task)
	log.Printf("❌ 任务[%d] 失败: %s", task.ID, errorMsg)
}

// cancelTask 取消任务
func (m *POCTaskManager) cancelTask(task *models.POCScanTask) {
	endTime := time.Now()
	task.Status = "cancelled"
	task.EndTime = &endTime
	task.Progress = 0

	if task.StartTime != nil {
		task.ExecutionTime = endTime.Sub(*task.StartTime).Seconds()
	}

	m.updateTask(task)
	log.Printf("⚠️ 任务[%d] 已取消", task.ID)
}

// CancelTask 取消指定任务
func (m *POCTaskManager) CancelTask(taskID uint) error {
	m.mutex.Lock()
	cancel, exists := m.runningTasks[taskID]
	m.mutex.Unlock()

	if !exists {
		return fmt.Errorf("任务 %d 不存在或未运行", taskID)
	}

	cancel()
	return nil
}

// GetTask 获取任务详情
func (m *POCTaskManager) GetTask(taskID uint) (*models.POCScanTask, error) {
	var task models.POCScanTask
	if err := m.DB.First(&task, taskID).Error; err != nil {
		return nil, err
	}
	return &task, nil
}

// ListTasks 获取任务列表
func (m *POCTaskManager) ListTasks(status string, limit int, offset int) ([]models.POCScanTask, int64, error) {
	var tasks []models.POCScanTask
	var total int64

	query := m.DB.Model(&models.POCScanTask{})

	// 🔥 修复：忽略 "all" 状态，表示查询所有任务
	if status != "" && status != "all" {
		query = query.Where("status = ?", status)
	}

	// 统计总数
	query.Count(&total)

	// 分页查询
	if err := query.Order("created_at DESC").
		Limit(limit).
		Offset(offset).
		Find(&tasks).Error; err != nil {
		return nil, 0, err
	}

	return tasks, total, nil
}

// RegisterProgressCallback 注册进度回调
func (m *POCTaskManager) RegisterProgressCallback(taskID uint, callback func(task *models.POCScanTask)) {
	m.callbackMutex.Lock()
	defer m.callbackMutex.Unlock()

	m.progressCallbacks[taskID] = append(m.progressCallbacks[taskID], callback)
}

// UnregisterProgressCallback 注销进度回调
func (m *POCTaskManager) UnregisterProgressCallback(taskID uint) {
	m.callbackMutex.Lock()
	defer m.callbackMutex.Unlock()

	delete(m.progressCallbacks, taskID)
}
