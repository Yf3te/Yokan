package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/sandbox"
	"yokantest2/internal/utils"

	"gorm.io/gorm"
)

// UnifiedToolExecutor 统一工具执行器
type UnifiedToolExecutor struct {
	DB               *gorm.DB
	ExternalToolsDir string          // 外部工具存储目录（容器内路径）
	HostToolsDir     string          // 宿主机工具目录（沙箱 bind mount 用）
	POCTaskManager   *POCTaskManager // POC任务管理器（用于Nuclei异步执行）
}

const (
	defaultExternalDebugOutputLimitBytes = 200 * 1024
	maxExternalDebugOutputLimitBytes     = 2 * 1024 * 1024
)

var (
	ansiCSIPattern          = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	bracketColorCodePattern = regexp.MustCompile(`\[([0-9;]*)m`)
	ansiEscPattern          = regexp.MustCompile(`\x1b[^[]*`)
)

// NewUnifiedToolExecutor 创建统一工具执行器
func NewUnifiedToolExecutor(db *gorm.DB, externalToolsDir string) *UnifiedToolExecutor {
	hostToolsDir := os.Getenv("HOST_TOOLS_DIR")
	if hostToolsDir == "" {
		hostToolsDir = externalToolsDir // 本地开发时容器内外路径相同
	} else if !filepath.IsAbs(hostToolsDir) {
		log.Printf("⚠️ HOST_TOOLS_DIR 是相对路径(%s)，沙箱 bind mount 需要宿主机绝对路径！", hostToolsDir)
	}
	log.Printf("📂 工具目录: external=%s, host=%s", externalToolsDir, hostToolsDir)
	return &UnifiedToolExecutor{
		DB:               db,
		ExternalToolsDir: externalToolsDir,
		HostToolsDir:     hostToolsDir,
	}
}

// ExecuteTool 统一工具执行入口
func (e *UnifiedToolExecutor) ExecuteTool(toolName string, params map[string]interface{}) (map[string]interface{}, error) {
	// 1. 查找工具信息（🔥 大小写不敏感）
	var tool models.Tool
	if err := e.DB.Where("LOWER(name) = LOWER(?)", toolName).First(&tool).Error; err != nil {
		return nil, fmt.Errorf("工具不存在: %s", toolName)
	}

	log.Printf("🔍 [工具执行] name=%s id=%d type=%s", tool.Name, tool.ID, tool.ExecutionType)

	// 2. 根据工具执行类型分发执行
	switch tool.ExecutionType {
	case "internal", "generic", "internal_api":
		return e.executeInternalTool(&tool, params)
	case "external", "external_command", "binary", "exe":
		return e.ExecuteExternalTool(&tool, params)
	case "wrapper":
		return e.executeWrapperTool(&tool, params)
	default:
		return nil, fmt.Errorf("未知的工具执行类型: %s", tool.ExecutionType)
	}
}

// executeInternalTool 执行内部工具（Go代码实现）
func (e *UnifiedToolExecutor) executeInternalTool(tool *models.Tool, params map[string]interface{}) (map[string]interface{}, error) {
	log.Printf("🏠 执行内部工具: %s", tool.Name)

	// 🔥 合并工具预设参数（从 tool.Parameters JSON 字段中读取）
	presetParams := make(map[string]interface{})
	if tool.Parameters != "" {
		if err := json.Unmarshal([]byte(tool.Parameters), &presetParams); err == nil {
			log.Printf("🔧 [UnifiedToolExecutor] 读取到工具预设参数: %+v", presetParams)
		} else {
			log.Printf("⚠️ [UnifiedToolExecutor] 解析工具预设参数失败: %v", err)
		}
	}

	// 合并参数：前端传递的参数优先级高于预设参数
	mergedParams := make(map[string]interface{})
	for k, v := range presetParams {
		mergedParams[k] = v
	}
	for k, v := range params {
		mergedParams[k] = v
	}
	log.Printf("🔧 [UnifiedToolExecutor] 合并后的参数: %+v", mergedParams)

	// 🔥 完全基于工具名称路由，不依赖Module字段
	toolName := tool.Name

	// 端口扫描
	if strings.Contains(toolName, "端口扫描") {
		return executePortScanTool(e.DB, tool, mergedParams), nil
	}

	// DNS解析（优先匹配，避免被子域名收集误判）
	if strings.Contains(toolName, "DNS解析") || (strings.Contains(toolName, "域名解析") && !strings.Contains(toolName, "子域名")) {
		return executeDNSResolveTool(e.DB, tool, mergedParams), nil
	}

	// 子域名收集
	if strings.Contains(toolName, "子域名收集") || strings.Contains(toolName, "子域名枚举") {
		return executeSubdomainTool(e.DB, tool, mergedParams), nil
	}

	// 搜索引擎工具
	if strings.Contains(toolName, "搜索引擎") || strings.Contains(toolName, "FOFA") || strings.Contains(toolName, "Hunter") ||
		strings.Contains(toolName, "Quark") || strings.Contains(toolName, "Shodan") || strings.Contains(toolName, "ZoomEye") {
		return executeSearchEngine(e.DB, tool, mergedParams), nil
	}

	// URL测活
	if strings.Contains(toolName, "URL测活") || strings.Contains(toolName, "URL存活") {
		return executeURLAliveCheck(e.DB, tool, mergedParams), nil
	}

	// URL资产构造器
	if strings.Contains(toolName, "URL") && strings.Contains(toolName, "构造") {
		return executeURLConstructor(e.DB, tool, mergedParams), nil
	}

	// 指纹识别
	if strings.Contains(toolName, "指纹识别") || strings.Contains(toolName, "指纹扫描") {
		return executeFingerprintTool(e.DB, tool, mergedParams), nil
	}

	// 密码爆破
	if strings.Contains(toolName, "密码爆破") || strings.Contains(toolName, "brute") {
		return executeBruteForceTool(e.DB, tool, mergedParams), nil
	}

	// 智能目标处理器
	if strings.Contains(toolName, "智能目标处理器") || strings.Contains(toolName, "目标处理") {
		return executeTargetProcessingTool(e.DB, tool, mergedParams), nil
	}

	// 子公司查询
	if strings.Contains(toolName, "子公司查询") || strings.Contains(toolName, "子公司") {
		return executeSubsidiaryTool(e.DB, tool, mergedParams), nil
	}

	// ICP备案查询
	if strings.Contains(toolName, "ICP") || strings.Contains(toolName, "备案") {
		return executeEnhancedICPTool(e.DB, tool, mergedParams), nil
	}

	// 文件泄露扫描
	if strings.Contains(toolName, "文件泄露") {
		return executeFileLeakTool(e.DB, tool, mergedParams), nil
	}

	// Nuclei漏洞扫描
	if strings.Contains(toolName, "Nuclei") {
		// 🔥 统一使用同步SDK扫描模式（tool.go中的executeNucleiScanTool）
		// 这样可以确保攻击链和工具管理页面使用相同的执行逻辑
		log.Printf("🎯 Nuclei使用同步SDK模式")
		return executeNucleiScanTool(e.DB, tool, mergedParams), nil
	}

	// 如果没有匹配到任何工具，返回错误
	return nil, fmt.Errorf("未找到工具名称 '%s' 对应的执行函数，请检查工具名称是否正确", toolName)
}

func boolParam(params map[string]interface{}, key string) bool {
	value, ok := params[key]
	if !ok {
		return false
	}
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	case int:
		return v != 0
	case int64:
		return v != 0
	case float64:
		return v != 0
	default:
		return false
	}
}

func intParam(params map[string]interface{}, key string) int {
	value, ok := params[key]
	if !ok {
		return 0
	}
	return parseIntFromInterface(value)
}

func externalDebugOutputLimit(params map[string]interface{}) int {
	limit := intParam(params, "_debug_output_limit")
	if limit <= 0 {
		return defaultExternalDebugOutputLimitBytes
	}
	if limit > maxExternalDebugOutputLimitBytes {
		return maxExternalDebugOutputLimitBytes
	}
	return limit
}

func resolveExternalToolTimeout(tool *models.Tool, params map[string]interface{}, debugFast bool) time.Duration {
	timeoutSeconds := intParam(params, "timeout")
	if timeoutSeconds <= 0 && tool.Timeout > 0 {
		timeoutSeconds = tool.Timeout
	}
	if timeoutSeconds <= 0 {
		if debugFast {
			timeoutSeconds = 120
		} else {
			timeoutSeconds = 300
		}
	}
	if debugFast && timeoutSeconds > 300 {
		timeoutSeconds = 300
	}
	return time.Duration(timeoutSeconds) * time.Second
}

func externalToolProxyEnv() ([]string, error) {
	return externalToolProxyEnvForConfig(utils.LoadProxyConfig())
}

func externalToolProxyEnvForConfig(cfg *utils.ProxyConfig) ([]string, error) {
	return managedProxyEnvForConfig(cfg, utils.ProxyClassTargetProbe)
}

func managedProxyEnvForTraffic(trafficClass utils.ProxyTrafficClass) ([]string, error) {
	return managedProxyEnvForConfig(utils.LoadProxyConfig(), trafficClass)
}

func managedProxyEnvForConfig(cfg *utils.ProxyConfig, trafficClass utils.ProxyTrafficClass) ([]string, error) {
	env, _, err := utils.ResolveManagedProxyEnvironment(cfg, trafficClass)
	return env, err
}

func mergeCommandEnvironment(base, overrides []string) []string {
	return utils.MergeEnvironment(base, overrides)
}

func managedCommandEnvironment(base []string) ([]string, error) {
	return managedCommandEnvironmentForTraffic(base, utils.ProxyClassTargetProbe)
}

func managedCommandEnvironmentForTraffic(base []string, trafficClass utils.ProxyTrafficClass) ([]string, error) {
	proxyEnv, err := managedProxyEnvForTraffic(trafficClass)
	if err != nil {
		return nil, err
	}
	return mergeCommandEnvironment(base, proxyEnv), nil
}

func truncateExternalOutput(output string, limit int, alreadyTruncated bool) (string, bool, int) {
	totalBytes := len(output)
	if limit <= 0 {
		return output, alreadyTruncated, totalBytes
	}
	if totalBytes <= limit {
		return output, alreadyTruncated, totalBytes
	}

	marker := fmt.Sprintf("\n\n... 输出已截断：原始 %d 字节，仅返回前 %d 字节。请缩小调试参数或查看后端日志获取完整输出。", totalBytes, limit)
	budget := limit - len(marker)
	if budget < 1024 {
		budget = limit
		marker = fmt.Sprintf("\n\n... 输出已截断：原始 %d 字节。", totalBytes)
	}
	if budget > totalBytes {
		budget = totalBytes
	}

	return strings.ToValidUTF8(output[:budget], "") + marker, true, totalBytes
}

func buildExternalFastDebugResult(success bool, message string, output string, command string, executionTime time.Duration, errorDetails string, params map[string]interface{}, upstreamTruncated bool) map[string]interface{} {
	limit := externalDebugOutputLimit(params)
	limitedOutput, truncated, totalBytes := truncateExternalOutput(output, limit, upstreamTruncated)
	result := map[string]interface{}{
		"success":            success,
		"message":            message,
		"output":             limitedOutput,
		"command":            command,
		"execution_time":     executionTime.Seconds(),
		"output_truncated":   truncated,
		"output_total_bytes": totalBytes,
		"data": map[string]interface{}{
			"output_preview":  limitedOutput,
			"truncated":       truncated,
			"total_bytes":     totalBytes,
			"fast_debug_mode": true,
		},
	}
	if errorDetails != "" {
		result["error_details"] = errorDetails
		result["error"] = errorDetails
	}
	return result
}

// ExecuteExternalTool 执行外部工具（直接系统调用）- 导出给POC Task Manager使用
func (e *UnifiedToolExecutor) ExecuteExternalTool(tool *models.Tool, params map[string]interface{}) (map[string]interface{}, error) {
	log.Printf("🌍 [外部工具] 执行: name=%s id=%d", tool.Name, tool.ID)

	// 1. 构建命令路径和参数
	var cmdPath string
	var commandArgs string

	// 🔥 优先使用新字段 ToolFileType + ToolFileName + ToolArgs
	if tool.ToolFileName != "" {
		log.Printf("🔧 [%s] 使用结构化命令配置: type=%s file=%s", tool.Name, tool.ToolFileType, tool.ToolFileName)

		// 根据工具文件类型构建命令路径
		switch tool.ToolFileType {
		case "python", "python3":
			// Python脚本: python3 script.py (统一使用 python3)
			scriptPath := tool.ToolFileName
			if !filepath.IsAbs(scriptPath) {
				// 获取工具名称（去掉.py扩展名）
				toolBaseName := strings.TrimSuffix(tool.Name, filepath.Ext(tool.Name))
				toolDir := filepath.Join(e.ExternalToolsDir, toolBaseName)
				scriptPath = filepath.Join(toolDir, tool.ToolFileName)
			}
			cmdPath = "python3 " + scriptPath

		case "java":
			// Java: java -jar tool.jar
			jarPath := tool.ToolFileName
			if !filepath.IsAbs(jarPath) {
				toolBaseName := strings.TrimSuffix(tool.Name, filepath.Ext(tool.Name))
				toolDir := filepath.Join(e.ExternalToolsDir, toolBaseName)
				jarPath = filepath.Join(toolDir, tool.ToolFileName)
			}
			cmdPath = "java -jar " + jarPath

		case "java8":
			// Java8: java8 -jar tool.jar
			jarPath := tool.ToolFileName
			if !filepath.IsAbs(jarPath) {
				toolBaseName := strings.TrimSuffix(tool.Name, filepath.Ext(tool.Name))
				toolDir := filepath.Join(e.ExternalToolsDir, toolBaseName)
				jarPath = filepath.Join(toolDir, tool.ToolFileName)
			}
			cmdPath = "java8 -jar " + jarPath

		case "binary", "exe":
			// 二进制文件或EXE
			exePath := tool.ToolFileName
			if !filepath.IsAbs(exePath) {
				if filepath.Dir(exePath) == "." {
					// 只是文件名，自动在tools目录下查找
					toolBaseName := strings.TrimSuffix(exePath, filepath.Ext(exePath))
					toolDir := filepath.Join(e.ExternalToolsDir, toolBaseName)
					cmdPath = filepath.Join(toolDir, exePath)
				} else {
					// 相对路径
					cmdPath = filepath.Join(e.ExternalToolsDir, exePath)
				}
			} else {
				cmdPath = exePath
			}

		default:
			// 默认当作可执行文件处理
			cmdPath = tool.ToolFileName
		}

		// 使用 ToolArgs 字段
		commandArgs = tool.ToolArgs

	} else if tool.Command != "" {
		// 🔥 兼容旧字段 Command（向后兼容）
		log.Printf("🔧 [%s] 使用旧 Command 字段兼容模式", tool.Name)

		commandParts := strings.Fields(tool.Command)
		if len(commandParts) > 0 {
			exePath := commandParts[0]

			// 提取参数部分
			if len(commandParts) > 1 {
				firstSpaceIdx := strings.Index(tool.Command, " ")
				if firstSpaceIdx > 0 {
					commandArgs = strings.TrimSpace(tool.Command[firstSpaceIdx:])
				}
			}

			// 检测复合命令
			if len(commandParts) > 1 && (exePath == "python" || exePath == "python3" ||
				exePath == "java" || exePath == "java8" || exePath == "node") {
				interpreter := exePath
				if len(commandParts) >= 2 {
					scriptPath := commandParts[1]
					if !filepath.IsAbs(scriptPath) && !strings.HasPrefix(scriptPath, "tools") {
						scriptPath = filepath.Join(e.ExternalToolsDir, scriptPath)
					}
					cmdPath = interpreter + " " + scriptPath

					if len(commandParts) > 2 {
						commandArgs = strings.Join(commandParts[2:], " ")
					} else {
						commandArgs = ""
					}
				}
			} else {
				if filepath.IsAbs(exePath) {
					cmdPath = exePath
				} else if filepath.Dir(exePath) == "." {
					toolName := strings.TrimSuffix(exePath, filepath.Ext(exePath))
					toolDir := filepath.Join(e.ExternalToolsDir, toolName)
					cmdPath = filepath.Join(toolDir, exePath)
				} else {
					cmdPath = filepath.Join(e.ExternalToolsDir, exePath)
				}
			}
		}
	} else if tool.Path != "" {
		// Path字段
		basePath := filepath.Join(e.ExternalToolsDir, tool.Path)
		if filepath.Ext(basePath) != "" {
			cmdPath = basePath
		} else {
			cmdPath = e.findExecutableInDir(basePath, tool.Name)
			if cmdPath == "" {
				return map[string]interface{}{
					"success": false,
					"message": fmt.Sprintf("在目录 %s 中未找到可执行文件", basePath),
					"data":    map[string]interface{}{},
				}, nil
			}
		}
	} else {
		cmdPath = tool.Name
	}

	log.Printf("🔧 [%s] 可执行入口: %s", tool.Name, cmdPath)

	// 2. 解析参数配置
	var config ExternalToolConfig
	if tool.Parameters != "" {
		if err := json.Unmarshal([]byte(tool.Parameters), &config); err != nil {
			return nil, fmt.Errorf("解析工具配置失败: %v", err)
		}
	}

	// 🔥 从前端params中读取file_format和extract_column（调试模式）
	if fileFormat, ok := params["file_format"].(string); ok && fileFormat != "" {
		config.FileFormat = fileFormat
	}

	if extractColumn, ok := params["extract_column"].(string); ok && extractColumn != "" {
		config.ExtractColumn = extractColumn
	}

	// 🔥 智能配置：Nuclei工具自动使用JSONL解析器
	if strings.ToLower(tool.Name) == "nuclei" && config.OutputParser.Type == "" {
		config.OutputParser.Type = "jsonl"
		log.Printf("🎯 [%s] 自动配置 JSONL 输出解析器", tool.Name)
	}

	// 3. 构造命令参数
	var args []string

	// 🔥 如果Command字段包含参数，将其注入到params["command"]中，复用调试模式逻辑
	if commandArgs != "" && params["command"] == nil {
		params["command"] = commandArgs
		log.Printf("🔧 将Command字段的参数注入到params: %s", commandArgs)
	}

	// 优先处理调试模式/Command参数（如果存在 command 或 args 字段）
	if rawCommand, ok := params["command"].(string); ok && rawCommand != "" {
		// 调试模式或Command字段参数：直接使用参数字符串，并处理占位符
		log.Printf("🔧 [%s] 使用参数字符串", tool.Name)

		// 🔥 处理占位符 {input_file} 和 {value}
		processedCommand := rawCommand

		// 处理 {input_file}
		if strings.Contains(processedCommand, "{input_file}") {
			var inputData interface{}
			var dataType string

			// 🔥 从数据中自动检测实际的数据类型
			// 优先查找通用的 input 字段（攻击链使用），然后是其他特定字段
			for _, key := range []string{"input", "domains", "urls", "targets", "ips", "hosts"} {
				if value, exists := params[key]; exists {
					inputData = value

					// 🎯 尝试从数据本身推断实际类型，而不是使用参数名
					dataType = e.inferDataType(value)
					if dataType == "" {
						dataType = key // 回退到参数名
					}

					log.Printf("🔧 [%s] 使用 %s 数据创建临时文件 (推断类型: %s)", tool.Name, key, dataType)
					break
				}
			}

			if inputData != nil {
				// 🔥 传递推断的数据类型和会话ID，用于生成有意义的文件名和独立目录
				sessionID, _ := params["_session_id"].(string)
				tempFilePath, err := e.createTempInputFile(inputData, dataType, sessionID)
				if err != nil {
					return nil, fmt.Errorf("创建临时文件失败: %v", err)
				}

				// 记录临时文件用于后续清理
				tempFiles := []string{tempFilePath}
				params["_temp_files"] = &tempFiles

				processedCommand = strings.ReplaceAll(processedCommand, "{input_file}", tempFilePath)
				log.Printf("🗂️ [%s] 创建临时输入文件: %s (%d行数据)", tool.Name, tempFilePath, countLines(inputData))
			}
		}

		// 处理 {value}
		if strings.Contains(processedCommand, "{value}") {
			var inputValue string
			// 🔥 优先查找通用的 input 字段（攻击链使用），然后是其他特定字段
			for _, key := range []string{"input", "target", "url", "domain", "ip", "host"} {
				if value, exists := params[key]; exists {
					inputValue = fmt.Sprintf("%v", value)
					log.Printf("🔧 [%s] 使用 %s 替换 {value}", tool.Name, key)
					break
				}
			}

			if inputValue != "" {
				processedCommand = strings.ReplaceAll(processedCommand, "{value}", inputValue)
			}
		}

		// 分割参数
		args = strings.Fields(processedCommand)
		log.Printf("🔧 [%s] 参数数量: %d", tool.Name, len(args))
	} else if rawArgs, ok := params["args"].(string); ok && rawArgs != "" {
		// 🔥 支持args字符串形式（异步扫描使用）
		log.Printf("🔧 [%s] 使用 args 参数字符串", tool.Name)
		args = strings.Fields(rawArgs)
	} else if rawArgs, ok := params["args"].([]interface{}); ok {
		// 如果传递的是数组形式的参数
		log.Printf("🔧 [%s] 使用 args 参数数组: %d 个", tool.Name, len(rawArgs))
		for _, arg := range rawArgs {
			args = append(args, fmt.Sprintf("%v", arg))
		}
	} else if tool.Parameters != "" && len(config.ParamMapping) > 0 {
		// 正常模式：根据配置映射构造参数（只有配置了ParamMapping才使用）
		log.Printf("🔧 [%s] 使用配置映射构造参数", tool.Name)
		var err error
		args, err = e.buildCommandArgs(config, params)
		if err != nil {
			return nil, fmt.Errorf("构造命令参数失败: %v", err)
		}
	} else {
		// 没有任何参数配置，使用空参数
		log.Printf("🔧 [%s] 无参数配置，使用空参数列表", tool.Name)
	}

	// 构建完整命令字符串用于前端显示（暂时使用原路径）
	fullCommand := cmdPath
	if len(args) > 0 {
		fullCommand = cmdPath + " " + strings.Join(args, " ")
	}

	log.Printf("🔧 [%s] 执行命令已构建，参数=%d", tool.Name, len(args))

	// 4. 通过 Docker 沙箱执行（阅后即焚，隔离宿主机）
	// 构建沙箱命令：将 cmdPath（可能是 "python3 tools/JSFinder/JSFinder.py"）拆分为 cmd 数组
	actualFullCommand := fullCommand
	sandboxCmd := strings.Fields(cmdPath)
	sandboxCmd = append(sandboxCmd, args...)

	// 工具目录：取 cmdPath 中脚本/二进制所在的目录
	// 对于 "python3 tools/JSFinder/JSFinder.py"，工具目录是 tools/JSFinder
	var sandboxToolDir string
	commandParts := strings.Fields(cmdPath)
	if len(commandParts) > 1 {
		// 复合命令（python3/java + 脚本路径），工具目录是脚本所在目录
		scriptPath := commandParts[1]
		if !filepath.IsAbs(scriptPath) {
			if abs, err := filepath.Abs(scriptPath); err == nil {
				sandboxToolDir = filepath.Dir(abs)
			} else {
				sandboxToolDir, _ = filepath.Abs(filepath.Dir(scriptPath))
			}
		} else {
			sandboxToolDir = filepath.Dir(scriptPath)
		}
		// 沙箱内只需要文件名，工作目录已是 /tool
		sandboxCmd = append([]string{commandParts[0]}, filepath.Base(commandParts[1]))
		sandboxCmd = append(sandboxCmd, commandParts[2:]...)
		sandboxCmd = append(sandboxCmd, args...)
	} else {
		// 普通二进制，工具目录是可执行文件所在目录
		// 容器 WorkingDir=/tool，需用 ./<name> 而非裸文件名，否则 PATH 里找不到
		if abs, err := filepath.Abs(cmdPath); err == nil {
			sandboxToolDir = filepath.Dir(abs)
			sandboxCmd = append([]string{"./" + filepath.Base(abs)}, args...)
		} else {
			sandboxToolDir, _ = filepath.Abs(filepath.Dir(cmdPath))
			sandboxCmd = append([]string{"./" + filepath.Base(cmdPath)}, args...)
		}
	}

	log.Printf("📦 [%s] 沙箱执行: dir=%s args=%d", tool.Name, sandboxToolDir, len(sandboxCmd))

	// 将容器内工具目录路径转换为宿主机路径（Docker bind mount source 必须是宿主机绝对路径）
	hostSandboxToolDir := sandboxToolDir
	containerToolsAbs, _ := filepath.Abs(e.ExternalToolsDir)
	hostToolsDir := e.HostToolsDir
	// HOST_TOOLS_DIR 必须是宿主机绝对路径，不能用 filepath.Abs（那会基于容器 CWD 解析）
	if filepath.IsAbs(hostToolsDir) && hostToolsDir != containerToolsAbs &&
		strings.HasPrefix(sandboxToolDir, containerToolsAbs) {
		hostSandboxToolDir = hostToolsDir + sandboxToolDir[len(containerToolsAbs):]
	}
	log.Printf("📦 [%s] 宿主机工具目录: %s", tool.Name, hostSandboxToolDir)

	debugFastOutput := boolParam(params, "_debug_fast_output")
	outputLimitBytes := 0
	if debugFastOutput {
		outputLimitBytes = externalDebugOutputLimit(params)
	}
	execTimeout := resolveExternalToolTimeout(tool, params, debugFastOutput)

	startTime := time.Now()
	proxyEnv, proxyErr := externalToolProxyEnv()
	if proxyErr != nil {
		return nil, fmt.Errorf("外部工具代理配置无效，已阻止直连: %w", proxyErr)
	}
	if len(proxyEnv) > 0 {
		log.Printf("🌐 [%s] 已注入全局代理池到沙箱环境", tool.Name)
	}

	sandboxResult := sandbox.RunInSandbox(sandbox.ExecuteRequest{
		ToolDir:        hostSandboxToolDir,
		Cmd:            sandboxCmd,
		Env:            proxyEnv,
		ExecutionType:  tool.ToolFileType,
		Timeout:        execTimeout,
		MaxOutputBytes: outputLimitBytes,
	})

	executionTime := time.Since(startTime)
	log.Printf("⏱️ [%s] 沙箱执行耗时: %.2f秒", tool.Name, executionTime.Seconds())

	rawOutput := sandboxResult.Output
	if sandboxResult.Error != "" {
		rawOutput += sandboxResult.Error
	}
	log.Printf("📤 [%s] 输出长度: %d 字节", tool.Name, len(rawOutput))

	// 清理临时文件
	if tempFilesPtr, exists := params["_temp_files"]; exists {
		if tempFiles, ok := tempFilesPtr.(*[]string); ok && tempFiles != nil {
			for _, tmpFile := range *tempFiles {
				if err := os.Remove(tmpFile); err == nil {
					log.Printf("🗑️ 清理临时文件: %s", tmpFile)
				}
			}
		}
	}

	var err error
	if sandboxResult.Error != "" && sandboxResult.ExitCode != 0 {
		err = fmt.Errorf("%s", sandboxResult.Error)
	}

	// 🔥 判断是否为调试模式（-h, --help, -v, --version等参数）
	isDebugMode := false
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "-v" || arg == "--version" {
			isDebugMode = true
			break
		}
	}

	if err != nil {
		// 沙箱超时
		if sandboxResult.ExitCode == -1 {
			log.Printf("⏰ [%s] 沙箱执行超时", tool.Name)
			if debugFastOutput {
				return buildExternalFastDebugResult(
					false,
					fmt.Sprintf("命令执行超时（%s），扫描任务过重或目标无响应", execTimeout),
					rawOutput,
					fullCommand,
					executionTime,
					err.Error(),
					params,
					sandboxResult.OutputTruncated,
				), nil
			}
			return map[string]interface{}{
				"success":        false,
				"message":        fmt.Sprintf("命令执行超时（%s），扫描任务过重或目标无响应", execTimeout),
				"output":         rawOutput,
				"command":        fullCommand,
				"execution_time": executionTime.Seconds(),
				"data": map[string]interface{}{
					"output":  rawOutput,
					"timeout": true,
				},
			}, nil
		}

		// 🔥 如果是调试模式（帮助/版本信息）且有输出，则视为成功
		if isDebugMode && len(rawOutput) > 0 {
			log.Printf("✅ [%s] 调试模式执行成功，忽略退出码", tool.Name)
			// 继续往下执行，不返回错误
		} else {
			log.Printf("❌ [%s] 命令执行失败: %v", tool.Name, err)

			// 🔥 分析错误原因，提供更友好的错误信息
			var friendlyMessage string
			if strings.Contains(rawOutput, "The process cannot access the file because it is being used by another process") {
				friendlyMessage = "输出文件被其他程序占用，请关闭Excel等程序后重试，或使用不同的文件名"
			} else if strings.Contains(rawOutput, "Could not create file") {
				friendlyMessage = "无法创建输出文件，请检查文件权限或更换输出路径"
			} else if strings.Contains(rawOutput, "permission denied") {
				friendlyMessage = "权限不足，请检查文件/目录权限"
			} else {
				friendlyMessage = fmt.Sprintf("工具执行失败: %v", err)
			}

			if debugFastOutput {
				return buildExternalFastDebugResult(
					false,
					friendlyMessage,
					rawOutput,
					actualFullCommand,
					executionTime,
					err.Error(),
					params,
					sandboxResult.OutputTruncated,
				), nil
			}

			return map[string]interface{}{
				"success":        false,
				"message":        friendlyMessage,
				"output":         rawOutput,
				"command":        actualFullCommand,
				"execution_time": executionTime.Seconds(),
				"error_details":  err.Error(),
				"data": map[string]interface{}{
					"output": rawOutput,
					"error":  err.Error(),
				},
			}, nil
		}
	}

	// 🔥 根据输出处理方式决定使用什么内容
	var outputForFrontend string
	var result map[string]interface{}
	var parseErr error

	// 🔥 优先使用 output_file_path 字段，否则检测 -o 参数
	var shouldReadFile bool
	var outputFile string

	if tool.OutputFilePath != "" {
		// 使用新字段 output_file_path
		shouldReadFile = true
		outputFile = tool.OutputFilePath
		log.Printf("📁 [%s] 使用output_file_path字段: %s", tool.Name, outputFile)
	} else if strings.Contains(strings.Join(args, " "), " -o ") {
		// 兼容旧逻辑：从参数中提取
		shouldReadFile = true
		outputFile = e.extractOutputFileName(args)
		log.Printf("📁 [%s] 从参数中提取输出文件: %s", tool.Name, outputFile)
	}

	if shouldReadFile && outputFile != "" {
		log.Printf("📁 [%s] 文件输出模式，沙箱执行后从stdout解析（容器内文件不可读取）", tool.Name)
		// 沙箱容器销毁后文件不可访问，直接使用 rawOutput 作为文件内容
		outputForFrontend = rawOutput

		// 自动检测文件格式
		if config.FileFormat == "" && tool.FileFormat == "" && strings.HasSuffix(strings.ToLower(outputFile), ".csv") {
			config.FileFormat = "csv"
		}
	} else {
		// 命令行输出模式
		log.Printf("📺 [%s] 使用命令行输出模式", tool.Name)
		if isDebugMode {
			outputForFrontend = rawOutput
			log.Printf("✅ [%s] 调试模式，使用原始输出", tool.Name)
		} else {
			// 正常模式下清理输出：移除进度条和回车符干扰
			outputForFrontend = cleanToolOutput(rawOutput)
		}
	}

	if debugFastOutput {
		return buildExternalFastDebugResult(
			true,
			"外部工具执行完成",
			outputForFrontend,
			actualFullCommand,
			executionTime,
			"",
			params,
			sandboxResult.OutputTruncated,
		), nil
	}

	result, parseErr = e.parseToolOutputWithExtraction(tool, config, outputForFrontend)
	if parseErr != nil {
		log.Printf("❌ [%s] 解析输出失败: %v", tool.Name, parseErr)
		return nil, fmt.Errorf("解析工具输出失败: %v", parseErr)
	}

	// 🔥 简化日志：只输出数据统计，不输出完整内容
	dataCount := 0
	switch data := result["data"].(type) {
	case []interface{}:
		dataCount = len(data)
	case map[string]interface{}:
		if dataArray, ok := data["data"].([]interface{}); ok {
			dataCount = len(dataArray)
		} else if items, ok := data["items"].([]interface{}); ok {
			dataCount = len(items)
		} else if countVal, ok := data["count"].(int); ok {
			dataCount = countVal
		}
	}
	log.Printf("✅ [%s] 解析成功，数据项数量: %d", tool.Name, dataCount)

	// 🔥 修复：如果有提取的数据，output字段也返回提取后的内容
	finalOutput := outputForFrontend
	if result != nil {
		// 如果有提取的data数组，将其转换为文本输出
		if dataArray, ok := result["data"].([]interface{}); ok && len(dataArray) > 0 {
			extractedLines := make([]string, 0, len(dataArray))
			for _, item := range dataArray {
				if itemMap, ok := item.(map[string]interface{}); ok {
					if value, ok := itemMap["value"].(string); ok && value != "" {
						extractedLines = append(extractedLines, value)
					}
				}
			}
			if len(extractedLines) > 0 {
				finalOutput = strings.Join(extractedLines, "\n")
				log.Printf("✅ [%s] 使用提取后的数据作为output（共%d行）", tool.Name, len(extractedLines))
			}
		}
	}

	return map[string]interface{}{
		"success": true,
		"message": "外部工具执行成功",
		"output":  finalOutput,       // 🔥 修复：返回提取后的内容
		"command": actualFullCommand, // 完整执行命令
		"data":    result,            // 解析后的结构化数据
	}, nil
}

// extractOutputFileName 从命令参数中提取输出文件名
func (e *UnifiedToolExecutor) extractOutputFileName(args []string) string {
	for i, arg := range args {
		// 查找 -o 或 --output 参数
		if (arg == "-o" || arg == "--output") && i+1 < len(args) {
			return args[i+1]
		}
		// 查找 -o=filename 或 --output=filename 格式
		if strings.HasPrefix(arg, "-o=") {
			return strings.TrimPrefix(arg, "-o=")
		}
		if strings.HasPrefix(arg, "--output=") {
			return strings.TrimPrefix(arg, "--output=")
		}
	}
	return ""
}

// executeWrapperTool 执行包装器工具（轻量Go包装外部工具）
func (e *UnifiedToolExecutor) executeWrapperTool(tool *models.Tool, params map[string]interface{}) (map[string]interface{}, error) {
	log.Printf("📦 执行包装器工具: %s", tool.Name)

	// 包装器工具结合了内部逻辑和外部调用
	// 例如：参数验证 + 外部工具调用 + 输出标准化

	// 1. 参数预处理（内部逻辑）
	processedParams, err := e.preprocessParams(tool, params)
	if err != nil {
		return nil, fmt.Errorf("参数预处理失败: %v", err)
	}

	// 2. 调用外部工具
	result, err := e.ExecuteExternalTool(tool, processedParams)
	if err != nil {
		return nil, err
	}

	// 3. 输出后处理（内部逻辑）
	finalResult, err := e.postprocessResult(tool, result)
	if err != nil {
		return nil, fmt.Errorf("输出后处理失败: %v", err)
	}

	return finalResult, nil
}

// ExternalToolConfig 外部工具配置
type ExternalToolConfig struct {
	// 参数映射：内部参数名 -> 外部工具参数格式
	ParamMapping map[string]string `json:"param_mapping"`
	// 输出解析规则
	OutputParser OutputParserConfig `json:"output_parser"`
	// 默认参数
	DefaultArgs []string `json:"default_args"`
	// 🔥 CSV列提取配置（调试模式使用）
	FileFormat    string `json:"file_format"`
	ExtractColumn string `json:"extract_column"`
}

// OutputParserConfig 输出解析配置
type OutputParserConfig struct {
	Type   string            `json:"type"`   // "json", "line", "regex"
	Rules  map[string]string `json:"rules"`  // 解析规则
	Fields []string          `json:"fields"` // 需要提取的字段
}

// buildCommandArgs 根据配置构造命令参数
func (e *UnifiedToolExecutor) buildCommandArgs(config ExternalToolConfig, params map[string]interface{}) ([]string, error) {
	args := make([]string, 0)

	// 添加默认参数
	args = append(args, config.DefaultArgs...)

	// 🔥 用于存储需要清理的临时文件路径
	tempFiles := make([]string, 0)

	// 将临时文件列表存储到params中，供后续清理
	if _, exists := params["_temp_files"]; !exists {
		params["_temp_files"] = &tempFiles
	}

	// 根据映射添加用户参数
	for internalParam, externalFormat := range config.ParamMapping {
		if value, exists := params[internalParam]; exists {
			var formattedArg string

			// 🔥 检查是否需要使用临时文件（批量数据处理）
			if strings.Contains(externalFormat, "{input_file}") {
				// 需要创建临时文件，传递参数名作为数据类型（如 "domains", "urls" 等）和会话ID
				sessionID, _ := params["_session_id"].(string)
				tempFilePath, err := e.createTempInputFile(value, internalParam, sessionID)
				if err != nil {
					return nil, fmt.Errorf("创建临时文件失败: %v", err)
				}

				// 记录临时文件用于后续清理
				tempFiles = append(tempFiles, tempFilePath)
				params["_temp_files"] = &tempFiles

				// 替换占位符为临时文件路径
				formattedArg = strings.ReplaceAll(externalFormat, "{input_file}", tempFilePath)
				log.Printf("🗂️ 创建临时输入文件: %s (%d行数据)", tempFilePath, countLines(value))
			} else if strings.Contains(externalFormat, "{value}") {
				// 🔥 处理批量数据：如果value是数组或多行字符串，转换为单个字符串
				valueStr := formatBatchValue(value)
				formattedArg = strings.ReplaceAll(externalFormat, "{value}", valueStr)
			} else {
				// 直接使用格式字符串（没有占位符）
				formattedArg = externalFormat
			}

			// 分割参数
			if strings.Contains(formattedArg, " ") {
				parts := strings.Fields(formattedArg) // 使用Fields自动处理多余空格
				args = append(args, parts...)
			} else {
				args = append(args, formattedArg)
			}
		}
	}

	return args, nil
}

// inferDataType 从数据内容推断实际的数据类型
func (e *UnifiedToolExecutor) inferDataType(data interface{}) string {
	// 尝试获取第一个数据项
	var sampleValue string

	switch v := data.(type) {
	case string:
		sampleValue = v
	case []interface{}:
		if len(v) > 0 {
			sampleValue = fmt.Sprintf("%v", v[0])
		}
	case []string:
		if len(v) > 0 {
			sampleValue = v[0]
		}
	}

	if sampleValue == "" {
		log.Printf("⚠️ 无法推断数据类型：数据为空")
		return ""
	}

	// 简单的类型推断逻辑
	sampleValue = strings.TrimSpace(sampleValue)

	// 检查是否为IP地址
	if net.ParseIP(sampleValue) != nil {
		log.Printf("🎯 推断数据类型: IP (样本: %s)", sampleValue)
		return "ip"
	}

	// 检查是否为URL
	if strings.HasPrefix(sampleValue, "http://") || strings.HasPrefix(sampleValue, "https://") {
		log.Printf("🎯 推断数据类型: URL (样本: %s)", sampleValue)
		return "url"
	}

	// 检查是否为域名（包含点且不是IP）
	if strings.Contains(sampleValue, ".") && !strings.Contains(sampleValue, "/") {
		log.Printf("🎯 推断数据类型: Domain (样本: %s)", sampleValue)
		return "domain"
	}

	// 无法推断，返回空字符串
	log.Printf("⚠️ 无法推断数据类型 (样本: %s)", sampleValue)
	return ""
}

// createTempInputFile 创建临时输入文件（用于批量数据）
// data: 要写入的数据
// dataType: 数据类型（如 "domain", "ip", "url" 等）
// sessionID: 会话ID（用于创建独立目录，可选）
func (e *UnifiedToolExecutor) createTempInputFile(data interface{}, dataType string, sessionID ...string) (string, error) {
	// 🔥 确定临时文件目录
	var tempDir string

	if len(sessionID) > 0 && sessionID[0] != "" {
		// 如果提供了sessionID，在系统临时目录下创建专属子目录
		baseDir := os.TempDir()
		tempDir = filepath.Join(baseDir, "yulian_sessions", sessionID[0])

		// 创建目录（如果不存在）
		if err := os.MkdirAll(tempDir, 0755); err != nil {
			log.Printf("⚠️ 创建会话目录失败: %v, 使用系统临时目录", err)
			tempDir = "" // 回退到系统临时目录
		} else {
			log.Printf("📁 为会话创建专属临时目录: %s", tempDir)
		}
	}

	// 根据数据类型生成文件名
	var fileName string
	if dataType != "" {
		// 清理数据类型名称，只保留字母数字和下划线
		cleanType := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
				return r
			}
			return '_'
		}, dataType)
		fileName = fmt.Sprintf("%s.txt", cleanType)
	} else {
		fileName = "input.txt"
	}

	// 完整文件路径
	var filePath string
	if tempDir != "" {
		filePath = filepath.Join(tempDir, fileName)
	} else {
		// 如果没有专属目录，使用系统临时目录并添加随机后缀
		tempFile, err := os.CreateTemp("", fileName+"_*")
		if err != nil {
			return "", err
		}
		filePath = tempFile.Name()
		tempFile.Close() // 关闭后重新打开写入
	}

	log.Printf("📝 创建临时文件: %s (数据类型: %s)", filePath, dataType)

	// 创建并写入文件
	file, err := os.Create(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// 将数据写入临时文件（每行一个）
	writer := bufio.NewWriter(file)

	switch v := data.(type) {
	case []interface{}:
		// 数组类型：每个元素一行
		for _, item := range v {
			if itemStr := fmt.Sprintf("%v", item); itemStr != "" {
				writer.WriteString(strings.TrimSpace(itemStr) + "\n")
			}
		}
	case string:
		// 字符串类型：可能是多行文本，按行分割
		lines := strings.Split(v, "\n")
		for _, line := range lines {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				writer.WriteString(trimmed + "\n")
			}
		}
	default:
		// 其他类型：转换为字符串后写入
		writer.WriteString(fmt.Sprintf("%v\n", v))
	}

	writer.Flush()

	return filePath, nil
}

// formatBatchValue 格式化批量数据为单个字符串值
func formatBatchValue(value interface{}) string {
	switch v := value.(type) {
	case []interface{}:
		// 数组：用逗号连接（适用于 -t url1,url2,url3 这种格式）
		items := make([]string, 0, len(v))
		for _, item := range v {
			if str := strings.TrimSpace(fmt.Sprintf("%v", item)); str != "" {
				items = append(items, str)
			}
		}
		return strings.Join(items, ",")
	case string:
		// 字符串：去除多余空白
		return strings.TrimSpace(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// countLines 统计数据行数（用于日志）
func countLines(data interface{}) int {
	switch v := data.(type) {
	case []interface{}:
		return len(v)
	case string:
		return len(strings.Split(strings.TrimSpace(v), "\n"))
	default:
		return 1
	}
}

// parseToolOutput 解析工具输出
func (e *UnifiedToolExecutor) parseToolOutput(config ExternalToolConfig, output string) (map[string]interface{}, error) {
	switch config.OutputParser.Type {
	case "json":
		var result map[string]interface{}
		if err := json.Unmarshal([]byte(output), &result); err != nil {
			return nil, err
		}
		return result, nil

	case "jsonl":
		// 🔥 JSONL格式支持（Nuclei等工具）
		lines := strings.Split(strings.TrimSpace(output), "\n")
		results := make([]interface{}, 0)

		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}

			// 尝试解析为JSON
			var jsonObj map[string]interface{}
			if err := json.Unmarshal([]byte(line), &jsonObj); err == nil {
				results = append(results, jsonObj)
			} else {
				// 如果不是JSON，作为普通文本保留
				results = append(results, map[string]interface{}{
					"type":    "info",
					"message": line,
				})
			}
		}

		return map[string]interface{}{
			"output": output,
			"data":   results,
			"count":  len(results),
		}, nil

	case "line":
		lines := strings.Split(strings.TrimSpace(output), "\n")
		results := make([]interface{}, 0)
		for _, line := range lines {
			if strings.TrimSpace(line) != "" {
				results = append(results, map[string]interface{}{
					"value": strings.TrimSpace(line),
				})
			}
		}
		return map[string]interface{}{
			"output": output,
			"data":   results,
		}, nil

	default:
		// 默认返回原始输出
		return map[string]interface{}{
			"output": output,
			"data":   []interface{}{map[string]interface{}{"value": output}},
		}, nil
	}
}

// parseToolOutputWithExtraction 解析工具输出并支持CSV/XLSX列提取
func (e *UnifiedToolExecutor) parseToolOutputWithExtraction(tool *models.Tool, config ExternalToolConfig, output string) (map[string]interface{}, error) {
	// 🔥 优先从config中读取file_format和extract_column（调试模式传递）
	fileFormat := tool.FileFormat
	extractColumn := tool.ExtractColumn

	// 🔥 如果config中有这些字段，优先使用（支持调试模式）
	if config.FileFormat != "" {
		fileFormat = config.FileFormat
		log.Printf("🔧 [%s] 使用前端传递的FileFormat: '%s'", tool.Name, fileFormat)
	}
	if config.ExtractColumn != "" {
		extractColumn = config.ExtractColumn
		log.Printf("🔧 [%s] 使用前端传递的ExtractColumn: '%s'", tool.Name, extractColumn)
	}

	// 🔥 自动检测CSV格式：当未配置文件格式时，根据输出内容判断
	if fileFormat == "" {
		sample := strings.TrimSpace(output)
		lines := strings.Split(sample, "\n")
		if len(lines) > 0 {
			maxCheck := len(lines)
			if maxCheck > 5 {
				maxCheck = 5 // 取前几行做简单检测，避免大文件开销
			}
			commaLines := 0
			for i := 0; i < maxCheck; i++ {
				// 统计逗号数量来判断是否像CSV
				if strings.Count(lines[i], ",") >= 1 {
					commaLines++
				}
			}
			// 至少两行含逗号，认为是CSV
			if commaLines >= 2 {
				fileFormat = "csv"
				log.Printf("🎯 [%s] 自动检测到CSV输出，启用CSV解析（未配置FileFormat）", tool.Name)
			}
		}
	}

	// 🔥 根据文件格式选择解析器
	switch strings.ToLower(fileFormat) {
	case "csv":
		if extractColumn != "" {
			log.Printf("📊 [%s] CSV文件格式，提取列: %s", tool.Name, extractColumn)
			return e.parseCSVWithColumnExtraction(output, extractColumn)
		}
		log.Printf("📊 [%s] CSV文件格式，返回所有数据", tool.Name)
		return e.parseCSVWithColumnExtraction(output, "1") // 默认第一列

	case "xlsx", "xls":
		log.Printf("📊 [%s] Excel文件格式暂不支持直接解析，请先转换为CSV", tool.Name)
		return map[string]interface{}{
			"output":  output,
			"data":    []interface{}{},
			"message": "Excel文件格式暂不支持，请使用CSV格式或在工具中添加CSV导出功能",
		}, nil

	default:
		// 其他格式使用原有逻辑
		log.Printf("📺 [%s] 使用默认解析器 (FileFormat='%s')", tool.Name, fileFormat)
		return e.parseToolOutput(config, output)
	}
}

// parseCSVWithColumnExtraction 解析CSV并提取指定列
func (e *UnifiedToolExecutor) parseCSVWithColumnExtraction(output string, extractColumn string) (map[string]interface{}, error) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 {
		return map[string]interface{}{
			"output": output,
			"data":   []interface{}{},
		}, nil
	}

	results := make([]interface{}, 0)
	columnIndex := -1
	hasHeader := false

	// 🔥 检测第一行是否为表头（包含列名而不是数据）
	if len(lines) > 0 {
		firstLine := strings.TrimSpace(lines[0])
		headers := strings.Split(firstLine, ",")

		// 🔥 判断是否有表头：如果第一行包含常见的列名关键词，则认为是表头
		headerKeywords := []string{"url", "status", "code", "title", "server", "length", "name", "ip", "port", "domain"}
		for _, header := range headers {
			headerLower := strings.ToLower(strings.TrimSpace(header))
			for _, keyword := range headerKeywords {
				if strings.Contains(headerLower, keyword) {
					hasHeader = true
					log.Printf("✅ 检测到CSV表头: %s", firstLine)
					break
				}
			}
			if hasHeader {
				break
			}
		}

		// 🔥 只支持数字列号提取（1表示第1列，2表示第2列...）
		if extractColumn != "" {
			var idx int
			if _, err := fmt.Sscanf(extractColumn, "%d", &idx); err == nil {
				if idx > 0 && idx <= len(headers) {
					columnIndex = idx - 1 // 转换为0-based索引
					log.Printf("✅ 使用列号: %d，对应索引: %d", idx, columnIndex)
				} else {
					log.Printf("⚠️ 列号 %d 超出范围（有效范围: 1-%d）", idx, len(headers))
				}
			} else {
				log.Printf("⚠️ 提取列参数 '%s' 不是有效的数字，请输入列号（如：1, 2, 3...）", extractColumn)
			}
		}
	}

	// 如果没找到列，默认使用第一列
	if columnIndex < 0 {
		columnIndex = 0
		log.Printf("⚠️ 未找到指定列 '%s'，使用第一列", extractColumn)
	}

	// 🔥 提取数据（如果有表头则跳过第一行，否则从第一行开始）
	startIndex := 0
	if hasHeader {
		startIndex = 1
	}

	extractedCount := 0
	skippedCount := 0

	for i := startIndex; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			skippedCount++
			continue
		}

		cols := strings.Split(line, ",")
		if columnIndex < len(cols) {
			value := strings.TrimSpace(cols[columnIndex])
			if value != "" {
				results = append(results, map[string]interface{}{
					"value": value,
				})
				extractedCount++
			} else {
				skippedCount++
			}
		} else {
			skippedCount++
		}
	}

	log.Printf("✅ CSV列提取完成: 提取了 %d 行数据，跳过了 %d 行", extractedCount, skippedCount)

	return map[string]interface{}{
		"output": output,
		"data":   results,
		"count":  len(results),
	}, nil
}

// preprocessParams 参数预处理
func (e *UnifiedToolExecutor) preprocessParams(tool *models.Tool, params map[string]interface{}) (map[string]interface{}, error) {
	// 这里可以添加参数验证、格式转换等逻辑
	processed := make(map[string]interface{})
	for k, v := range params {
		processed[k] = v
	}
	return processed, nil
}

// postprocessResult 输出后处理
func (e *UnifiedToolExecutor) postprocessResult(tool *models.Tool, result map[string]interface{}) (map[string]interface{}, error) {
	// 这里可以添加输出格式标准化、数据清洗等逻辑
	return result, nil
}

// findExecutableInDir 在指定目录下查找可执行文件
func (e *UnifiedToolExecutor) findExecutableInDir(dirPath string, toolName string) string {
	// 常见的可执行文件扩展名（Windows和Linux）
	extensions := []string{"", ".exe", ".bat", ".cmd", ".sh", ".py", ".jar"}

	// 首先尝试与工具名相同的文件
	for _, ext := range extensions {
		candidate := filepath.Join(dirPath, toolName+ext)
		if _, err := os.Stat(candidate); err == nil {
			log.Printf("✅ 找到可执行文件: %s", candidate)
			return candidate
		}
	}

	// 如果没找到，尝试常见的可执行文件名
	commonNames := []string{"main", "run", "start", "execute", filepath.Base(dirPath)}
	for _, name := range commonNames {
		for _, ext := range extensions {
			candidate := filepath.Join(dirPath, name+ext)
			if _, err := os.Stat(candidate); err == nil {
				log.Printf("✅ 找到可执行文件: %s", candidate)
				return candidate
			}
		}
	}

	// 最后，查找目录中第一个可执行文件
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		log.Printf("❌ 读取目录失败 %s: %v", dirPath, err)
		return ""
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		ext := filepath.Ext(name)

		// 检查是否是可执行文件
		for _, execExt := range extensions[1:] { // 跳过空扩展名
			if ext == execExt {
				fullPath := filepath.Join(dirPath, name)
				log.Printf("✅ 找到可执行文件: %s", fullPath)
				return fullPath
			}
		}

		// Unix系统：检查文件权限（无扩展名的可执行文件）
		if ext == "" {
			fullPath := filepath.Join(dirPath, name)
			if info, err := os.Stat(fullPath); err == nil {
				if info.Mode()&0111 != 0 { // 有执行权限
					log.Printf("✅ 找到可执行文件（Unix）: %s", fullPath)
					return fullPath
				}
			}
		}
	}

	log.Printf("❌ 在目录 %s 中未找到可执行文件", dirPath)
	return ""
}

// truncateString 截断字符串
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// cleanToolOutput 清理工具输出，移除进度条和 ANSI 颜色代码
func cleanToolOutput(output string) string {
	lines := strings.Split(output, "\n")
	var cleanedLines []string

	for _, line := range lines {
		// 跳过包含回车符的行（进度条）
		if strings.Contains(line, "\r") {
			// 如果包含\r，只保留最后一部分
			parts := strings.Split(line, "\r")
			lastPart := parts[len(parts)-1]
			// 移除 ANSI 代码
			cleanedLine := removeANSIEscapeCodes(lastPart)
			if strings.TrimSpace(cleanedLine) != "" && !isProgressLine(cleanedLine) {
				cleanedLines = append(cleanedLines, cleanedLine)
			}
			continue
		}

		// 🔥 移除 ANSI 颜色代码（Windows CMD 不支持）
		cleanedLine := removeANSIEscapeCodes(line)

		// 跳过空行和进度条行
		if strings.TrimSpace(cleanedLine) == "" || isProgressLine(cleanedLine) {
			continue
		}

		cleanedLines = append(cleanedLines, cleanedLine)
	}

	return strings.Join(cleanedLines, "\n")
}

// removeANSIEscapeCodes 移除 ANSI 转义序列（颜色代码等）
func removeANSIEscapeCodes(str string) string {
	// ANSI 转义序列的正则模式
	// \x1b 是 ESC 字符，后面跟着 [ 和控制代码
	// 常见格式：\x1b[...m (颜色), \x1b[K (清除行), \x1b[...H (光标移动) 等

	result := str

	// 🔥 移除标准 ANSI CSI 序列：ESC [ ... 字母
	result = ansiCSIPattern.ReplaceAllString(result, "")

	// 🔥 移除不带 ESC 的方括号颜色代码（某些工具输出格式）
	// 例如：[96m, [0m, [92m 等
	result = bracketColorCodePattern.ReplaceAllString(result, "")

	// 移除其他 ESC 序列
	result = ansiEscPattern.ReplaceAllString(result, "")

	return result
}

// isProgressLine 判断是否是进度条行
func isProgressLine(line string) bool {
	// 匹配常见的进度条格式
	progressPatterns := []string{
		"端口扫描",
		"%",
		"[===",
		"[---",
		"Processing",
		"Scanning",
	}

	for _, pattern := range progressPatterns {
		if strings.Contains(line, pattern) {
			// 但如果包含端口信息（IP:PORT），则不是进度条
			if strings.Contains(line, "open") || strings.Contains(line, "closed") {
				return false
			}
			return true
		}
	}

	return false
}

// executeNucleiViaAsyncTask 通过异步任务执行Nuclei扫描
func (e *UnifiedToolExecutor) executeNucleiViaAsyncTask(tool *models.Tool, params map[string]interface{}) (map[string]interface{}, error) {
	log.Printf("🎯 Nuclei工具使用异步任务模式")

	// 检查POCTaskManager是否已初始化
	if e.POCTaskManager == nil {
		return nil, fmt.Errorf("POC任务管理器未初始化")
	}

	// 1. 提取目标URL（🔥 支持批量：保留所有URL，用换行符分隔）
	var target string
	if targetParam, ok := params["target"].(string); ok && targetParam != "" {
		target = targetParam
	} else if urlParam, ok := params["url"].(string); ok && urlParam != "" {
		target = urlParam
	} else if inputParam, ok := params["input"].(string); ok && inputParam != "" {
		// 🔥 批量模式：保留所有URL（SDK会自动处理换行符分隔的多个目标）
		target = strings.TrimSpace(inputParam)
	}

	if target == "" {
		return nil, fmt.Errorf("Nuclei扫描需要提供目标URL")
	}

	// 统计目标数量
	targetLines := strings.Split(target, "\n")
	var validTargets []string
	for _, line := range targetLines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			validTargets = append(validTargets, trimmed)
		}
	}
	log.Printf("🎯 Nuclei扫描目标: %d个", len(validTargets))

	// 🔥 重新组合有效目标（去除空行）
	target = strings.Join(validTargets, "\n")

	// 2. 提取POC IDs（如果有指纹结果）
	var pocIDs []uint
	scanMode := "fingerprint" // 默认指纹模式
	if mode, ok := params["scan_mode"].(string); ok {
		scanMode = mode
	}

	if scanMode == "poc_only" {
		// 从指纹结果提取POC
		if fpParam, ok := params["fingerprints"].([]interface{}); ok && len(fpParam) > 0 {
			productSet := make(map[string]bool)
			for _, fpItem := range fpParam {
				if fpMap, ok := fpItem.(map[string]interface{}); ok {
					if product, ok := fpMap["product"].(string); ok && product != "" {
						productSet[strings.ToLower(product)] = true
					} else if name, ok := fpMap["name"].(string); ok && name != "" {
						productSet[strings.ToLower(name)] = true
					}
				}
			}

			// 查询相关POC
			for product := range productSet {
				var pocs []models.PocYaml
				e.DB.Where("LOWER(product) = ? OR LOWER(tags) LIKE ?",
					product,
					fmt.Sprintf("%%%s%%", product)).
					Select("id").
					Find(&pocs)

				for _, poc := range pocs {
					pocIDs = append(pocIDs, poc.ID)
				}
			}

			// 去重
			pocIDSet := make(map[uint]bool)
			uniquePOCIDs := []uint{}
			for _, id := range pocIDs {
				if !pocIDSet[id] {
					pocIDSet[id] = true
					uniquePOCIDs = append(uniquePOCIDs, id)
				}
			}
			pocIDs = uniquePOCIDs
			log.Printf("🎯 从指纹结果匹配到 %d 个POC", len(pocIDs))
		}
	}

	// 如果没有POC，返回提示
	if len(pocIDs) == 0 {
		log.Printf("⚠️ 未匹配到POC，使用全量扫描模式")
		// 可以选择返回错误或者使用全量扫描
		// 这里我们返回一个友好的提示
		return map[string]interface{}{
			"success": false,
			"message": "未匹配到相关POC模板",
			"output":  "提示：未找到与指纹匹配的POC模板",
			"data": map[string]interface{}{
				"target":    target,
				"poc_count": 0,
				"scan_mode": scanMode,
			},
		}, nil
	}

	// 3. 创建POC扫描任务
	pocIDsJSON, _ := json.Marshal(pocIDs)
	task := &models.POCScanTask{
		TaskName:       fmt.Sprintf("攻击链扫描 - %s", target),
		Target:         target,
		POCIDs:         string(pocIDsJSON),
		POCCount:       len(pocIDs),
		SeverityFilter: "",
		NucleiToolName: "nuclei",
		UserID:         1, // TODO: 从上下文获取用户ID
	}

	// 4. 提交异步任务
	if err := e.POCTaskManager.SubmitTask(task); err != nil {
		return nil, fmt.Errorf("提交POC扫描任务失败: %v", err)
	}

	log.Printf("✅ Nuclei任务已提交 - TaskID: %d, POCs: %d", task.ID, len(pocIDs))

	// 5. 轮询任务状态，直到完成
	return e.pollTaskResult(task.ID, target)
}

// pollTaskResult 轮询任务结果
func (e *UnifiedToolExecutor) pollTaskResult(taskID uint, target string) (map[string]interface{}, error) {
	log.Printf("🔄 开始轮询任务 %d 的执行结果...", taskID)

	maxWaitTime := 5 * time.Minute  // 最多等待5分钟
	pollInterval := 2 * time.Second // 每2秒轮询一次
	startTime := time.Now()

	for {
		// 检查超时
		if time.Since(startTime) > maxWaitTime {
			return map[string]interface{}{
				"success": false,
				"message": "任务执行超时",
				"output":  fmt.Sprintf("任务 %d 执行超时（超过5分钟）", taskID),
				"data": map[string]interface{}{
					"task_id": taskID,
					"target":  target,
					"status":  "timeout",
				},
			}, nil
		}

		// 查询任务状态
		var task models.POCScanTask
		if err := e.DB.First(&task, taskID).Error; err != nil {
			return nil, fmt.Errorf("查询任务失败: %v", err)
		}

		log.Printf("📊 任务[%d] 状态: %s, 进度: %.1f%%", taskID, task.Status, float64(task.Progress))

		// 检查任务是否完成
		if task.Status == "completed" {
			// 🔥 修正：从 ParsedResults 中正确解析漏洞数据
			// ParsedResults 的结构是: {"vulnerabilities": [...], "full_result": {...}}
			var parsedResults []map[string]interface{}
			if task.ParsedResults != "" {
				// 先解析完整结构
				var fullResult map[string]interface{}
				if err := json.Unmarshal([]byte(task.ParsedResults), &fullResult); err != nil {
					log.Printf("⚠️ 解析任务完整结果失败: %v", err)
				} else {
					// 🔥 从 vulnerabilities 字段提取漏洞列表
					if vulns, ok := fullResult["vulnerabilities"].([]interface{}); ok {
						for _, item := range vulns {
							if vuln, ok := item.(map[string]interface{}); ok {
								parsedResults = append(parsedResults, vuln)
							}
						}
						log.Printf("✅ 从vulnerabilities字段提取到 %d 个漏洞", len(parsedResults))
					}

					// 🔥 如果没有提取到，尝试从 full_result.data.data 中提取
					if len(parsedResults) == 0 {
						if fullResultData, ok := fullResult["full_result"].(map[string]interface{}); ok {
							if dataObj, ok := fullResultData["data"].(map[string]interface{}); ok {
								if dataArray, ok := dataObj["data"].([]interface{}); ok {
									for _, item := range dataArray {
										if vuln, ok := item.(map[string]interface{}); ok {
											parsedResults = append(parsedResults, vuln)
										}
									}
									log.Printf("✅ 从full_result.data.data中提取到 %d 个漏洞", len(parsedResults))
								}
							}
						}
					}
				}
			}

			log.Printf("✅ 任务完成，发现 %d 个漏洞", len(parsedResults))

			// 构建输出数据
			outputData := make([]interface{}, 0, len(parsedResults))
			var outputLines []string

			for _, result := range parsedResults {
				// 提取字段
				templateID, _ := result["template_id"].(string)
				if templateID == "" {
					templateID, _ = result["template-id"].(string) // 尝试带横线的格式
				}
				matcherName, _ := result["matcher_name"].(string)
				if matcherName == "" {
					matcherName, _ = result["matcher-name"].(string)
				}
				host, _ := result["host"].(string)

				var templateName, severity string
				if info, ok := result["info"].(map[string]interface{}); ok {
					templateName, _ = info["name"].(string)
					severity, _ = info["severity"].(string)
				}
				// 如果info不存在，尝试直接从result中获取
				if templateName == "" {
					templateName, _ = result["name"].(string)
				}
				if severity == "" {
					severity, _ = result["severity"].(string)
				}

				vulnData := map[string]interface{}{
					"type":          "vulnerability_result",
					"template_id":   templateID,
					"name":          templateName,
					"severity":      severity,
					"url":           host,
					"matcher_name":  matcherName,
					"vulnerability": templateName,
				}

				// 添加提取的结果
				if extracted, ok := result["extracted"]; ok {
					vulnData["extracted"] = extracted
				} else if extracted, ok := result["extracted-results"]; ok {
					vulnData["extracted"] = extracted
				}

				// 添加元数据
				if metadata, ok := result["metadata"]; ok {
					vulnData["metadata"] = metadata
				}

				outputData = append(outputData, vulnData)

				// 构建文本输出
				outputLines = append(outputLines, fmt.Sprintf("[%s] %s - %s",
					strings.ToUpper(severity),
					templateID,
					templateName))
			}

			outputText := strings.Join(outputLines, "\n")
			if len(outputLines) == 0 {
				outputText = fmt.Sprintf("扫描完成，未发现漏洞 (目标: %s)", target)
			}

			return map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("扫描完成，发现 %d 个漏洞", len(parsedResults)),
				"output":  outputText,
				"data":    outputData,
			}, nil

		} else if task.Status == "failed" {
			return map[string]interface{}{
				"success": false,
				"message": "任务执行失败",
				"output":  fmt.Sprintf("任务失败: %s", task.ErrorMessage),
				"data": map[string]interface{}{
					"task_id": taskID,
					"target":  target,
					"error":   task.ErrorMessage,
				},
			}, nil
		}

		// 任务还在执行中，等待后继续轮询
		time.Sleep(pollInterval)
	}
}

// autoInstallPythonDependencies 自动检测并安装 Python 依赖
func (e *UnifiedToolExecutor) autoInstallPythonDependencies(toolDir, toolName string) error {
	// 检查是否存在 requirements.txt
	requirementsPath := filepath.Join(toolDir, "requirements.txt")
	if _, err := os.Stat(requirementsPath); os.IsNotExist(err) {
		log.Printf("📦 [%s] 未找到 requirements.txt，跳过依赖安装", toolName)
		return nil
	}

	// 检查是否已经安装过（使用标记文件）
	installedMarker := filepath.Join(toolDir, ".dependencies_installed")
	if _, err := os.Stat(installedMarker); err == nil {
		log.Printf("✅ [%s] 依赖已安装（跳过）", toolName)
		return nil
	}

	log.Printf("📦 [%s] 检测到 requirements.txt，开始安装依赖...", toolName)

	// 执行 pip install
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "pip3", "install", "-r", requirementsPath, "--break-system-packages")
	commandEnv, proxyErr := managedCommandEnvironmentForTraffic(os.Environ(), utils.ProxyClassThirdPartyAPI)
	if proxyErr != nil {
		return fmt.Errorf("pip依赖安装代理配置无效，已阻止直连: %w", proxyErr)
	}
	cmd.Env = commandEnv
	output, err := cmd.CombinedOutput()

	if err != nil {
		log.Printf("❌ [%s] 依赖安装失败: %v\n输出: %s", toolName, err, string(output))
		return fmt.Errorf("pip install 失败: %v", err)
	}

	// 创建标记文件
	if err := os.WriteFile(installedMarker, []byte(time.Now().String()), 0644); err != nil {
		log.Printf("⚠️ [%s] 创建安装标记失败: %v", toolName, err)
	}

	log.Printf("✅ [%s] 依赖安装成功", toolName)
	return nil
}
