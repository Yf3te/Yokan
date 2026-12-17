package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"io"
	"yokantest2/internal/models"
	"yokantest2/internal/sandbox"
	"yokantest2/internal/utils"
)

// ToolExecutionHandler 工具执行处理器
type ToolExecutionHandler struct {
	DB              *gorm.DB
	UnifiedExecutor *UnifiedToolExecutor // 统一工具执行器
}

const maxRemoteToolDownloadBytes int64 = 200 << 20

// ExecuteRequest 工具执行请求
type ExecuteRequest struct {
	ToolName   string                 `json:"tool_name" binding:"required"`
	Parameters map[string]interface{} `json:"parameters"`
}

// ExecuteResponse 工具执行响应
type ExecuteResponse struct {
	Success    bool   `json:"success"`
	Message    string `json:"message"`
	Output     string `json:"output"` // 纯文本输出
	ErrorMsg   string `json:"error,omitempty"`
	Duration   int64  `json:"duration"` // 执行时间(毫秒)
	ExitCode   int    `json:"exit_code"`
	StatusCode int    `json:"status_code,omitempty"` // HTTP状态码(适用于HTTP请求类工具)
	Command    string `json:"command"`               // 实际执行的命令
}

// 注意：使用 models.Tool 而不是重复定义

// ExecuteTool 执行工具
func (h *ToolExecutionHandler) ExecuteTool(c *gin.Context) {
	var req ExecuteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, ExecuteResponse{
			Success:  false,
			Message:  "请求参数错误",
			ErrorMsg: err.Error(),
		})
		return
	}

	// 查找工具
	var tool models.Tool
	if err := h.DB.Where("name = ? AND enabled = ?", req.ToolName, true).First(&tool).Error; err != nil {
		c.JSON(http.StatusNotFound, ExecuteResponse{
			Success:  false,
			Message:  fmt.Sprintf("未找到工具: %s", req.ToolName),
			ErrorMsg: err.Error(),
		})
		return
	}

	// 🔧 使用参数简化处理，并注入工具配置
	processedParams := SimplifyToolParameters(tool, req.Parameters)

	// 保留攻击链/运行时透传的内部参数，避免在参数简化阶段丢失
	for key, value := range req.Parameters {
		if strings.HasPrefix(key, "_") {
			processedParams[key] = value
		}
	}

	// 🔧 注入工具管理中的配置（如果用户没有指定）
	// 超时时间：所有工具都需要
	if _, exists := processedParams["timeout"]; !exists && tool.Timeout > 0 {
		processedParams["timeout"] = tool.Timeout
	}

	// 并发数：仅内部工具需要，外部工具有自己的并发控制
	if tool.ExecutionType == "internal_api" || tool.ExecutionType == "internal" {
		if _, exists := processedParams["concurrent"]; !exists && tool.Concurrency > 0 {
			processedParams["concurrent"] = tool.Concurrency
		}
	}

	// 🌐 优先使用统一工具执行器（支持混合架构）
	if h.UnifiedExecutor != nil {
		result, err := h.UnifiedExecutor.ExecuteTool(req.ToolName, processedParams)
		if err == nil {
			// 统一执行器成功，直接返回结果
			c.JSON(http.StatusOK, result)
			return
		}
		// 如果统一执行器失败，回退到原有逻辑
		fmt.Printf("⚠️ 统一执行器失败，回退到原有逻辑: %v\n", err)
	}

	// 执行工具 - 特殊处理搜索引擎工具（基于名称判断）
	if strings.Contains(tool.Name, "FOFA") || strings.Contains(tool.Name, "Hunter") ||
		strings.Contains(tool.Name, "Quark") || strings.Contains(tool.Name, "Shodan") {
		searchResult := executeSearchEngine(h.DB, &tool, processedParams)
		c.JSON(http.StatusOK, searchResult)
		return
	}

	// 其他工具使用标准处理
	result := h.executeToolByType(tool, processedParams)
	c.JSON(http.StatusOK, result)
}

// executeToolByType 根据工具类型执行
func (h *ToolExecutionHandler) executeToolByType(tool models.Tool, params map[string]interface{}) ExecuteResponse {
	start := time.Now()

	// 🔍 结构化数据工具特殊处理：直接返回JSON结果，保持data.results结构
	if strings.ToLower(tool.ExecutionType) == "internal_api" {
		var result gin.H
		var toolType string

		fmt.Printf("🔍 检查工具: ID=%d, Name='%s'\n", tool.ID, tool.Name)

		// 根据工具类型调用对应的执行函数（基于名称判断）
		switch {
		// 搜索引擎工具
		case strings.Contains(tool.Name, "FOFA") || strings.Contains(tool.Name, "Hunter") ||
			strings.Contains(tool.Name, "Quark") || strings.Contains(tool.Name, "Shodan"):
			fmt.Printf("✅ 匹配搜索引擎工具: %s\n", tool.Name)
			result = executeSearchEngine(h.DB, &tool, params)
			toolType = "搜索引擎"

		// 智能目标处理器 - 返回结构化数据
		case strings.Contains(tool.Name, "智能目标处理器"):
			result = executeTargetProcessingTool(h.DB, &tool, params)
			toolType = "目标处理"

		// URL工具 - 返回结构化数据
		case strings.Contains(tool.Name, "URL测活") || (strings.Contains(tool.Name, "URL") && strings.Contains(tool.Name, "存活")):
			result = executeURLAliveCheck(h.DB, &tool, params)
			toolType = "URL工具"
		case strings.Contains(tool.Name, "URL") && strings.Contains(tool.Name, "构造"):
			result = executeURLConstructor(h.DB, &tool, params)
			toolType = "URL工具"

		// 其他工具使用原有逻辑
		default:
			return h.executeInternalAPI(tool, params, start)
		}

		// 检查结果是否包含结构化数据 - 优先返回output字段的简明格式
		fmt.Printf("🔍 检查工具结果: success=%v, data类型=%T\n", result["success"], result["data"])
		if data, hasData := result["data"].(gin.H); hasData {
			fmt.Printf("🔍 data字段存在, results字段存在=%v\n", data["results"] != nil)
			if _, hasResults := data["results"]; hasResults {
				fmt.Printf("✅ 发现结构化数据，使用特殊处理\n")
				success, _ := result["success"].(bool)
				message, _ := result["message"].(string)

				// 优先使用output字段（简明格式），如果没有则返回JSON
				var output string
				if toolOutput, ok := result["output"].(string); ok && toolOutput != "" {
					fmt.Printf("✅ 使用output字段的简明格式\n")
					output = toolOutput // 使用简明的output格式
				} else {
					fmt.Printf("⚠️ 没有output字段，使用JSON格式\n")
					// 如果没有output字段，则返回JSON
					if jsonBytes, err := json.Marshal(result); err == nil {
						output = string(jsonBytes)
					} else {
						output = fmt.Sprintf("执行成功，但输出格式化失败")
					}
				}

				return ExecuteResponse{
					Success:  success,
					Message:  message,
					Output:   output,
					Duration: time.Since(start).Milliseconds(),
					ExitCode: 0,
					Command:  fmt.Sprintf("%s: %s", toolType, tool.Name),
				}
			}
		}

		// 如果没有结构化数据，使用原有逻辑
		return h.executeInternalAPI(tool, params, start)
	}

	// 对于internal_api类型的其他工具，调用内部API执行
	if strings.ToLower(tool.ExecutionType) == "internal_api" {
		return h.executeInternalAPI(tool, params, start)
	}

	// 首先检查执行环境是否可用
	if available, reason := h.checkExecutionEnvironment(tool.ExecutionType); !available {
		return ExecuteResponse{
			Success:  false,
			Message:  fmt.Sprintf("执行环境不可用: %s", tool.ExecutionType),
			ErrorMsg: reason,
			Duration: time.Since(start).Milliseconds(),
			Command:  fmt.Sprintf("[环境检查] %s", tool.ExecutionType),
		}
	}

	// 构建命令
	command, args, err := h.buildCommand(tool, params)
	if err != nil {
		return ExecuteResponse{
			Success:  false,
			Message:  "命令构建失败",
			ErrorMsg: err.Error(),
			Duration: time.Since(start).Milliseconds(),
		}
	}

	// 外部工具（external）走 Docker 沙箱，阅后即焚
	if strings.ToLower(tool.ExecutionType) != "mock" && strings.ToLower(tool.ExecutionType) != "simulation" {
		toolDir := filepath.Join("tools", tool.Path)
		cmd := append([]string{command}, args...)
		result := sandbox.RunInSandbox(sandbox.ExecuteRequest{
			ToolDir:       toolDir,
			Cmd:           cmd,
			ExecutionType: tool.ExecutionType,
		})
		success := result.ExitCode == 0 && result.Error == ""
		msg := "执行成功"
		if !success {
			msg = "执行失败"
		}
		errMsg := result.Error
		if !success && errMsg == "" {
			errMsg = fmt.Sprintf("退出码: %d", result.ExitCode)
		}
		return ExecuteResponse{
			Success:  success,
			Message:  msg,
			Output:   result.Output,
			ErrorMsg: errMsg,
			Duration: result.Duration,
			ExitCode: result.ExitCode,
			Command:  fmt.Sprintf("[sandbox] %s %s", command, strings.Join(args, " ")),
		}
	}

	// mock/simulation 保留原有逻辑
	return h.executeMock(tool, params, start)
}

// buildCommand 构建执行命令
func (h *ToolExecutionHandler) buildCommand(tool models.Tool, params map[string]interface{}) (string, []string, error) {
	// 解析参数模板 - 使用更灵活的类型
	var paramTemplate map[string]interface{}
	if tool.Parameters != "" {
		if err := json.Unmarshal([]byte(tool.Parameters), &paramTemplate); err != nil {
			// 如果解析失败，使用空模板但不返回错误
			fmt.Printf("参数模板解析失败，使用传入参数: %v\n", err)
			paramTemplate = make(map[string]interface{})
		}
	}

	// 构建参数字符串
	paramStr := ""

	// 优先使用传入的参数，如果参数模板中有同名参数则忽略模板
	for key, value := range params {
		switch v := value.(type) {
		case []interface{}:
			// 如果是数组，转换为逗号分隔的字符串
			var strValues []string
			for _, item := range v {
				strValues = append(strValues, fmt.Sprintf("%v", item))
			}
			paramStr += fmt.Sprintf(" --%s %s", key, strings.Join(strValues, ","))
		case []string:
			// 字符串数组
			paramStr += fmt.Sprintf(" --%s %s", key, strings.Join(v, ","))
		default:
			// 其他类型直接转换为字符串
			paramStr += fmt.Sprintf(" --%s %v", key, value)
		}
	}

	// 替换命令模板中的占位符
	command := tool.Command
	command = strings.ReplaceAll(command, "{path}", tool.Path)
	command = strings.ReplaceAll(command, "{args}", paramStr)

	// 拆分命令和参数
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return "", nil, fmt.Errorf("命令为空")
	}

	return parts[0], parts[1:], nil
}

// checkExecutionEnvironment 检查执行环境是否可用
func (h *ToolExecutionHandler) checkExecutionEnvironment(executionType string) (bool, string) {
	switch strings.ToLower(executionType) {
	case "python":
		// 检查Python是否可用
		if _, err := exec.LookPath("python"); err != nil {
			if _, err := exec.LookPath("python3"); err != nil {
				return false, "Python环境未安装 (python/python3 命令不可用)"
			}
		}
		return true, ""

	case "java", "jar":
		// 检查Java是否可用
		if _, err := exec.LookPath("java"); err != nil {
			return false, "Java运行环境未安装 (java 命令不可用)"
		}
		return true, ""

	case "binary", "exe":
		// 二进制文件需要检查是否存在
		return true, "" // 暂时允许，在执行时再检查

	case "linux_cmd", "linux":
		// 检查是否为Linux/Unix环境
		if runtime.GOOS == "windows" {
			return false, "当前为Windows环境，无法执行Linux命令"
		}
		return true, ""

	case "mock", "simulation":
		// 模拟执行总是可用
		return true, ""

	default:
		return true, "" // 默认允许尝试执行
	}
}

// executeMock 模拟执行工具（用于演示或无环境时的替代）
func (h *ToolExecutionHandler) executeMock(tool models.Tool, params map[string]interface{}, start time.Time) ExecuteResponse {
	// 模拟执行延迟
	time.Sleep(500 * time.Millisecond)

	// 生成简洁的模拟输出
	mockOutput := fmt.Sprintf(`模拟执行: %s
执行环境 (%s) 不可用，使用模拟模式

模拟结果: 工具执行成功
处理参数: %d 个
执行时间: %v

提示: 要获得真实结果，请安装相应运行环境`,
		tool.Name,
		tool.ExecutionType,
		len(params),
		time.Since(start),
	)

	return ExecuteResponse{
		Success:  true,
		Message:  fmt.Sprintf("模拟执行完成 - %s", tool.Name),
		Output:   mockOutput,
		Duration: time.Since(start).Milliseconds(),
		ExitCode: 0,
		Command:  fmt.Sprintf("[模拟] %s", tool.ExecutionType),
	}
}

// formatParamsAsJSON 将参数格式化为JSON字符串
func (h *ToolExecutionHandler) formatParamsAsJSON(params map[string]interface{}) string {
	jsonBytes, err := json.MarshalIndent(params, "  ", "  ")
	if err != nil {
		return fmt.Sprintf("%v", params)
	}
	return string(jsonBytes)
}

// executeBinary 执行二进制文件
func (h *ToolExecutionHandler) executeBinary(command string, args []string, start time.Time) ExecuteResponse {
	return h.executeCommand(command, args, start)
}

// executeGeneric 通用执行方法
func (h *ToolExecutionHandler) executeGeneric(command string, args []string, start time.Time) ExecuteResponse {
	return h.executeCommand(command, args, start)
}

// executeCommand 通用命令执行方法
func (h *ToolExecutionHandler) executeCommand(command string, args []string, start time.Time) ExecuteResponse {
	// 创建命令
	cmd := exec.Command(command, args...)
	commandEnv, proxyErr := managedCommandEnvironment(os.Environ())
	if proxyErr != nil {
		return ExecuteResponse{
			Success:  false,
			Message:  "全局代理池配置不可用，已阻止外部命令直连",
			ErrorMsg: proxyErr.Error(),
			Duration: time.Since(start).Milliseconds(),
			ExitCode: 1,
			Command:  strings.Join(append([]string{command}, args...), " "),
		}
	}
	cmd.Env = commandEnv

	// 设置缓冲区来捕获输出
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// 执行命令
	err := cmd.Run()
	duration := time.Since(start).Milliseconds()

	// 获取退出码
	exitCode := 0
	if err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			exitCode = exitError.ExitCode()
		}
	}

	// 合并stdout和stderr作为纯文本输出
	output := stdout.String()
	errorOutput := stderr.String()

	// 组合输出
	fullOutput := output
	if errorOutput != "" {
		if fullOutput != "" {
			fullOutput += "\n--- STDERR ---\n"
		}
		fullOutput += errorOutput
	}

	// 构建命令字符串用于显示
	commandStr := command + " " + strings.Join(args, " ")

	success := err == nil && exitCode == 0
	message := "执行成功"
	errorMsg := ""

	if !success {
		message = "执行失败"
		if err != nil {
			errorMsg = err.Error()
		}
	}

	return ExecuteResponse{
		Success:  success,
		Message:  message,
		Output:   fullOutput,
		ErrorMsg: errorMsg,
		Duration: duration,
		ExitCode: exitCode,
		Command:  commandStr,
	}
}

// executePython 执行Python脚本
func (h *ToolExecutionHandler) executePython(command string, args []string, start time.Time) ExecuteResponse {
	// 尝试使用python3，如果不存在则使用python
	pythonCmd := "python3"
	if _, err := exec.LookPath("python3"); err != nil {
		pythonCmd = "python"
	}

	// 将原命令和参数组合，用python来执行
	allArgs := append([]string{command}, args...)
	return h.executeCommand(pythonCmd, allArgs, start)
}

// executeJar 执行JAR文件
func (h *ToolExecutionHandler) executeJar(command string, args []string, start time.Time) ExecuteResponse {
	// 使用java -jar来执行
	allArgs := append([]string{"-jar", command}, args...)
	return h.executeCommand("java", allArgs, start)
}

// executeLinuxCommand 执行Linux命令
func (h *ToolExecutionHandler) executeLinuxCommand(command string, args []string, start time.Time) ExecuteResponse {
	// 在Linux/Unix环境下直接执行命令
	return h.executeCommand(command, args, start)
}

// executeInternalAPI 执行内部API调用 - 统一调用tool.go中的实现
func (h *ToolExecutionHandler) executeInternalAPI(tool models.Tool, params map[string]interface{}, start time.Time) ExecuteResponse {

	// 调用tool.go中对应的工具实现函数
	var result gin.H

	// 🎯 简化逻辑：完全基于工具名称关键词调用对应的执行函数（移除所有硬编码ID）
	switch {
	// 搜索引擎工具
	case strings.Contains(tool.Name, "FOFA"):
		result = executeSearchEngine(h.DB, &tool, params)
	case strings.Contains(tool.Name, "Hunter"):
		result = executeSearchEngine(h.DB, &tool, params)
	case strings.Contains(tool.Name, "Quark"):
		result = executeSearchEngine(h.DB, &tool, params)
	case strings.Contains(tool.Name, "Shodan"):
		result = executeSearchEngine(h.DB, &tool, params)

	// ICP查询工具
	case strings.Contains(tool.Name, "ICP") || strings.Contains(tool.Name, "备案"):
		result = executeEnhancedICPTool(h.DB, &tool, params)

	// 🔥 DNS解析工具 - 优先精确匹配，避免被子域名收集误判
	case strings.Contains(tool.Name, "DNS解析") || (strings.Contains(tool.Name, "域名解析") && !strings.Contains(tool.Name, "子域名")):
		result = executeDNSResolveTool(h.DB, &tool, params)

	// 子域名工具
	case strings.Contains(tool.Name, "子域名") && strings.Contains(tool.Name, "收集"):
		result = executeSubdomainTool(h.DB, &tool, params)

	// URL相关工具
	case strings.Contains(tool.Name, "URL测活") || (strings.Contains(tool.Name, "URL") && strings.Contains(tool.Name, "存活")):
		result = executeURLAliveCheck(h.DB, &tool, params)
	case strings.Contains(tool.Name, "URL") && strings.Contains(tool.Name, "构造"):
		result = executeURLConstructor(h.DB, &tool, params)

	// 其他工具
	case strings.Contains(tool.Name, "智能目标处理器"):
		result = executeTargetProcessingTool(h.DB, &tool, params)
	case strings.Contains(tool.Name, "端口扫描"):
		result = executePortScanTool(h.DB, &tool, params)
	case strings.Contains(tool.Name, "密码爆破") || strings.Contains(tool.Name, "brute"):
		result = executeBruteForceTool(h.DB, &tool, params)
	case strings.Contains(tool.Name, "指纹识别"):
		result = executeFingerprintTool(h.DB, &tool, params)
	case strings.Contains(tool.Name, "文件泄露"):
		result = executeFileLeakTool(h.DB, &tool, params)
	case strings.Contains(tool.Name, "子公司"):
		result = executeSubsidiaryTool(h.DB, &tool, params)
	// 🔥 Nuclei漏洞扫描
	case strings.Contains(tool.Name, "Nuclei") || strings.Contains(tool.Name, "漏洞扫描"):
		result = executeNucleiScanTool(h.DB, &tool, params)

	default:
		// 记录未匹配的工具以便调试
		fmt.Printf("⚠️ 未识别的工具: ID=%d, Name='%s'，使用通用处理\n", tool.ID, tool.Name)
		result = executeGenericTool(h.DB, &tool, params)
	}

	// 检查结果是否包含结构化数据 - 优先返回output字段的简明格式
	fmt.Printf("🔍 检查工具结果: success=%v, data类型=%T\n", result["success"], result["data"])
	if data, hasData := result["data"].(gin.H); hasData {
		fmt.Printf("🔍 data字段存在, results字段存在=%v\n", data["results"] != nil)
		if _, hasResults := data["results"]; hasResults {
			fmt.Printf("✅ 发现结构化数据，使用特殊处理\n")
			success, _ := result["success"].(bool)
			message, _ := result["message"].(string)

			// 优先使用output字段（简明格式），如果没有则返回JSON
			var output string
			if toolOutput, ok := result["output"].(string); ok && toolOutput != "" {
				fmt.Printf("✅ 使用output字段的简明格式\n")
				output = toolOutput // 使用简明的output格式
			} else {
				fmt.Printf("⚠️ 没有output字段，使用JSON格式\n")
				// 如果没有output字段，则返回JSON
				if jsonBytes, err := json.Marshal(result); err == nil {
					output = string(jsonBytes)
				} else {
					output = fmt.Sprintf("执行成功，但输出格式化失败")
				}
			}

			return ExecuteResponse{
				Success:  success,
				Message:  message,
				Output:   output,
				Duration: time.Since(start).Milliseconds(),
				ExitCode: 0,
				Command:  fmt.Sprintf("结构化工具: %s", tool.Name),
			}
		}
	}

	// 转换结果格式为ExecuteResponse（非搜索引擎）
	success, _ := result["success"].(bool)
	message, _ := result["message"].(string)

	// 尝试提取HTTP状态码（用于URL测活等HTTP请求类工具）
	var statusCode int
	if data, ok := result["data"].(gin.H); ok {
		if results, ok := data["results"].([]map[string]interface{}); ok && len(results) > 0 {
			if sc, ok := results[0]["status_code"].(int); ok {
				statusCode = sc
			}
		}
	}

	// 优先使用工具返回的output字段，否则格式化输出为纯文本
	var output string
	if toolOutput, ok := result["output"].(string); ok && toolOutput != "" {
		output = toolOutput
	} else {
		output = fmt.Sprintf(`%s

%s`,
			message,
			h.formatResultAsText(result),
		)
	}

	response := ExecuteResponse{
		Success:  success,
		Message:  message,
		Output:   output,
		Duration: time.Since(start).Milliseconds(),
		ExitCode: 0,
		Command:  fmt.Sprintf("内部API: %s", tool.Module),
	}

	// 如果有HTTP状态码，添加到响应中
	if statusCode > 0 {
		response.StatusCode = statusCode
	}

	return response
}

// formatResultAsText 将结果格式化为简洁的纯文本
func (h *ToolExecutionHandler) formatResultAsText(result map[string]interface{}) string {
	var output strings.Builder

	// 只处理关键的data字段，忽略其他冗余信息
	if data, ok := result["data"].(map[string]interface{}); ok {
		if results, ok := data["results"].([]interface{}); ok && len(results) > 0 {
			if firstResult, ok := results[0].(map[string]interface{}); ok {
				if _, hasPort := firstResult["port"]; hasPort {
					// 端口扫描结果 - 只显示开放端口
					output.WriteString("开放端口:\n")
					for _, item := range results {
						if portResult, ok := item.(map[string]interface{}); ok {
							target, _ := portResult["target"].(string)
							port, _ := portResult["port"].(int)
							service, _ := portResult["service"].(string)
							if service != "unknown" && service != "" {
								output.WriteString(fmt.Sprintf("  %s:%d (%s)\n", target, port, service))
							} else {
								output.WriteString(fmt.Sprintf("  %s:%d\n", target, port))
							}
						}
					}
					return output.String()
				} else if _, hasURL := firstResult["url"]; hasURL {
					// URL测活结果 - 只显示存活的URL
					aliveCount := 0
					for _, item := range results {
						if urlResult, ok := item.(map[string]interface{}); ok {
							url, _ := urlResult["url"].(string)
							statusCode, _ := urlResult["status_code"].(int)
							if statusCode >= 200 && statusCode < 400 {
								output.WriteString(fmt.Sprintf("  %s (%d)\n", url, statusCode))
								aliveCount++
							}
						}
					}
					if aliveCount == 0 {
						output.WriteString("  无存活URL\n")
					}
					return output.String()
				} else if _, hasSubdomain := firstResult["subdomain"]; hasSubdomain {
					// 子域名发现结果 - 简洁显示
					count := 0
					for _, item := range results {
						if subResult, ok := item.(map[string]interface{}); ok {
							subdomain, _ := subResult["subdomain"].(string)
							if subdomain != "" {
								if count < 10 { // 只显示前10个
									output.WriteString(fmt.Sprintf("  %s\n", subdomain))
								}
								count++
							}
						}
					}
					if count > 10 {
						output.WriteString(fmt.Sprintf("  ... 还有 %d 个子域名\n", count-10))
					}
					return output.String()
				}
			}
		}

		// 其他结果类型的简化显示
		if total, ok := data["total"].(int); ok && total > 0 {
			output.WriteString(fmt.Sprintf("共找到 %d 条结果\n", total))
		}
	}

	// 如果没有特殊处理，返回基本信息
	if message, ok := result["message"].(string); ok {
		output.WriteString(message)
	}

	return output.String()
}

// GetTools 获取工具列表
func (h *ToolExecutionHandler) GetTools(c *gin.Context) {
	var tools []models.Tool
	// 只获取启用且未删除的工具
	if err := h.DB.Where("enabled = ? AND deleted_at IS NULL", true).Find(&tools).Error; err != nil {
		fmt.Printf("❌ 查询工具列表失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取工具列表失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("✅ 从数据库查询到 %d 个启用的工具\n", len(tools))

	// 转换工具数据，将AcceptedDataTypes字符串转换为数组
	var responseTools []map[string]interface{}
	for _, tool := range tools {
		toolData := map[string]interface{}{
			"id":             tool.ID,
			"name":           tool.Name,
			"description":    tool.Description,
			"module":         tool.Module,
			"command":        tool.Command,
			"path":           tool.Path,
			"parameters":     tool.Parameters,
			"execution_type": tool.ExecutionType,
			"enabled":        tool.Enabled,
			"created_at":     tool.CreatedAt,
			"updated_at":     tool.UpdatedAt,
			// 外部工具配置字段
			"concurrency":    tool.Concurrency,
			"timeout":        tool.Timeout,
			"output_type":    tool.OutputType,
			"file_format":    tool.FileFormat,
			"extract_column": tool.ExtractColumn,
			"extract_regex":  tool.ExtractRegex,
			// 🔥 新增：外部工具结构化配置字段
			"tool_file_type":   tool.ToolFileType,
			"tool_file_name":   tool.ToolFileName,
			"tool_args":        tool.ToolArgs,
			"output_file_path": tool.OutputFilePath,
		}

		// 解析 OutputDataTypes JSON字符串为数组
		if tool.OutputDataTypes != "" {
			var outputTypes []string
			if err := json.Unmarshal([]byte(tool.OutputDataTypes), &outputTypes); err == nil {
				toolData["output_data_types"] = outputTypes
			} else {
				toolData["output_data_types"] = []string{}
			}
		} else {
			toolData["output_data_types"] = []string{}
		}

		// 解析AcceptedDataTypes JSON字符串为数组
		if tool.AcceptedDataTypes != "" {
			var acceptedTypes []string
			if err := json.Unmarshal([]byte(tool.AcceptedDataTypes), &acceptedTypes); err == nil {
				toolData["accepted_data_types"] = acceptedTypes
			} else {
				toolData["accepted_data_types"] = []string{}
			}
		} else {
			toolData["accepted_data_types"] = []string{}
		}

		responseTools = append(responseTools, toolData)
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    responseTools,
		"message": fmt.Sprintf("获取到 %d 个工具", len(tools)),
	})
}

// GetToolByID 根据ID获取单个工具的详细信息（用于攻击链配置继承）
func (h *ToolExecutionHandler) GetToolByID(c *gin.Context) {
	toolID := c.Param("id")
	if toolID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "工具ID不能为空",
		})
		return
	}

	var tool models.Tool
	if err := h.DB.Where("id = ? AND deleted_at IS NULL", toolID).First(&tool).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": fmt.Sprintf("未找到工具: ID=%s", toolID),
			})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "查询工具失败",
				"error":   err.Error(),
			})
		}
		return
	}

	// 构造返回数据，包含所有配置字段
	toolData := map[string]interface{}{
		"id":             tool.ID,
		"name":           tool.Name,
		"description":    tool.Description,
		"module":         tool.Module,
		"command":        tool.Command,
		"path":           tool.Path,
		"parameters":     tool.Parameters,
		"execution_type": tool.ExecutionType,
		"enabled":        tool.Enabled,
		"created_at":     tool.CreatedAt,
		"updated_at":     tool.UpdatedAt,
		// 🔧 攻击链需要的配置字段
		"concurrency":    tool.Concurrency,
		"timeout":        tool.Timeout,
		"output_type":    tool.OutputType,
		"file_format":    tool.FileFormat,
		"extract_column": tool.ExtractColumn,
		"extract_regex":  tool.ExtractRegex,
		// 🔥 新增：外部工具结构化配置字段
		"tool_file_type":   tool.ToolFileType,
		"tool_file_name":   tool.ToolFileName,
		"tool_args":        tool.ToolArgs,
		"output_file_path": tool.OutputFilePath,
	}

	// 解析 OutputDataTypes
	if tool.OutputDataTypes != "" {
		var outputTypes []string
		if err := json.Unmarshal([]byte(tool.OutputDataTypes), &outputTypes); err == nil {
			toolData["output_data_types"] = outputTypes
		} else {
			toolData["output_data_types"] = []string{}
		}
	} else {
		toolData["output_data_types"] = []string{}
	}

	// 解析AcceptedDataTypes
	if tool.AcceptedDataTypes != "" {
		var acceptedTypes []string
		if err := json.Unmarshal([]byte(tool.AcceptedDataTypes), &acceptedTypes); err == nil {
			toolData["accepted_data_types"] = acceptedTypes
		} else {
			toolData["accepted_data_types"] = []string{}
		}
	} else {
		toolData["accepted_data_types"] = []string{}
	}

	fmt.Printf("✅ 查询工具详情成功: ID=%s, Name=%s, Concurrency=%d, Timeout=%d\n",
		toolID, tool.Name, tool.Concurrency, tool.Timeout)

	c.JSON(http.StatusOK, toolData)
}

// CreateTool 创建工具
func (h *ToolExecutionHandler) CreateTool(c *gin.Context) {
	var tool models.Tool
	if err := c.ShouldBindJSON(&tool); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	if err := h.DB.Create(&tool).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建工具失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    tool,
		"message": "工具创建成功",
	})
}

// parseIntFromInterface 将 interface{} 转换为 int（兼容字符串和数字）
func parseIntFromInterface(v interface{}) int {
	if v == nil {
		return 0
	}
	switch val := v.(type) {
	case int:
		return val
	case int64:
		return int(val)
	case float64:
		return int(val)
	case string:
		if val == "" {
			return 0
		}
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
		return 0
	default:
		return 0
	}
}

func parsePositiveToolID(idParam string) (uint, error) {
	id, err := strconv.ParseUint(idParam, 10, 64)
	if err != nil || id == 0 {
		if err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("工具ID必须是正整数")
	}
	return uint(id), nil
}

// ToolUpdateRequest 工具更新请求结构体
type ToolUpdateRequest struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Module            string   `json:"module"`
	Command           string   `json:"command"`
	Path              string   `json:"path"`
	Parameters        string   `json:"parameters"`
	ExecutionType     string   `json:"execution_type"`
	AcceptedDataTypes []string `json:"accepted_data_types"` // 前端发送的数组
	OutputDataTypes   []string `json:"output_data_types"`   // 输出数据类型（支持多个）
	// 🔥 新增：外部工具结构化配置字段
	ToolFileType   string `json:"tool_file_type"`   // 工具文件类型：python/java/exe/binary
	ToolFileName   string `json:"tool_file_name"`   // 工具文件名称
	ToolArgs       string `json:"tool_args"`        // 工具参数
	OutputFilePath string `json:"output_file_path"` // 输出文件路径
	// 🔥 关键修复：添加输出处理配置字段（之前遗漏）
	OutputType    string `json:"output_type"`    // 输出类型：stdout 或 file
	FileFormat    string `json:"file_format"`    // 文件格式：csv、xlsx、json、txt
	ExtractColumn string `json:"extract_column"` // 提取列（用于CSV/Excel）
	ExtractRegex  string `json:"extract_regex"`  // 提取正则表达式（用于stdout）
	// 🔥 性能配置 - 使用 interface{} 兼容字符串和数字
	Concurrency interface{} `json:"concurrency"` // 并发数（可能是数字或字符串）
	Timeout     interface{} `json:"timeout"`     // 超时时间(秒)（可能是数字或字符串）
}

// UpdateTool 更新工具
func (h *ToolExecutionHandler) UpdateTool(c *gin.Context) {
	idParam := c.Param("id")
	id, err := parsePositiveToolID(idParam)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的工具ID",
			"error":   "工具ID必须是正整数",
		})
		return
	}

	var tool models.Tool

	if err := h.DB.First(&tool, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "工具不存在",
			"error":   err.Error(),
		})
		return
	}

	// 先读取请求体用于绑定。不要打印完整请求体，外部工具参数可能很大或包含 token。
	bodyBytes, _ := io.ReadAll(c.Request.Body)
	log.Printf("📥 [UpdateTool] 收到请求体: %d 字节", len(bodyBytes))

	// 重置请求体以便后续绑定
	c.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	var req ToolUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		log.Printf("❌ [UpdateTool] 参数绑定失败: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	log.Printf("✅ [UpdateTool] 参数绑定成功: Name=%s, Module=%s", req.Name, req.Module)

	// 更新工具字段
	tool.Name = req.Name
	tool.Description = req.Description
	tool.Module = req.Module
	tool.Command = req.Command
	tool.Path = req.Path
	tool.Parameters = req.Parameters
	tool.ExecutionType = req.ExecutionType
	tool.Enabled = true // 默认启用所有工具

	// 🔥 更新新增的外部工具配置字段
	tool.ToolFileType = req.ToolFileType
	tool.ToolFileName = req.ToolFileName
	tool.ToolArgs = req.ToolArgs
	tool.OutputFilePath = req.OutputFilePath

	// 🔧 更新性能配置（并发数和超时时间）
	// 修复：兼容字符串和数字类型的输入
	tool.Concurrency = parseIntFromInterface(req.Concurrency)
	tool.Timeout = parseIntFromInterface(req.Timeout)

	// 🔥 关键修复：更新外部工具的输出处理配置字段
	// 这些字段对于外部工具的文件解析至关重要，但之前被遗漏了
	if req.OutputType != "" {
		tool.OutputType = req.OutputType
	}
	if req.FileFormat != "" {
		tool.FileFormat = req.FileFormat
	}
	if req.ExtractColumn != "" {
		tool.ExtractColumn = req.ExtractColumn
	}
	if req.ExtractRegex != "" {
		tool.ExtractRegex = req.ExtractRegex
	}

	// 添加日志，便于调试
	log.Printf("📝 更新工具性能配置 - ID: %d, Name: %s, Concurrency: %d, Timeout: %d",
		tool.ID, tool.Name, tool.Concurrency, tool.Timeout)

	// 处理 OutputDataTypes：将数组转换为JSON字符串存储
	if req.OutputDataTypes != nil && len(req.OutputDataTypes) > 0 {
		outputTypesJSON, err := json.Marshal(req.OutputDataTypes)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"message": "输出数据类型配置格式错误",
				"error":   err.Error(),
			})
			return
		}
		tool.OutputDataTypes = string(outputTypesJSON)
	}

	log.Printf("💾 更新工具字段 - 工具类型:%s, 文件名:%s, 参数:%s, 输出路径:%s, 输出类型:%v",
		req.ToolFileType, req.ToolFileName, req.ToolArgs, req.OutputFilePath, req.OutputDataTypes)

	// 处理AcceptedDataTypes：将数组转换为JSON字符串存储
	if req.AcceptedDataTypes != nil {
		acceptedTypesJSON, err := json.Marshal(req.AcceptedDataTypes)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"message": "数据类型配置格式错误",
				"error":   err.Error(),
			})
			return
		}
		tool.AcceptedDataTypes = string(acceptedTypesJSON)
	}

	if err := h.DB.Save(&tool).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "更新工具失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    tool,
		"message": "工具更新成功",
	})
}

// DeleteTool 删除工具
func (h *ToolExecutionHandler) DeleteTool(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	idStr := c.Param("id")
	fmt.Printf("🗑️ [DELETE-TOOL] 收到删除工具请求，ID: %s\n", idStr)

	// 验证ID格式
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		fmt.Printf("❌ [DELETE-TOOL] 无效的工具ID: %s\n", idStr)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的工具ID",
			"error":   "工具ID必须是正整数",
		})
		return
	}

	// 检查工具是否存在
	var existingTool models.Tool
	result := h.DB.Where("id = ? AND deleted_at IS NULL", id).First(&existingTool)
	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			fmt.Printf("❌ [DELETE-TOOL] 工具不存在，ID: %d\n", id)
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "工具不存在",
				"error":   "指定的工具未找到",
			})
		} else {
			fmt.Printf("❌ [DELETE-TOOL] 查询工具失败，ID: %d, 错误: %v\n", id, result.Error)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "查询工具失败",
				"error":   result.Error.Error(),
			})
		}
		return
	}

	fmt.Printf("🔍 [DELETE-TOOL] 找到工具: %s (ID: %d)\n", existingTool.Name, existingTool.ID)

	// 如果是外部工具，先删除文件夹
	if existingTool.ExecutionType == "external" && existingTool.Path != "" {
		toolDir := filepath.Join("tools", existingTool.Path)
		if _, err := os.Stat(toolDir); err == nil {
			fmt.Printf("🗂️ [DELETE-TOOL] 删除工具文件夹: %s\n", toolDir)
			if err := os.RemoveAll(toolDir); err != nil {
				fmt.Printf("⚠️ [DELETE-TOOL] 删除文件夹失败: %v\n", err)
				// 文件夹删除失败不阻止数据库删除，只记录警告
			} else {
				fmt.Printf("✅ [DELETE-TOOL] 工具文件夹删除成功: %s\n", toolDir)
			}
		} else {
			fmt.Printf("ℹ️ [DELETE-TOOL] 工具文件夹不存在或无法访问: %s\n", toolDir)
		}
	}

	// 执行软删除
	if err := h.DB.Delete(&existingTool).Error; err != nil {
		fmt.Printf("❌ [DELETE-TOOL] 删除工具失败，ID: %d, 错误: %v\n", id, err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除工具失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("✅ [DELETE-TOOL] 工具删除成功: %s (ID: %d)\n", existingTool.Name, existingTool.ID)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "工具删除成功",
		"data": gin.H{
			"id":   existingTool.ID,
			"name": existingTool.Name,
		},
	})
}

// CheckEnvironment godoc
// @Summary Check execution environment
// @Description Checks if the execution environment for a specific tool type is available
// @Tags Tools
// @Accept json
// @Produce json
// @Param request body CheckEnvironmentRequest true "Environment check request"
// @Success 200 {object} EnvironmentCheckResponse
// @Router /tools/check-environment [post]
func (h *ToolExecutionHandler) CheckEnvironment(c *gin.Context) {
	var req struct {
		ExecutionType string `json:"execution_type" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	available, reason := h.checkExecutionEnvironment(req.ExecutionType)

	response := gin.H{
		"success":        true,
		"execution_type": req.ExecutionType,
		"available":      available,
	}

	if !available {
		response["reason"] = reason
		response["suggestion"] = h.getInstallationSuggestion(req.ExecutionType)
	}

	c.JSON(http.StatusOK, response)
}

// getInstallationSuggestion 获取安装建议
func (h *ToolExecutionHandler) getInstallationSuggestion(executionType string) string {
	switch executionType {
	case "python":
		return "请确保已安装 Python (推荐 3.8+)。Windows: 从 python.org 下载安装包。Linux/Mac: 使用包管理器安装。"
	case "nodejs":
		return "请确保已安装 Node.js (推荐 LTS 版本)。Windows: 从 nodejs.org 下载安装包。Linux/Mac: 使用包管理器安装。"
	case "java":
		return "请确保已安装 Java JDK (推荐 11+)。Windows: 从 Oracle 或 OpenJDK 官网下载。Linux/Mac: 使用包管理器安装。"
	case "generic":
		return "请确保工具在系统 PATH 中或提供完整路径。Windows: 添加到系统环境变量。Linux/Mac: 复制到 /usr/local/bin 或添加到 ~/.bashrc。"
	default:
		return "请参考工具官方文档进行安装配置。"
	}
}

// ImportToolFolder 导入工具文件夹
func (h *ToolExecutionHandler) ImportToolFolder(c *gin.Context) {
	// 解析multipart form
	err := c.Request.ParseMultipartForm(32 << 20) // 32MB
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "解析上传文件失败: " + err.Error(),
		})
		return
	}

	files := c.Request.MultipartForm.File["files"]

	// 解析路径参数数组
	var paths []string
	for i := 0; i < len(files); i++ {
		pathKey := fmt.Sprintf("paths[%d]", i)
		if pathValues, exists := c.Request.MultipartForm.Value[pathKey]; exists && len(pathValues) > 0 {
			paths = append(paths, pathValues[0])
		}
	}

	log.Printf("收到 %d 个文件，%d 个路径", len(files), len(paths))
	log.Printf("路径详情: %v", paths)

	if len(files) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "未找到上传的文件",
		})
		return
	}

	// 确定工具名称（从第一个文件的路径中提取）
	toolName := "imported_tool"
	if len(paths) > 0 && paths[0] != "" {
		log.Printf("🔍 提取工具名称，第一个路径: %s", paths[0])

		// 处理不同的路径分隔符（Windows: \, Linux: /）
		relativePath := strings.ReplaceAll(paths[0], "\\", "/")
		parts := strings.Split(relativePath, "/")

		log.Printf("🔍 路径分割结果: %v", parts)

		if len(parts) > 0 && parts[0] != "" {
			toolName = parts[0]
			log.Printf("✅ 提取到工具名称: %s", toolName)
		} else {
			log.Printf("⚠️ 无法从路径提取工具名称，使用默认名称")
		}
	} else {
		log.Printf("⚠️ 没有路径信息，使用默认工具名称")
	}

	// 创建工具目录
	toolDir := filepath.Join("tools", toolName)
	err = os.MkdirAll(toolDir, 0755)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建工具目录失败: " + err.Error(),
		})
		return
	}

	// 保存所有文件并记录目录结构
	dirSet := make(map[string]bool) // 用于记录目录结构

	for i, fileHeader := range files {
		file, err := fileHeader.Open()
		if err != nil {
			log.Printf("打开文件失败 %s: %v", fileHeader.Filename, err)
			continue
		}
		defer file.Close()

		// 确定文件保存路径
		var savePath string
		if i < len(paths) && paths[i] != "" {
			// 使用相对路径，但移除第一层目录（工具名称）
			relativePath := paths[i]
			parts := strings.Split(relativePath, "/")
			if len(parts) > 1 {
				relativePath = strings.Join(parts[1:], "/")
			} else {
				relativePath = fileHeader.Filename
			}
			savePath = filepath.Join(toolDir, relativePath)
		} else {
			savePath = filepath.Join(toolDir, fileHeader.Filename)
		}

		// 创建必要的子目录
		dir := filepath.Dir(savePath)
		err = os.MkdirAll(dir, 0755)
		if err != nil {
			log.Printf("创建子目录失败 %s: %v", dir, err)
			continue
		}

		// 保存文件
		dst, err := os.Create(savePath)
		if err != nil {
			log.Printf("创建文件失败 %s: %v", savePath, err)
			continue
		}
		defer dst.Close()

		_, err = io.Copy(dst, file)
		if err != nil {
			log.Printf("保存文件失败 %s: %v", savePath, err)
			continue
		}

		// 🔥 为可执行文件添加执行权限
		// 检查文件扩展名或文件名，判断是否为可执行文件
		fileName := strings.ToLower(fileHeader.Filename)
		isExecutable := false

		// 无扩展名的文件（Linux二进制）或特定扩展名
		if !strings.Contains(fileName, ".") ||
			strings.HasSuffix(fileName, ".sh") ||
			strings.HasSuffix(fileName, ".py") ||
			strings.HasSuffix(fileName, ".pl") ||
			strings.HasSuffix(fileName, ".rb") ||
			strings.HasSuffix(fileName, ".exe") {
			isExecutable = true
		}

		// 为可执行文件添加执行权限 (0755 = rwxr-xr-x)
		if isExecutable {
			if err := os.Chmod(savePath, 0755); err != nil {
				log.Printf("⚠️ 设置执行权限失败 %s: %v", savePath, err)
			} else {
				log.Printf("✅ 已设置执行权限: %s", savePath)
			}
		}

		// 🔥 只记录目录结构，不记录所有文件详情
		relativeDir := filepath.Dir(strings.TrimPrefix(savePath, toolDir+string(filepath.Separator)))
		if relativeDir != "." && relativeDir != "" {
			dirSet[relativeDir] = true
		}

		log.Printf("文件保存成功: %s -> %s", fileHeader.Filename, savePath)
	}

	// 🔥 构建简化的目录结构信息
	var dirStructure []string
	for dir := range dirSet {
		dirStructure = append(dirStructure, dir)
	}

	// 至少记录根目录
	if len(dirStructure) == 0 {
		dirStructure = append(dirStructure, ".")
	}

	// 🔥 统计实际保存的文件数量
	fileCount := len(files)
	if fileCount == 0 {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "没有文件保存成功",
		})
		return
	}

	// 在数据库中创建工具记录
	tool := models.Tool{
		Name:          toolName,
		Description:   fmt.Sprintf("从文件夹导入的外部工具，包含 %d 个文件", fileCount),
		Module:        "other",    // 使用英文key，与前端category.key保持一致
		ExecutionType: "external", // 使用统一执行器支持的类型
		Command:       toolName,   // 设置为工具目录名，用户可以后续修改为具体的可执行文件
		Path:          toolName,   // 只保存工具名称，统一执行器会拼接tools前缀
		Parameters:    "{}",
		Threads:       1,
		Concurrency:   3,
		Timeout:       60,
		OutputType:    "stdout",
		Enabled:       false, // 初始状态为未启用，需要配置后启用
	}

	if err := h.DB.Create(&tool).Error; err != nil {
		log.Printf("创建工具记录失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "工具文件已保存，但创建数据库记录失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("成功导入工具 %s，保存了 %d 个文件", toolName, fileCount),
		"data": gin.H{
			"tools": []gin.H{{
				"id":                  tool.ID,
				"name":                tool.Name,
				"description":         tool.Description,
				"module":              tool.Module,
				"execution_type":      tool.ExecutionType,
				"command":             tool.Command,
				"path":                tool.Path,
				"parameters":          tool.Parameters,
				"concurrency":         tool.Concurrency,
				"timeout":             tool.Timeout,
				"output_type":         tool.OutputType,
				"enabled":             tool.Enabled,
				"directory_structure": dirStructure, // 🔥 只返回目录结构，不返回所有文件
			}},
			"tool_dir":   toolDir,
			"file_count": fileCount,
		},
	})
}

// ImportRemoteTool 远程下载并导入工具
func (h *ToolExecutionHandler) ImportRemoteTool(c *gin.Context) {
	var req struct {
		URL string `json:"url" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	client, err := utils.CreateManagedHTTPClient(90*time.Second, utils.ManagedTransportOptions{
		TrafficClass:     utils.ProxyClassThirdPartyAPI,
		AllowEnvFallback: true,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "代理池配置不可用，无法下载远程工具",
			"error":   err.Error(),
		})
		return
	}

	httpReq, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, req.URL, nil)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "远程工具 URL 格式错误",
			"error":   err.Error(),
		})
		return
	}
	httpReq.Header.Set("User-Agent", "Yokan-ToolImporter/1.0")

	resp, err := client.Do(httpReq)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "下载文件失败",
			"error":   err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": fmt.Sprintf("下载失败，HTTP状态码: %d", resp.StatusCode),
		})
		return
	}
	if resp.ContentLength > maxRemoteToolDownloadBytes {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": fmt.Sprintf("远程工具过大，限制 %d MB", maxRemoteToolDownloadBytes>>20),
		})
		return
	}

	// 创建临时文件
	tempFile, err := os.CreateTemp("", "tool-download-*")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建临时文件失败",
			"error":   err.Error(),
		})
		return
	}
	defer os.Remove(tempFile.Name())
	defer tempFile.Close()

	// 保存下载的文件，限制最大体积，避免远程导入拖垮后端。
	written, err := io.Copy(tempFile, io.LimitReader(resp.Body, maxRemoteToolDownloadBytes+1))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "保存下载文件失败",
			"error":   err.Error(),
		})
		return
	}
	if written > maxRemoteToolDownloadBytes {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": fmt.Sprintf("远程工具过大，限制 %d MB", maxRemoteToolDownloadBytes>>20),
		})
		return
	}

	// 创建tools目录
	toolsDir := "tools"
	if err := os.MkdirAll(toolsDir, 0755); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建工具目录失败",
			"error":   err.Error(),
		})
		return
	}

	// 从URL推断工具名称
	fileName := inferRemoteToolFileName(req.URL)
	toolName := sanitizeRemoteToolName(strings.TrimSuffix(fileName, filepath.Ext(fileName)))
	if strings.HasSuffix(strings.ToLower(fileName), ".tar.gz") {
		toolName = sanitizeRemoteToolName(strings.TrimSuffix(fileName, ".tar.gz"))
	}
	if strings.Contains(toolName, "-") {
		toolName = sanitizeRemoteToolName(strings.Split(toolName, "-")[0])
	}
	if fileName != filepath.Base(fileName) || fileName == "." || fileName == ".." {
		fileName = sanitizeRemoteToolName(filepath.Base(fileName))
	}

	toolDir := filepath.Join(toolsDir, toolName)

	// 解压文件到工具目录
	tempFile.Seek(0, 0) // 重置文件指针
	var extractErr error

	if strings.HasSuffix(fileName, ".zip") {
		extractErr = h.extractZip(tempFile.Name(), toolDir)
	} else if strings.HasSuffix(fileName, ".tar.gz") || strings.HasSuffix(fileName, ".tgz") {
		extractErr = h.extractTarGz(tempFile.Name(), toolDir)
	} else {
		// 不是压缩包，直接复制文件
		if err := os.MkdirAll(toolDir, 0755); err != nil {
			extractErr = err
		} else {
			targetPath := filepath.Join(toolDir, fileName)
			targetFile, err := os.Create(targetPath)
			if err != nil {
				extractErr = err
			} else {
				defer targetFile.Close()
				tempFile.Seek(0, 0)
				_, extractErr = io.Copy(targetFile, tempFile)
			}
		}
	}

	if extractErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "解压文件失败",
			"error":   extractErr.Error(),
		})
		return
	}

	// 创建工具记录
	tool := models.Tool{
		Name:          toolName,
		Description:   fmt.Sprintf("从远程下载的外部工具: %s", toolName),
		Module:        "other",
		ExecutionType: "external",
		Command:       fmt.Sprintf("./%s/main", toolName), // 默认命令
		Path:          toolName,
		Parameters:    "{}",
		Threads:       1,
		Concurrency:   3,
		Timeout:       60,
		OutputType:    "stdout",
		Enabled:       true,
	}

	if err := h.DB.Create(&tool).Error; err != nil {
		log.Printf("创建远程导入工具记录失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "远程工具已下载，但创建数据库记录失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("成功从远程下载并导入工具: %s", toolName),
		"data": gin.H{
			"tools": []models.Tool{tool},
		},
	})
}

func inferRemoteToolFileName(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err == nil {
		if base := strings.TrimSpace(filepath.Base(parsed.Path)); base != "" && base != "." && base != "/" {
			return base
		}
	}
	parts := strings.Split(rawURL, "/")
	if len(parts) > 0 {
		if base := strings.TrimSpace(parts[len(parts)-1]); base != "" {
			if idx := strings.IndexAny(base, "?#"); idx >= 0 {
				base = base[:idx]
			}
			if base != "" {
				return base
			}
		}
	}
	return "remote-tool"
}

func sanitizeRemoteToolName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return "remote_tool"
	}
	var b strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	cleaned := strings.Trim(b.String(), "._-")
	if cleaned == "" {
		return "remote_tool"
	}
	if len(cleaned) > 64 {
		cleaned = cleaned[:64]
	}
	return cleaned
}

// extractZip 解压ZIP文件
func (h *ToolExecutionHandler) extractZip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()

	os.MkdirAll(dest, 0755)

	for _, f := range r.File {
		path := filepath.Join(dest, f.Name)

		if f.FileInfo().IsDir() {
			os.MkdirAll(path, f.FileInfo().Mode())
			continue
		}

		fileReader, err := f.Open()
		if err != nil {
			return err
		}
		defer fileReader.Close()

		targetFile, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.FileInfo().Mode())
		if err != nil {
			return err
		}
		defer targetFile.Close()

		_, err = io.Copy(targetFile, fileReader)
		if err != nil {
			return err
		}
	}

	return nil
}

// extractTarGz 解压TAR.GZ文件
func (h *ToolExecutionHandler) extractTarGz(src, dest string) error {
	file, err := os.Open(src)
	if err != nil {
		return err
	}
	defer file.Close()

	gzr, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		path := filepath.Join(dest, header.Name)

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(path, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			targetFile, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(header.Mode))
			if err != nil {
				return err
			}
			defer targetFile.Close()

			if _, err := io.Copy(targetFile, tr); err != nil {
				return err
			}
		}
	}

	return nil
}

// SimplifyToolParameters 简化工具参数处理
func SimplifyToolParameters(tool models.Tool, simpleParams map[string]interface{}) map[string]interface{} {
	// 首先从工具的预设参数中读取默认值
	presetParams := make(map[string]interface{})
	if tool.Parameters != "" {
		if err := json.Unmarshal([]byte(tool.Parameters), &presetParams); err == nil {
			fmt.Printf("🔧 读取到工具预设参数: %+v\n", presetParams)
		}
	}

	// 合并参数：前端传递的参数优先级高于预设参数
	mergedParams := make(map[string]interface{})
	for k, v := range presetParams {
		mergedParams[k] = v
	}
	for k, v := range simpleParams {
		mergedParams[k] = v
	}

	internalParams := make(map[string]interface{})
	for k, v := range mergedParams {
		if strings.HasPrefix(k, "_") {
			internalParams[k] = v
		}
	}

	mergeInternalParams := func(result map[string]interface{}) map[string]interface{} {
		for k, v := range internalParams {
			result[k] = v
		}
		return result
	}

	toolName := tool.Name

	switch {
	// 搜索引擎类工具
	case strings.Contains(toolName, "FOFA") || strings.Contains(toolName, "Hunter") ||
		strings.Contains(toolName, "Quark") || strings.Contains(toolName, "Shodan") ||
		strings.Contains(toolName, "ZoomEye"):

		size := "100" // 默认100条结果
		if s, ok := mergedParams["size"]; ok && s != "" {
			size = fmt.Sprintf("%v", s)
		} else if s, ok := mergedParams["page_size"]; ok && s != "" {
			// 也支持page_size参数
			size = fmt.Sprintf("%v", s)
		}

		page := "1" // 默认第一页
		if p, ok := mergedParams["page"]; ok && p != "" {
			page = fmt.Sprintf("%v", p)
		}

		fields := "host,port,title,server,ip" // 默认字段
		if f, ok := mergedParams["fields"]; ok && f != "" {
			fields = fmt.Sprintf("%v", f)
		}

		// 构建参数，保留API密钥
		result := map[string]interface{}{
			"query":  mergedParams["query"],
			"size":   size,
			"page":   page,
			"fields": fields,
		}

		// 保留API相关参数
		if apiKey, ok := mergedParams["api_key"]; ok && apiKey != "" {
			result["api_key"] = apiKey
		}
		if apiEmail, ok := mergedParams["api_email"]; ok && apiEmail != "" {
			result["api_email"] = apiEmail
		}

		fmt.Printf("🔧 搜索引擎参数合并结果: %+v\n", result)
		return mergeInternalParams(result)

	// 端口扫描
	case strings.Contains(toolName, "端口扫描") || strings.Contains(toolName, "Nmap"):
		ports := "1-1000" // 默认扫描常用端口
		if p, ok := mergedParams["ports"]; ok && p != "" {
			ports = fmt.Sprintf("%v", p)
		} else if p, ok := mergedParams["port_range"]; ok && p != "" {
			ports = fmt.Sprintf("%v", p)
		}

		// 优先使用前端参数，其次使用数据库配置，最后使用默认值
		threads := ""
		if t, ok := mergedParams["concurrent"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if t, ok := mergedParams["threads"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if tool.Concurrency > 0 {
			threads = fmt.Sprintf("%d", tool.Concurrency)
		} else {
			threads = "50"
		}

		scanType := "tcp" // 默认TCP扫描
		if st, ok := mergedParams["scan_type"]; ok && st != "" {
			scanType = fmt.Sprintf("%v", st)
		}

		// 🔥 测活参数：从前端参数读取，默认true
		preCheck := true
		fmt.Printf("🔧 端口扫描 - 检查preCheck参数: mergedParams=%+v\n", mergedParams)
		if pc, ok := mergedParams["preCheck"].(bool); ok {
			preCheck = pc
			fmt.Printf("🔧 preCheck(bool): %v\n", preCheck)
		} else if pc, ok := mergedParams["pre_check"].(bool); ok {
			preCheck = pc
			fmt.Printf("🔧 pre_check(bool): %v\n", preCheck)
		} else if pcStr, ok := mergedParams["preCheck"].(string); ok {
			preCheck = pcStr == "true"
			fmt.Printf("🔧 preCheck(string): %s -> %v\n", pcStr, preCheck)
		} else if pcStr, ok := mergedParams["pre_check"].(string); ok {
			preCheck = pcStr == "true"
			fmt.Printf("🔧 pre_check(string): %s -> %v\n", pcStr, preCheck)
		} else {
			fmt.Printf("🔧 未找到preCheck参数，使用默认值: %v\n", preCheck)
		}

		return mergeInternalParams(map[string]interface{}{
			"target":    mergedParams["target"],
			"ports":     ports,
			"scan_type": scanType,
			"threads":   threads,
			"preCheck":  preCheck,
		})

	// DNS解析
	case strings.Contains(toolName, "DNS解析") || strings.Contains(toolName, "域名解析"):
		// 支持多种输入格式
		domain := ""
		if domainParam, ok := mergedParams["domain"].(string); ok && domainParam != "" {
			domain = domainParam
		} else if inputParam, ok := mergedParams["input"].(string); ok && inputParam != "" {
			domain = inputParam
		} else if targetsParam, ok := mergedParams["targets"].(string); ok && targetsParam != "" {
			domain = targetsParam
		}

		recordType := "A" // 默认A记录
		if t, ok := mergedParams["type"]; ok && t != "" {
			recordType = fmt.Sprintf("%v", t)
		}

		return mergeInternalParams(map[string]interface{}{
			"domain": domain,
			"type":   recordType,
		})

	// URL存活检测
	case strings.Contains(toolName, "URL存活") || strings.Contains(toolName, "URL测活"):
		// 🔧 修复：优先使用前端参数，其次使用数据库配置，最后使用默认值
		timeout := ""
		if t, ok := mergedParams["timeout"]; ok && t != "" {
			timeout = fmt.Sprintf("%v", t)
		} else if tool.Timeout > 0 {
			timeout = fmt.Sprintf("%d", tool.Timeout) // 使用数据库配置
		} else {
			timeout = "10" // 最后才使用默认值
		}

		// 🔧 处理并发数参数（只支持 concurrent）
		threads := ""
		if t, ok := mergedParams["concurrent"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if tool.Concurrency > 0 {
			threads = fmt.Sprintf("%d", tool.Concurrency) // 使用数据库配置
		} else {
			threads = "10" // 最后才使用默认值
		}

		method := "GET" // 默认GET方法
		if m, ok := mergedParams["method"]; ok && m != "" {
			method = fmt.Sprintf("%v", m)
		}

		result := map[string]interface{}{
			"timeout":    timeout,
			"method":     method,
			"concurrent": threads, // 🔧 修复：使用 concurrent 而不是 threads
		}

		// 支持单个URL或批量URL
		if urls, ok := mergedParams["urls"]; ok && urls != "" {
			result["urls"] = urls
		} else if url, ok := mergedParams["url"]; ok && url != "" {
			result["url"] = url
		}

		return mergeInternalParams(result)

	// 指纹识别
	case strings.Contains(toolName, "指纹识别"):
		// 处理URL参数，支持单个URL或多行URL
		url := ""
		if urlParam, ok := mergedParams["url"].(string); ok {
			url = urlParam
		}

		// 优先使用前端参数，其次数据库配置，最后默认值
		threads := ""
		if t, ok := mergedParams["concurrent"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if t, ok := mergedParams["threads"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if tool.Concurrency > 0 {
			threads = fmt.Sprintf("%d", tool.Concurrency)
		} else {
			threads = "10"
		}

		scanMode := "precise" // 统一使用精准识别
		if s, ok := mergedParams["scan_mode"]; ok && s != "" {
			scanMode = fmt.Sprintf("%v", s)
		}

		// 优先使用前端参数，其次数据库配置，最后默认值
		timeout := ""
		if t, ok := mergedParams["timeout"]; ok && t != "" {
			timeout = fmt.Sprintf("%v", t)
		} else if tool.Timeout > 0 {
			timeout = fmt.Sprintf("%d", tool.Timeout)
		} else {
			timeout = "30"
		}

		confidence := 0.7 // 默认置信度
		if c, ok := mergedParams["confidence"]; ok && c != "" {
			if confVal, err := strconv.ParseFloat(fmt.Sprintf("%v", c), 64); err == nil {
				confidence = confVal
			}
		}

		return mergeInternalParams(map[string]interface{}{
			"url":        url,           // 单个URL
			"urls":       []string{url}, // 同时提供数组格式
			"scan_mode":  scanMode,
			"threads":    threads,
			"timeout":    timeout,
			"confidence": confidence,
		})

	// 子域名发现
	case strings.Contains(toolName, "子域名"):
		// 优先使用前端参数，其次数据库配置，最后默认值
		threads := ""
		if t, ok := mergedParams["concurrent"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if t, ok := mergedParams["threads"]; ok && t != "" {
			threads = fmt.Sprintf("%v", t)
		} else if tool.Concurrency > 0 {
			threads = fmt.Sprintf("%d", tool.Concurrency)
		} else {
			threads = "50"
		}

		wordlist := "common" // 默认常用字典
		if w, ok := mergedParams["wordlist"]; ok && w != "" {
			wordlist = fmt.Sprintf("%v", w)
		}

		dnsServer := "8.8.8.8" // 默认DNS服务器
		if d, ok := mergedParams["dns_server"]; ok && d != "" {
			dnsServer = fmt.Sprintf("%v", d)
		}

		// 还要支持method参数
		method := "all" // 默认所有方法
		if m, ok := mergedParams["method"]; ok && m != "" {
			method = fmt.Sprintf("%v", m)
		}

		return mergeInternalParams(map[string]interface{}{
			"domain":     mergedParams["domain"],
			"method":     method,
			"wordlist":   wordlist,
			"threads":    threads,
			"dns_server": dnsServer,
		})

	// ICP备案查询
	case strings.Contains(toolName, "ICP"):
		// 智能识别查询类型
		query := ""
		if domainParam, ok := mergedParams["domain"].(string); ok && domainParam != "" {
			query = domainParam
		} else if inputParam, ok := mergedParams["input"].(string); ok && inputParam != "" {
			query = inputParam
		} else if queryParam, ok := mergedParams["query"].(string); ok && queryParam != "" {
			query = queryParam
		} else if queryValueParam, ok := mergedParams["query_value"].(string); ok && queryValueParam != "" {
			query = queryValueParam
		}

		// 自动识别查询类型
		queryType := "auto"
		if strings.Contains(query, ".") {
			queryType = "domain" // 包含点号，可能是域名
		} else if strings.Contains(query, "ICP") || strings.Contains(query, "备") {
			queryType = "icp_number" // 包含ICP或备，可能是备案号
		} else {
			queryType = "company" // 其他情况，默认为公司名
		}

		return mergeInternalParams(map[string]interface{}{
			"query_value": query,
			"query_type":  queryType,
			"search_mode": "comprehensive", // 默认综合模式
		})

	// 智能目标处理器
	case strings.Contains(toolName, "智能目标处理器"):
		extractUrls := true // 默认提取URL
		if e, ok := mergedParams["extract_urls"]; ok {
			if b, isBool := e.(bool); isBool {
				extractUrls = b
			}
		}

		normalize := true // 默认标准化
		if n, ok := mergedParams["normalize"]; ok {
			if b, isBool := n.(bool); isBool {
				normalize = b
			}
		}

		return mergeInternalParams(map[string]interface{}{
			"targets":      mergedParams["targets"],
			"extract_urls": extractUrls,
			"normalize":    normalize,
		})

	// 子公司查询
	case strings.Contains(toolName, "子公司"):
		// 支持单个字符串或多行字符串，映射为 company_name / company_names
		companyNames := []string{}
		// 兼容 input / targets / company_name(s)
		if name, ok := mergedParams["company_name"].(string); ok && strings.TrimSpace(name) != "" {
			companyNames = append(companyNames, strings.TrimSpace(name))
		} else if names, ok := mergedParams["company_names"].([]string); ok && len(names) > 0 {
			for _, n := range names {
				if s := strings.TrimSpace(n); s != "" {
					companyNames = append(companyNames, s)
				}
			}
		} else if input, ok := mergedParams["input"].(string); ok && strings.TrimSpace(input) != "" {
			// 多行转数组
			for _, line := range strings.Split(input, "\n") {
				if s := strings.TrimSpace(line); s != "" {
					companyNames = append(companyNames, s)
				}
			}
		} else if targets, ok := mergedParams["targets"].(string); ok && strings.TrimSpace(targets) != "" {
			for _, line := range strings.Split(targets, "\n") {
				if s := strings.TrimSpace(line); s != "" {
					companyNames = append(companyNames, s)
				}
			}
		}

		result := map[string]interface{}{}
		if len(companyNames) == 1 {
			result["company_name"] = companyNames[0]
		} else if len(companyNames) > 1 {
			result["company_names"] = companyNames
		}

		// 透传可选参数
		if mr, ok := mergedParams["min_holding_ratio"]; ok && fmt.Sprintf("%v", mr) != "" {
			result["min_holding_ratio"] = mr
		}
		if src, ok := mergedParams["sources"]; ok {
			result["sources"] = src
		}
		return mergeInternalParams(result)

	// URL资产构造器
	case strings.Contains(toolName, "URL资产构造器") || strings.Contains(toolName, "URL构造"):
		// 处理input字段，支持多行输入
		input := ""
		if inputParam, ok := mergedParams["input"].(string); ok {
			input = inputParam
		}

		addHttp := true // 默认添加http
		if h, ok := mergedParams["add_http"]; ok {
			if b, isBool := h.(bool); isBool {
				addHttp = b
			}
		}

		addHttps := true // 默认添加https
		if h, ok := mergedParams["add_https"]; ok {
			if b, isBool := h.(bool); isBool {
				addHttps = b
			}
		}

		removeDup := true // 默认去重
		if r, ok := mergedParams["remove_dup"]; ok {
			if b, isBool := r.(bool); isBool {
				removeDup = b
			}
		}

		return mergeInternalParams(map[string]interface{}{
			"targets":    strings.Split(input, "\n"), // 将多行输入转换为目标列表
			"add_http":   addHttp,
			"add_https":  addHttps,
			"remove_dup": removeDup,
		})

	// 智能文件泄露扫描
	case strings.Contains(toolName, "文件泄露"):
		// 把 input/urls/target/targets 中的文本统一转换为 urls 数组
		collect := func(s string) []string {
			s = strings.ReplaceAll(s, "\r\n", "\n")
			parts := strings.FieldsFunc(s, func(r rune) bool {
				return r == '\n' || r == ',' || r == ';' || r == ' ' || r == '\t'
			})
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p != "" {
					out = append(out, p)
				}
			}
			return out
		}

		urls := []string{}
		// urls 已经是 []string
		if arr, ok := mergedParams["urls"].([]string); ok && len(arr) > 0 {
			urls = append(urls, arr...)
		} else if s, ok := mergedParams["urls"].(string); ok && strings.TrimSpace(s) != "" {
			urls = collect(s)
		} else if input, ok := mergedParams["input"].(string); ok && strings.TrimSpace(input) != "" {
			urls = collect(input)
		} else if target, ok := mergedParams["target"].(string); ok && strings.TrimSpace(target) != "" {
			urls = collect(target)
		} else if targets, ok := mergedParams["targets"].(string); ok && strings.TrimSpace(targets) != "" {
			urls = collect(targets)
		}

		result := map[string]interface{}{
			"urls": urls,
		}
		// 透传扫描选项（若前端传了就带上）
		if sm, ok := mergedParams["scan_modes"]; ok {
			result["scan_modes"] = sm
		}
		if md, ok := mergedParams["max_depth"]; ok {
			result["max_depth"] = md
		}
		if mw, ok := mergedParams["max_workers"]; ok {
			result["max_workers"] = mw
		}
		if vf, ok := mergedParams["verify_files"]; ok {
			result["verify_files"] = vf
		}
		return mergeInternalParams(result)

	// 漏洞扫描（Nuclei等）
	case strings.Contains(toolName, "漏洞扫描") || strings.Contains(toolName, "POC") || strings.Contains(toolName, "Vuln") || strings.Contains(toolName, "Nuclei"):
		scanLevel := "medium" // 默认中级扫描
		if sl, ok := mergedParams["scan_level"]; ok && sl != "" {
			scanLevel = fmt.Sprintf("%v", sl)
		}

		verifyMode := "safe" // 默认安全模式
		if vm, ok := mergedParams["verify_mode"]; ok && vm != "" {
			verifyMode = fmt.Sprintf("%v", vm)
		}

		timeout := "1800" // 默认1800秒超时（Nuclei扫描较慢）
		if t, ok := mergedParams["timeout"]; ok && t != "" {
			timeout = fmt.Sprintf("%v", t)
		}

		// 🔥 修复：支持多种输入参数名（target/input/url/urls）
		target := ""
		if t, ok := mergedParams["target"].(string); ok && t != "" {
			target = t
		} else if t, ok := mergedParams["input"].(string); ok && t != "" {
			target = t
		} else if t, ok := mergedParams["url"].(string); ok && t != "" {
			target = t
		} else if t, ok := mergedParams["urls"].(string); ok && t != "" {
			target = t
		}

		result := map[string]interface{}{
			"target":      target,
			"scan_level":  scanLevel,
			"verify_mode": verifyMode,
			"timeout":     timeout,
		}

		// 🔥 透传 Nuclei 特有参数
		if scanMode, ok := mergedParams["scan_mode"]; ok {
			result["scan_mode"] = scanMode
		}
		if fingerprints, ok := mergedParams["fingerprints"]; ok {
			result["fingerprints"] = fingerprints
		}
		if severity, ok := mergedParams["severity"]; ok {
			result["severity"] = severity
		}
		if templates, ok := mergedParams["templates"]; ok {
			result["templates"] = templates
		}
		if rateLimit, ok := mergedParams["rate_limit"]; ok {
			result["rate_limit"] = rateLimit
		}
		if bulkSize, ok := mergedParams["bulk_size"]; ok {
			result["bulk_size"] = bulkSize
		}
		if concurrency, ok := mergedParams["concurrency"]; ok {
			result["concurrency"] = concurrency
		}

		return result

	// 主域名搜集 (ICP备案查询等)
	case strings.Contains(toolName, "主域名") || strings.Contains(toolName, "域名搜集"):
		searchDepth := "3" // 默认搜索深度
		if sd, ok := mergedParams["search_depth"]; ok && sd != "" {
			searchDepth = fmt.Sprintf("%v", sd)
		}

		maxResults := "100" // 默认最大结果数
		if mr, ok := mergedParams["max_results"]; ok && mr != "" {
			maxResults = fmt.Sprintf("%v", mr)
		}

		return mergeInternalParams(map[string]interface{}{
			"query":        mergedParams["query"],
			"query_value":  mergedParams["query_value"],
			"search_depth": searchDepth,
			"max_results":  maxResults,
		})

	// 其他工具类型通用处理
	case strings.Contains(toolName, "其他") || strings.Contains(toolName, "工具"):
		// 优先使用前端参数，其次数据库配置，最后默认值（外部工具通常是总体超时）
		timeout := ""
		if t, ok := mergedParams["timeout"]; ok && t != "" {
			timeout = fmt.Sprintf("%v", t)
		} else if tool.Timeout > 0 {
			timeout = fmt.Sprintf("%d", tool.Timeout)
		} else {
			timeout = "300" // 外部工具兜底给 5 分钟
		}

		outputFormat := "text" // 默认文本格式
		if of, ok := mergedParams["output_format"]; ok && of != "" {
			outputFormat = fmt.Sprintf("%v", of)
		}

		maxExecutionTime := "10" // 默认10分钟
		if met, ok := mergedParams["max_execution_time"]; ok && met != "" {
			maxExecutionTime = fmt.Sprintf("%v", met)
		}

		return mergeInternalParams(map[string]interface{}{
			"input":              mergedParams["input"],
			"target":             mergedParams["target"],
			"timeout":            timeout,
			"output_format":      outputFormat,
			"max_execution_time": maxExecutionTime,
		})

	default:
		// 对于未知工具，直接返回原参数
		fmt.Printf("⚠️ [参数简化] 未知工具类型: %s, 返回原参数\n", toolName)
		return mergeInternalParams(mergedParams)
	}
}

// DebugConfigUpdateRequest 调试配置更新请求
type DebugConfigUpdateRequest struct {
	OutputType    *string `json:"output_type"`    // 输出类型：stdout 或 file
	ExtractRegex  *string `json:"extract_regex"`  // 提取正则表达式
	ExtractColumn *string `json:"extract_column"` // 提取列（用于文件输出）
	FileFormat    *string `json:"file_format"`    // 文件格式：csv、json、txt
}

// UpdateToolDebugConfig 更新工具调试配置（只更新调试相关字段）
func (h *ToolExecutionHandler) UpdateToolDebugConfig(c *gin.Context) {
	idParam := c.Param("id")
	id, err := parsePositiveToolID(idParam)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的工具ID",
			"error":   "工具ID必须是正整数",
		})
		return
	}

	var tool models.Tool

	// 查询工具是否存在
	if err := h.DB.First(&tool, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "工具不存在",
			"error":   err.Error(),
		})
		return
	}

	var req DebugConfigUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	log.Printf("📝 更新工具调试配置 - 工具ID: %d, 工具名: %s", id, tool.Name)
	log.Printf("📝 请求数据: %+v", req)

	// 构建更新字段映射（只更新非空字段）
	updates := make(map[string]interface{})

	if req.OutputType != nil {
		updates["output_type"] = *req.OutputType
		log.Printf("  - 更新 output_type: %s", *req.OutputType)
	}

	if req.ExtractRegex != nil {
		updates["extract_regex"] = *req.ExtractRegex
		log.Printf("  - 更新 extract_regex: %s", *req.ExtractRegex)
	}

	if req.ExtractColumn != nil {
		updates["extract_column"] = *req.ExtractColumn
		log.Printf("  - 更新 extract_column: %s", *req.ExtractColumn)
	}

	if req.FileFormat != nil {
		updates["file_format"] = *req.FileFormat
		log.Printf("  - 更新 file_format: %s", *req.FileFormat)
	}

	// 使用 Updates 方法只更新指定字段
	if err := h.DB.Model(&tool).Updates(updates).Error; err != nil {
		log.Printf("❌ 更新调试配置失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "更新调试配置失败",
			"error":   err.Error(),
		})
		return
	}

	log.Printf("✅ 工具 [%s] 调试配置更新成功", tool.Name)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "调试配置更新成功",
		"data": gin.H{
			"id":             tool.ID,
			"name":           tool.Name,
			"output_type":    req.OutputType,
			"extract_regex":  req.ExtractRegex,
			"extract_column": req.ExtractColumn,
			"file_format":    req.FileFormat,
		},
	})
}
