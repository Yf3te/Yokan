package pipeline

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

// PipelineExecutor 管道执行器
type PipelineExecutor struct {
	converter *DataConverter
}

// NewPipelineExecutor 创建管道执行器
func NewPipelineExecutor() *PipelineExecutor {
	return &PipelineExecutor{
		converter: NewDataConverter(),
	}
}

// ExecuteChain 执行工具链
func (pe *PipelineExecutor) ExecuteChain(ctx context.Context, chain *models.ExploitChain, initialInput *PipelineData) (*ChainResult, error) {
	result := &ChainResult{
		ChainID:   chain.ID,
		ChainName: chain.Name,
		Steps:     make([]StepResult, 0),
		StartTime: time.Now(),
		Status:    "running",
	}

	// 当前数据流
	currentData := initialInput

	// 按顺序执行每个步骤
	for i, step := range chain.Steps {
		if !step.Enabled {
			continue // 跳过禁用的步骤
		}

		stepResult := StepResult{
			StepID:    step.ID,
			StepName:  step.Name,
			StepOrder: i + 1,
			StartTime: time.Now(),
			Status:    "running",
		}

		// 执行步骤
		stepOutput, err := pe.executeStep(ctx, &step, currentData)
		stepResult.EndTime = time.Now()
		stepResult.Duration = stepResult.EndTime.Sub(stepResult.StartTime)

		if err != nil {
			stepResult.Status = "failed"
			stepResult.Error = err.Error()
			result.Steps = append(result.Steps, stepResult)
			result.Status = "failed"
			result.Error = fmt.Sprintf("步骤 %s 执行失败: %v", step.Name, err)
			break
		}

		stepResult.Status = "completed"
		stepResult.InputData = currentData
		stepResult.OutputData = stepOutput
		stepResult.OutputCount = len(stepOutput.Data)

		result.Steps = append(result.Steps, stepResult)

		// 更新当前数据流为步骤输出
		currentData = stepOutput
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime)
	result.FinalOutput = currentData

	if result.Status != "failed" {
		result.Status = "completed"
	}

	return result, nil
}

// executeStep 执行单个步骤
func (pe *PipelineExecutor) executeStep(ctx context.Context, step *models.ExploitChainStep, input *PipelineData) (*PipelineData, error) {
	// 这里需要根据步骤的工具ID获取工具信息
	// 暂时使用模拟逻辑

	// 模拟工具执行
	toolOutput, err := pe.simulateToolExecution(step, input)
	if err != nil {
		return nil, err
	}

	// 解析工具输出
	toolName := step.Name // 使用步骤名称作为工具名称
	if step.Tool != nil {
		toolName = step.Tool.Name // 如果有关联的工具，使用工具名称
	}
	outputType := pe.inferOutputType(toolName)
	outputData, err := pe.converter.ExtractDataFromOutput(toolOutput, outputType, "")
	if err != nil {
		return nil, fmt.Errorf("解析工具输出失败: %v", err)
	}

	return outputData, nil
}

// simulateToolExecution 模拟工具执行
func (pe *PipelineExecutor) simulateToolExecution(step *models.ExploitChainStep, input *PipelineData) (string, error) {
	// 获取工具名称
	toolName := step.Name
	if step.Tool != nil {
		toolName = step.Tool.Name
	}

	// 根据工具类型生成模拟输出
	switch {
	case strings.Contains(strings.ToLower(toolName), "subdomain"):
		return pe.generateSubdomainOutput(input), nil
	case strings.Contains(strings.ToLower(toolName), "port"):
		return pe.generatePortScanOutput(input), nil
	case strings.Contains(strings.ToLower(toolName), "finger"):
		return pe.generateFingerprintOutput(input), nil
	case strings.Contains(strings.ToLower(toolName), "vuln"):
		return pe.generateVulnOutput(input), nil
	default:
		return "模拟工具输出结果", nil
	}
}

// 生成模拟输出的辅助函数
func (pe *PipelineExecutor) generateSubdomainOutput(input *PipelineData) string {
	output := []string{}
	for _, item := range input.Data {
		if domain, ok := item["domain"].(string); ok {
			output = append(output, fmt.Sprintf("www.%s", domain))
			output = append(output, fmt.Sprintf("mail.%s", domain))
			output = append(output, fmt.Sprintf("ftp.%s", domain))
		}
	}
	return strings.Join(output, "\n")
}

func (pe *PipelineExecutor) generatePortScanOutput(input *PipelineData) string {
	output := []string{}
	for _, item := range input.Data {
		if ip, ok := item["ip"].(string); ok {
			output = append(output, fmt.Sprintf("%s:80 open", ip))
			output = append(output, fmt.Sprintf("%s:443 open", ip))
			output = append(output, fmt.Sprintf("%s:22 open", ip))
		}
	}
	return strings.Join(output, "\n")
}

func (pe *PipelineExecutor) generateFingerprintOutput(input *PipelineData) string {
	output := []string{}
	for _, item := range input.Data {
		if url, ok := item["url"].(string); ok {
			output = append(output, fmt.Sprintf("%s -> Apache/2.4.41", url))
			output = append(output, fmt.Sprintf("%s -> PHP/7.4.3", url))
		}
	}
	return strings.Join(output, "\n")
}

func (pe *PipelineExecutor) generateVulnOutput(input *PipelineData) string {
	output := []string{}
	for _, item := range input.Data {
		if url, ok := item["url"].(string); ok {
			output = append(output, fmt.Sprintf("%s -> CVE-2021-44228 (Critical)", url))
		}
	}
	return strings.Join(output, "\n")
}

// inferOutputType 推断工具输出类型
func (pe *PipelineExecutor) inferOutputType(toolName string) DataType {
	toolName = strings.ToLower(toolName)
	switch {
	case strings.Contains(toolName, "subdomain"):
		return DataTypeSubdomain
	case strings.Contains(toolName, "port"):
		return DataTypePort
	case strings.Contains(toolName, "finger"):
		return DataTypeFingerprint
	case strings.Contains(toolName, "vuln"):
		return DataTypeVuln
	case strings.Contains(toolName, "url"):
		return DataTypeURL
	default:
		return DataTypeMixed
	}
}

// executeRealTool 执行真实工具（未来实现）
func (pe *PipelineExecutor) executeRealTool(ctx context.Context, tool *models.Tool, input *PipelineData) (string, error) {
	// 构建工具命令
	command := pe.buildToolCommand(tool, input)

	// 执行命令
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	proxyEnv, _, proxyErr := utils.ResolveManagedProxyEnvironment(nil, utils.ProxyClassTargetProbe)
	if proxyErr != nil {
		return "", fmt.Errorf("管道工具代理配置无效，已阻止直连: %w", proxyErr)
	}
	cmd.Env = utils.MergeEnvironment(os.Environ(), proxyEnv)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("工具执行失败: %v, 输出: %s", err, string(output))
	}

	return string(output), nil
}

// buildToolCommand 构建工具执行命令
func (pe *PipelineExecutor) buildToolCommand(tool *models.Tool, input *PipelineData) string {
	command := tool.Command

	// 替换命令中的变量
	for _, item := range input.Data {
		for key, value := range item {
			placeholder := fmt.Sprintf("{%s}", key)
			if valueStr, ok := value.(string); ok {
				command = strings.ReplaceAll(command, placeholder, valueStr)
			}
		}
	}

	return command
}

// ChainResult 链执行结果
type ChainResult struct {
	ChainID     string        `json:"chain_id"`
	ChainName   string        `json:"chain_name"`
	Steps       []StepResult  `json:"steps"`
	StartTime   time.Time     `json:"start_time"`
	EndTime     time.Time     `json:"end_time"`
	Duration    time.Duration `json:"duration"`
	Status      string        `json:"status"` // running, completed, failed
	Error       string        `json:"error,omitempty"`
	FinalOutput *PipelineData `json:"final_output"`
}

// StepResult 步骤执行结果
type StepResult struct {
	StepID      string        `json:"step_id"`
	StepName    string        `json:"step_name"`
	StepOrder   int           `json:"step_order"`
	StartTime   time.Time     `json:"start_time"`
	EndTime     time.Time     `json:"end_time"`
	Duration    time.Duration `json:"duration"`
	Status      string        `json:"status"` // running, completed, failed
	Error       string        `json:"error,omitempty"`
	InputData   *PipelineData `json:"input_data"`
	OutputData  *PipelineData `json:"output_data"`
	OutputCount int           `json:"output_count"`
}
