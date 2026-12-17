package ai

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

const (
	// 官方推荐使用的DeepSeek API地址
	DeepseekAPIURL = "https://api.deepseek.com/v1/chat/completions"
	// 备用API地址(仅作为fallback)
	DeepseekAPIURLAlternative = "https://api.deepseek.ai/v1/chat/completions"
	DeepseekAPIURLDirect      = "https://deepseek-api.deepseek.ai/v1/chat/completions"
	// 智谱AI API地址
	ZhipuAPIURL    = "https://open.bigmodel.cn/api/paas/v4/chat/completions"
	DefaultTimeout = 30 * time.Second
	LogFile        = "ai_debug.log"
)

// AIProvider AI提供商类型
type AIProvider string

const (
	ProviderDeepSeek AIProvider = "deepseek"
	ProviderZhipu    AIProvider = "zhipu"
)

// Client 是AI API客户端
type Client struct {
	APIKey       string
	BaseURL      string
	HTTPClient   *http.Client
	SystemPrompt string
	Logger       *log.Logger
	Debug        bool
	// 智谱AI配置
	ZhipuAPIKey  string
	ZhipuBaseURL string
	// 当前使用的提供商
	CurrentProvider AIProvider
	// DeepSeek是否可用（用于记录额度状态）
	DeepSeekAvailable bool
}

// Message 表示聊天消息
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatRequest 表示聊天请求
type ChatRequest struct {
	Model     string    `json:"model"`
	Messages  []Message `json:"messages"`
	MaxTokens int       `json:"max_tokens,omitempty"`
}

// ChatResponse 表示聊天响应
type ChatResponse struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int    `json:"created"`
	Choices []struct {
		Message      Message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

// NewClient 创建新的AI客户端
func NewClient(apiKey string) *Client {
	return NewClientWithZhipu(apiKey, "", "")
}

// NewClientWithZhipu 创建支持智谱AI fallback的客户端
func NewClientWithZhipu(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL string) *Client {
	// 如果未提供DeepSeek API密钥，尝试从环境变量读取
	if deepseekAPIKey == "" {
		deepseekAPIKey = os.Getenv("DEEPSEEK_API_KEY")
	}
	// 如果未提供智谱API密钥，尝试从环境变量读取
	if zhipuAPIKey == "" {
		zhipuAPIKey = os.Getenv("ZHIPU_API_KEY")
	}
	// 智谱默认URL
	if zhipuBaseURL == "" {
		zhipuBaseURL = ZhipuAPIURL
	}

	// 创建日志文件
	f, err := os.OpenFile(LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("无法创建日志文件: %v", err)
	}

	// 创建多输出日志记录器
	logger := log.New(io.MultiWriter(os.Stdout, f), "[AI] ", log.LstdFlags)
	logger.Println("初始化AI客户端（支持智谱AI fallback）")
	logger.Printf("DeepSeek API密钥长度: %d", len(deepseekAPIKey))
	logger.Printf("智谱AI API密钥长度: %d", len(zhipuAPIKey))
	logger.Println("按照官方建议，优先使用 api.deepseek.com 域名")
	logger.Printf("官方推荐API URL: %s", DeepseekAPIURL)
	logger.Printf("智谱AI API URL: %s", zhipuBaseURL)
	logger.Printf("API超时设置: %v", DefaultTimeout*2)

	// 创建带有更长超时的HTTP客户端
	// 使用自定义解析器，避免本地hosts文件干扰
	dialer := &net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
		DualStack: true,
	}

	// 使用Google DNS作为备用DNS服务器
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, "8.8.8.8:53")
		},
	}

	baseTransport := &http.Transport{
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  false,
		MaxConnsPerHost:     5,
		MaxIdleConnsPerHost: 5,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		// 使用自定义Dial函数，配合自定义解析器
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			// 对DeepSeek API域名使用谷歌DNS解析
			if host == "api.deepseek.com" || host == "api.deepseek.ai" || host == "deepseek-api.deepseek.ai" {
				logger.Printf("对域名使用谷歌DNS解析: %s", host)
				ips, err := resolver.LookupIP(ctx, "ip4", host)
				if err != nil {
					logger.Printf("谷歌DNS解析失败: %s - %v", host, err)
					// 不再回退到硬编码IP，而是使用系统默认DNS
					return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
				} else if len(ips) > 0 {
					logger.Printf("谷歌DNS解析成功: %s -> %v", host, ips[0])
					// 保持使用域名，不直接用IP
				}
			}

			logger.Printf("尝试连接: %s:%s", host, port)
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false, // 使用域名，不需要跳过证书验证
		},
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		logger.Printf("代理配置无效，HTTP 请求将失败而不是回退直连: %v", err)
		return &Client{
			APIKey:            deepseekAPIKey,
			BaseURL:           DeepseekAPIURL,
			HTTPClient:        utils.NewFailingHTTPClient(DefaultTimeout*2, fmt.Errorf("AI客户端代理配置无效: %w", err)),
			SystemPrompt:      "你是安全专家，负责指纹到POC的智能映射和安全问题解答。",
			Logger:            logger,
			Debug:             true,
			ZhipuAPIKey:       zhipuAPIKey,
			ZhipuBaseURL:      zhipuBaseURL,
			CurrentProvider:   ProviderDeepSeek,
			DeepSeekAvailable: true,
		}
	}
	httpClient := &http.Client{
		Timeout:   DefaultTimeout * 2,
		Transport: transport,
	}

	logger.Printf("HTTP客户端超时: %v", httpClient.Timeout)
	logger.Println("HTTP传输配置已优化")

	return &Client{
		APIKey:            deepseekAPIKey,
		BaseURL:           DeepseekAPIURL,
		HTTPClient:        httpClient,
		SystemPrompt:      "你是安全专家，负责指纹到POC的智能映射和安全问题解答。",
		Logger:            logger,
		Debug:             true, // 默认开启调试模式
		ZhipuAPIKey:       zhipuAPIKey,
		ZhipuBaseURL:      zhipuBaseURL,
		CurrentProvider:   ProviderDeepSeek,
		DeepSeekAvailable: true,
	}
}

// SetZhipuConfig 设置智谱AI配置
func (c *Client) SetZhipuConfig(apiKey, baseURL string) {
	c.ZhipuAPIKey = apiKey
	if baseURL != "" {
		c.ZhipuBaseURL = baseURL
	} else {
		c.ZhipuBaseURL = ZhipuAPIURL
	}
	c.logDebug("智谱AI配置已更新，API密钥长度: %d", len(apiKey))
}

// logDebug 记录调试信息
func (c *Client) logDebug(format string, v ...interface{}) {
	if c.Debug {
		c.Logger.Printf(format, v...)
	}
}

// Ask 处理AI问答请求（支持智谱AI fallback）
func (c *Client) Ask(question string) (string, error) {
	c.logDebug("收到问题: %s", question[:min(50, len(question))])

	// 检查是否有可用的API密钥
	hasDeepSeek := c.APIKey != ""
	hasZhipu := c.ZhipuAPIKey != ""

	if !hasDeepSeek && !hasZhipu {
		errMsg := "API密钥为空，请在全局配置中设置 DeepSeek 或 智谱AI API Key"
		c.Logger.Println(errMsg)
		return "", fmt.Errorf("%s", errMsg)
	}

	// 如果DeepSeek可用且有密钥，先尝试DeepSeek
	if hasDeepSeek && c.DeepSeekAvailable {
		c.logDebug("🔵 尝试使用 DeepSeek API...")
		answer, err := c.askDeepSeek(question)
		if err == nil {
			return answer, nil
		}

		// 检查是否是额度不足错误
		if c.isQuotaExhaustedError(err) {
			c.Logger.Println("⚠️ DeepSeek 额度不足，切换到智谱AI...")
			c.DeepSeekAvailable = false // 标记DeepSeek不可用
		} else {
			c.logDebug("DeepSeek请求失败: %v", err)
		}
	}

	// 如果有智谱API密钥，尝试智谱AI
	if hasZhipu {
		c.logDebug("🟢 尝试使用 智谱AI API...")
		c.CurrentProvider = ProviderZhipu
		answer, err := c.askZhipu(question)
		if err == nil {
			return answer, nil
		}
		c.logDebug("智谱AI请求失败: %v", err)
		return "", fmt.Errorf("智谱AI请求失败: %v", err)
	}

	return "", fmt.Errorf("所有AI提供商都不可用")
}

// isQuotaExhaustedError 检查是否是额度不足错误
func (c *Client) isQuotaExhaustedError(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(err.Error())
	// DeepSeek额度不足的常见错误信息
	quotaKeywords := []string{
		"insufficient_quota",
		"quota exceeded",
		"rate limit",
		"402",
		"insufficient balance",
		"余额不足",
		"额度不足",
		"account_balance",
		"billing",
	}
	for _, keyword := range quotaKeywords {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	return false
}

// askDeepSeek 调用DeepSeek API
func (c *Client) askDeepSeek(question string) (string, error) {
	// 尝试不同的模型和API端点
	modelOptions := []string{"deepseek-chat", "deepseek-llm"}
	// 根据官方建议，优先使用 api.deepseek.com 域名
	apiURLOptions := []string{
		"https://api.deepseek.com/v1/chat/completions", // 官方推荐
		c.BaseURL,
		DeepseekAPIURLAlternative,
		DeepseekAPIURLDirect,
	}
	var lastErr error

	for _, apiURL := range apiURLOptions {
		for _, modelName := range modelOptions {
			c.logDebug("尝试DeepSeek API端点: %s, 模型: %s", apiURL, modelName)

			answer, err := c.doAPIRequest(apiURL, modelName, c.APIKey, question)
			if err == nil {
				c.CurrentProvider = ProviderDeepSeek
				return answer, nil
			}
			lastErr = err

			// 如果是额度不足错误，立即返回让上层处理fallback
			if c.isQuotaExhaustedError(err) {
				return "", err
			}
		}
	}

	return "", lastErr
}

// askZhipu 调用智谱AI API
func (c *Client) askZhipu(question string) (string, error) {
	c.logDebug("调用智谱AI API: %s", c.ZhipuBaseURL)

	// 智谱AI使用的模型
	modelOptions := []string{"glm-4-flash", "glm-4", "glm-3-turbo"}

	var lastErr error
	for _, modelName := range modelOptions {
		c.logDebug("尝试智谱AI模型: %s", modelName)

		answer, err := c.doAPIRequest(c.ZhipuBaseURL, modelName, c.ZhipuAPIKey, question)
		if err == nil {
			c.CurrentProvider = ProviderZhipu
			c.logDebug("✅ 智谱AI请求成功，使用模型: %s", modelName)
			return answer, nil
		}
		lastErr = err
		c.logDebug("智谱AI模型 %s 失败: %v", modelName, err)
	}

	return "", fmt.Errorf("智谱AI所有模型尝试都失败: %v", lastErr)
}

// doAPIRequest 执行API请求（通用方法）
func (c *Client) doAPIRequest(apiURL, modelName, apiKey, question string) (string, error) {
	// 构建请求
	req := ChatRequest{
		Model: modelName,
		Messages: []Message{
			{Role: "system", Content: c.SystemPrompt},
			{Role: "user", Content: question},
		},
	}

	// 序列化请求体
	reqBody, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("序列化请求失败: %v", err)
	}

	// 记录完整请求信息
	if c.Debug {
		c.logDebug("请求体: %s", string(reqBody))
	}

	// 创建HTTP请求
	c.Logger.Printf("构建HTTP请求到: %s", apiURL)

	httpReq, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return "", fmt.Errorf("创建HTTP请求失败: %v", err)
	}

	// 设置请求上下文和超时
	ctx, cancel := context.WithTimeout(context.Background(), DefaultTimeout)
	defer cancel()
	httpReq = httpReq.WithContext(ctx)

	// 设置请求头
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	c.logDebug("请求头设置完成")

	// 发送请求
	c.logDebug("发送请求到 %s，模型: %s", apiURL, modelName)
	start := time.Now()
	resp, err := c.HTTPClient.Do(httpReq)
	elapsed := time.Since(start)
	c.logDebug("请求耗时: %v", elapsed)

	if err != nil {
		errMsg := fmt.Sprintf("发送请求失败: %v", err)
		c.Logger.Println(errMsg)

		// 检查错误类型，提供更详细的诊断
		if netErr, ok := err.(net.Error); ok {
			if netErr.Timeout() {
				c.Logger.Println("网络超时错误，请检查网络连接和防火墙设置")
			} else {
				c.Logger.Println("网络连接错误，请检查网络连接和代理设置")
			}
		}

		return "", fmt.Errorf("%s", errMsg)
	}
	defer resp.Body.Close()
	c.logDebug("收到响应: 状态码=%d", resp.StatusCode)

	// 读取响应体
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("读取响应失败: %v", err)
	}

	// 记录完整响应
	c.logDebug("响应体: %s", string(bodyBytes))

	// 检查响应状态码
	if resp.StatusCode != http.StatusOK {
		errMsg := fmt.Sprintf("API响应错误 [%d]: %s", resp.StatusCode, string(bodyBytes))
		c.Logger.Println(errMsg)
		return "", fmt.Errorf("%s", errMsg)
	}

	// 解析响应
	var chatResp ChatResponse
	if err := json.Unmarshal(bodyBytes, &chatResp); err != nil {
		return "", fmt.Errorf("解析响应失败: %v", err)
	}

	// 提取回答
	if len(chatResp.Choices) > 0 {
		answer := chatResp.Choices[0].Message.Content
		c.logDebug("成功获取回答，长度: %d，使用模型: %s", len(answer), modelName)
		return answer, nil
	}

	return "", fmt.Errorf("没有收到有效的回答")
}

// GetCurrentProvider 获取当前使用的AI提供商
func (c *Client) GetCurrentProvider() AIProvider {
	return c.CurrentProvider
}

// IsDeepSeekAvailable 检查DeepSeek是否可用
func (c *Client) IsDeepSeekAvailable() bool {
	return c.DeepSeekAvailable
}

// ResetDeepSeekStatus 重置DeepSeek可用状态（用于手动重试）
func (c *Client) ResetDeepSeekStatus() {
	c.DeepSeekAvailable = true
	c.CurrentProvider = ProviderDeepSeek
	c.logDebug("DeepSeek状态已重置为可用")
}

// 设置系统提示词
func (c *Client) SetSystemPrompt(prompt string) {
	c.SystemPrompt = prompt
	c.logDebug("系统提示词已更新: %s", prompt[:min(50, len(prompt))])
}

// PocRequest 表示POC生成请求
type PocRequest struct {
	HttpRequest     string   `json:"http_request"`     // HTTP请求包
	ResponseData    string   `json:"response_data"`    // HTTP响应内容
	Fingerprints    []string `json:"fingerprints"`     // 指纹信息
	VulnDescription string   `json:"vuln_description"` // 漏洞描述
	VerifySteps     string   `json:"verify_steps"`     // 验证步骤
}

// PocResult 表示POC生成结果
type PocResult struct {
	Name         string   `json:"name"`         // POC名称
	Description  string   `json:"description"`  // POC描述
	PocYaml      string   `json:"poc_yaml"`     // POC的YAML内容
	Confidence   float32  `json:"confidence"`   // 置信度（0-1）
	Fingerprints []string `json:"fingerprints"` // 关联的指纹
}

// GeneratePoc 根据请求生成POC
func (c *Client) GeneratePoc(req PocRequest) (PocResult, error) {
	c.logDebug("收到POC生成请求: %s", req.VulnDescription)

	// 检查必要参数
	if req.HttpRequest == "" {
		errMsg := "HTTP请求包为空"
		c.Logger.Println(errMsg)
		return PocResult{}, fmt.Errorf("%s", errMsg)
	}

	if req.VulnDescription == "" {
		errMsg := "漏洞描述为空"
		c.Logger.Println(errMsg)
		return PocResult{}, fmt.Errorf("%s", errMsg)
	}

	// 构建提示
	prompt := `你是一个安全专家，擅长编写漏洞POC。请根据以下信息，生成一个有效的YAML格式POC：

HTTP请求包:
"""
` + req.HttpRequest + `
"""
`

	// 添加响应信息（如果有）
	if req.ResponseData != "" {
		prompt += `
响应内容:
"""
` + req.ResponseData + `
"""
`
	}

	// 添加指纹信息（如果有）
	if len(req.Fingerprints) > 0 {
		prompt += `
目标系统指纹:
- ` + strings.Join(req.Fingerprints, "\n- ") + `
`
	}

	// 添加漏洞描述
	prompt += `
漏洞描述:
` + req.VulnDescription + `
`

	// 添加验证步骤（如果有）
	if req.VerifySteps != "" {
		prompt += `
验证步骤:
` + req.VerifySteps + `
`
	}

	// 添加输出要求
	prompt += `
请生成一个标准的YAML格式POC，包含以下部分:
1. 基本信息（id, name, author等）
2. 漏洞描述和详情
3. 检测规则和payload
4. 验证逻辑

格式要求:
- 使用标准的YAML语法
- 遵循YAML的缩进规则
- 提供明确的漏洞检测逻辑

请直接输出YAML内容，不需要额外的解释。
`

	// 记录提示信息
	c.logDebug("构建的提示长度: %d", len(prompt))

	// 设置POC生成专用系统提示词
	originalPrompt := c.SystemPrompt
	c.SystemPrompt = "你是一个安全专家，擅长分析漏洞并生成精确的POC。请按照用户的要求，生成符合YAML格式的POC。"
	c.logDebug("临时系统提示词已设置")

	// 调用AI获取回答
	c.logDebug("开始调用AI生成POC")
	answer, err := c.Ask(prompt)

	// 恢复原始系统提示词
	c.SystemPrompt = originalPrompt
	c.logDebug("恢复原始系统提示词")

	if err != nil {
		errMsg := fmt.Sprintf("AI请求失败: %v", err)
		c.Logger.Println(errMsg)
		return PocResult{}, fmt.Errorf("%s", errMsg)
	}

	// 提取YAML内容（去掉可能的代码标记）
	pocYaml := answer
	pocYaml = strings.TrimPrefix(pocYaml, "```yaml")
	pocYaml = strings.TrimPrefix(pocYaml, "```")
	pocYaml = strings.TrimSuffix(pocYaml, "```")
	pocYaml = strings.TrimSpace(pocYaml)

	// 构建结果
	result := PocResult{
		Name:         "AI生成的POC",
		Description:  req.VulnDescription,
		PocYaml:      pocYaml,
		Confidence:   0.75,             // 默认置信度
		Fingerprints: req.Fingerprints, // 传递指纹信息
	}

	c.logDebug("POC生成成功，YAML长度: %d", len(pocYaml))
	return result, nil
}

// 辅助函数：返回两个整数中的较小值
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
