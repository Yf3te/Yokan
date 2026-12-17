package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"os"
	"strings"
	"time"

	"yokantest2/pkg/ai"
)

// loadDeepSeekAPIKeyFromConfig 从配置文件读取 DeepSeek API Key
func loadDeepSeekAPIKeyFromConfig() string {
	configFile := "data/global-config.json"
	data, err := os.ReadFile(configFile)
	if err != nil {
		return ""
	}

	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		return ""
	}

	if deepseek, ok := config["deepseek"].(map[string]interface{}); ok {
		if apiKey, ok := deepseek["api_key"].(string); ok && apiKey != "" {
			return apiKey
		}
	}
	return ""
}

func main() {
	// 设置命令行参数
	httpFile := flag.String("request", "", "HTTP请求文件路径或直接输入请求")
	responseFile := flag.String("response", "", "HTTP响应文件路径或直接输入响应")
	fingerprintStr := flag.String("fingerprints", "", "指纹信息，以逗号分隔")
	vulnDesc := flag.String("desc", "", "漏洞描述")
	verifySteps := flag.String("steps", "", "验证步骤")
	outputFile := flag.String("output", "", "输出文件路径")
	apiKey := flag.String("key", "", "DeepSeek API密钥")

	flag.Parse()

	// 🔥 设置API密钥：优先命令行参数，其次配置文件
	if *apiKey != "" {
		os.Setenv("DEEPSEEK_API_KEY", *apiKey)
	} else {
		// 从配置文件读取
		configKey := loadDeepSeekAPIKeyFromConfig()
		if configKey != "" {
			os.Setenv("DEEPSEEK_API_KEY", configKey)
			fmt.Println("✅ 从配置文件加载 DeepSeek API Key")
		} else {
			fmt.Println("⚠️ 未找到 DeepSeek API Key，请在全局配置中设置或使用 -key 参数")
		}
	}

	// 设置API基础URL
	if baseURL := os.Getenv("DEEPSEEK_API_BASE_URL"); baseURL == "" {
		os.Setenv("DEEPSEEK_API_BASE_URL", "https://api.deepseek.com/v1")
	}

	// 启用调试模式
	os.Setenv("AI_DEBUG", "true")
	os.Setenv("AI_LOG_ENABLED", "true")

	// 确保目录存在
	ensureDirExists("logs")

	// 读取HTTP请求
	var httpRequest string
	if *httpFile != "" {
		content, err := readFileOrInput(*httpFile)
		if err != nil {
			fmt.Printf("读取HTTP请求失败: %v\n", err)
			os.Exit(1)
		}
		httpRequest = content
	} else {
		fmt.Println("请输入HTTP请求 (以空行结束):")
		httpRequest = readMultilineInput()
	}

	// 读取响应内容
	var responseData string
	if *responseFile != "" {
		content, err := readFileOrInput(*responseFile)
		if err != nil {
			fmt.Printf("读取响应失败: %v\n", err)
		} else {
			responseData = content
		}
	}

	// 读取漏洞描述
	if *vulnDesc == "" {
		fmt.Println("请输入漏洞描述:")
		*vulnDesc = readSingleLineInput()
	}

	// 解析指纹
	fingerprints := []string{}
	if *fingerprintStr != "" {
		for _, fp := range strings.Split(*fingerprintStr, ",") {
			fingerprints = append(fingerprints, strings.TrimSpace(fp))
		}
	}

	// 创建AI客户端
	client := ai.NewClient("")
	client.Debug = true

	// 准备请求参数
	fmt.Println("正在生成POC...")
	pocReq := ai.PocRequest{
		HttpRequest:     httpRequest,
		ResponseData:    responseData,
		Fingerprints:    fingerprints,
		VulnDescription: *vulnDesc,
		VerifySteps:     *verifySteps,
	}

	// 调用AI生成POC
	startTime := time.Now()
	pocResult, err := client.GeneratePoc(pocReq)
	if err != nil {
		fmt.Printf("POC生成失败: %v\n", err)
		os.Exit(1)
	}

	// 输出结果
	duration := time.Since(startTime)
	fmt.Printf("\n=== POC生成成功 (耗时: %.2f秒) ===\n", duration.Seconds())
	fmt.Printf("名称: %s\n", pocResult.Name)
	fmt.Printf("描述: %s\n", pocResult.Description)
	fmt.Printf("置信度: %.2f\n\n", pocResult.Confidence)

	fmt.Println("--- YAML内容 ---")
	fmt.Println(pocResult.PocYaml)
	fmt.Println("----------------")

	// 保存到文件
	if *outputFile != "" {
		if err := saveToFile(*outputFile, pocResult.PocYaml); err != nil {
			fmt.Printf("保存文件失败: %v\n", err)
		} else {
			fmt.Printf("\nPOC已保存至: %s\n", *outputFile)
		}
	} else {
		// 默认保存到当前目录
		defaultFile := fmt.Sprintf("%s.yaml", strings.ReplaceAll(pocResult.Name, " ", "_"))
		if err := saveToFile(defaultFile, pocResult.PocYaml); err != nil {
			fmt.Printf("保存文件失败: %v\n", err)
		} else {
			fmt.Printf("\nPOC已保存至: %s\n", defaultFile)
		}
	}
}

// readFileOrInput 读取文件或直接返回输入内容
func readFileOrInput(fileOrContent string) (string, error) {
	// 检查是否是文件路径
	if _, err := os.Stat(fileOrContent); err == nil {
		content, err := ioutil.ReadFile(fileOrContent)
		if err != nil {
			return "", err
		}
		return string(content), nil
	}

	// 不是文件，直接返回内容
	return fileOrContent, nil
}

// readMultilineInput 读取多行输入直到空行
func readMultilineInput() string {
	scanner := bufio.NewScanner(os.Stdin)
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// readSingleLineInput 读取单行输入
func readSingleLineInput() string {
	scanner := bufio.NewScanner(os.Stdin)
	if scanner.Scan() {
		return scanner.Text()
	}
	return ""
}

// saveToFile 保存内容到文件
func saveToFile(filename, content string) error {
	return ioutil.WriteFile(filename, []byte(content), 0644)
}

// ensureDirExists 确保目录存在
func ensureDirExists(dir string) {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		os.MkdirAll(dir, 0755)
	}
}
