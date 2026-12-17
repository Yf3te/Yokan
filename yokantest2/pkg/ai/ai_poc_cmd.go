package ai

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// 直接从命令行调用AI生成POC
func GeneratePocFromCommand() {
	// 定义命令行参数
	httpRequestFile := flag.String("request", "", "HTTP请求包文件路径")
	responseFile := flag.String("response", "", "响应内容文件路径")
	fingerprintsStr := flag.String("fingerprints", "", "指纹信息，逗号分隔")
	vulnDescription := flag.String("desc", "", "漏洞描述")
	verifySteps := flag.String("verify", "", "验证步骤")
	output := flag.String("output", "", "输出文件路径 (不提供则输出到标准输出)")

	// 解析命令行参数
	flag.Parse()

	// 验证必要参数
	if *httpRequestFile == "" {
		fmt.Println("错误: 必须提供HTTP请求包文件 (-request)")
		flag.Usage()
		os.Exit(1)
	}

	if *vulnDescription == "" {
		fmt.Println("错误: 必须提供漏洞描述 (-desc)")
		flag.Usage()
		os.Exit(1)
	}

	// 读取HTTP请求文件
	httpRequestBytes, err := os.ReadFile(*httpRequestFile)
	if err != nil {
		fmt.Printf("读取HTTP请求文件失败: %v\n", err)
		os.Exit(1)
	}
	httpRequest := string(httpRequestBytes)

	// 读取响应文件（如果提供）
	var responseData string
	if *responseFile != "" {
		responseBytes, err := os.ReadFile(*responseFile)
		if err != nil {
			fmt.Printf("读取响应文件失败: %v\n", err)
			os.Exit(1)
		}
		responseData = string(responseBytes)
	}

	// 解析指纹
	var fingerprints []string
	if *fingerprintsStr != "" {
		fingerprints = strings.Split(*fingerprintsStr, ",")
		for i := range fingerprints {
			fingerprints[i] = strings.TrimSpace(fingerprints[i])
		}
	}

	// 创建AI客户端
	client := NewClient("")

	// 创建POC请求
	pocReq := PocRequest{
		HttpRequest:     httpRequest,
		ResponseData:    responseData,
		Fingerprints:    fingerprints,
		VulnDescription: *vulnDescription,
		VerifySteps:     *verifySteps,
	}

	fmt.Println("正在向AI发送请求，生成POC...")

	// 调用AI生成POC
	result, err := client.GeneratePoc(pocReq)
	if err != nil {
		fmt.Printf("生成POC失败: %v\n", err)
		os.Exit(1)
	}

	// 输出结果
	if *output == "" {
		// 输出到标准输出
		fmt.Println("\n=== POC生成成功 ===")
		fmt.Printf("名称: %s\n", result.Name)
		fmt.Printf("描述: %s\n", result.Description)
		fmt.Printf("置信度: %.2f\n", result.Confidence)
		fmt.Println("\nYAML内容:")
		fmt.Println(strings.Repeat("-", 80))
		fmt.Println(result.PocYaml)
		fmt.Println(strings.Repeat("-", 80))
	} else {
		// 输出到文件
		outputData := fmt.Sprintf("# %s\n# %s\n# 置信度: %.2f\n\n%s",
			result.Name, result.Description, result.Confidence, result.PocYaml)
		err = os.WriteFile(*output, []byte(outputData), 0644)
		if err != nil {
			fmt.Printf("写入输出文件失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("POC已成功生成并保存至: %s\n", *output)
	}
}

// 直接使用提供的内容生成POC（可以被其他程序调用）
func GeneratePocDirect(httpRequest, responseData, vulnDescription, verifySteps string, fingerprints []string) (string, error) {
	// 创建AI客户端
	client := NewClient("")

	// 创建POC请求
	pocReq := PocRequest{
		HttpRequest:     httpRequest,
		ResponseData:    responseData,
		Fingerprints:    fingerprints,
		VulnDescription: vulnDescription,
		VerifySteps:     verifySteps,
	}

	// 调用AI生成POC
	result, err := client.GeneratePoc(pocReq)
	if err != nil {
		return "", err
	}

	// 返回YAML内容
	return result.PocYaml, nil
}
