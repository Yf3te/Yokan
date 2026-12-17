package scheduler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"strings"
	"yokantest2/internal/models"
	"yokantest2/internal/worker"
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

type ToolManager struct {
	Tools []models.Tool
}

func (tm *ToolManager) GetToolByType(t string) *models.Tool {
	for _, tool := range tm.Tools {
		if tool.Module == t {
			return &tool
		}
	}
	return nil
}

func (tm *ToolManager) GetPocToolsByFingerprint(fp string) []models.Tool {
	var result []models.Tool
	for _, tool := range tm.Tools {
		// 检查工具模块是否为POC相关，并且名称或描述中包含指纹信息
		if tool.Module == "poc" || tool.Module == "漏洞利用" || tool.Module == "漏洞扫描" {
			// 简单的字符串匹配：检查工具名称、描述或参数中是否包含指纹信息
			if strings.Contains(strings.ToLower(tool.Name), strings.ToLower(fp)) ||
				strings.Contains(strings.ToLower(tool.Description), strings.ToLower(fp)) ||
				strings.Contains(strings.ToLower(tool.Parameters), strings.ToLower(fp)) {
				result = append(result, tool)
			}
		}
	}
	return result
}

func contains(arr []string, s string) bool {
	for _, v := range arr {
		if v == s {
			return true
		}
	}
	return false
}

type Scheduler struct {
	PyPool      *worker.PythonWorkerPool
	ToolManager *ToolManager
}

func NewScheduler(tm *ToolManager) *Scheduler {
	return &Scheduler{
		PyPool:      worker.NewPythonWorkerPool(),
		ToolManager: tm,
	}
}

func (s *Scheduler) HandleTask(task *models.Task) {
	// 1. 指纹识别
	fpTool := s.ToolManager.GetToolByType("fingerprint")
	fpResultStr, err := s.PyPool.RunTool(*fpTool, []string{task.Target})
	if err != nil {
		task.Status = "failed"
		task.Result = err.Error()
		return
	}
	var fpResults []models.FingerprintResult
	json.Unmarshal([]byte(fpResultStr), &fpResults)

	// 🔥 从配置文件读取 DeepSeek API Key
	apiKey := loadDeepSeekAPIKeyFromConfig()
	var allPocResults []string
	for _, fp := range fpResults {
		// 从指纹识别结果中提取指纹信息
		var fingerprintMatches []models.FingerprintMatch
		json.Unmarshal([]byte(fp.Fingerprints), &fingerprintMatches)

		for _, match := range fingerprintMatches {
			var pocTools []models.Tool
			if apiKey != "" {
				pocTools = s.GetPocToolsByFingerprintAI(match.Name, match.Category, apiKey)
			}
			if len(pocTools) == 0 {
				pocTools = s.ToolManager.GetPocToolsByFingerprint(match.Name)
			}
			for _, pocTool := range pocTools {
				pocResult, err := s.PyPool.RunTool(pocTool, []string{task.Target})
				if err == nil {
					allPocResults = append(allPocResults, pocResult)
				}
			}
		}
	}
	// 3. 汇总结果
	task.Result = strings.Join(allPocResults, "\n")
	task.Status = "finished"
}

func CallDeepSeek(prompt string, apiKey string) (string, error) {
	url := "https://api.deepseek.com/v1/chat/completions"
	reqBody := fmt.Sprintf(`{
		"model": "deepseek-chat",
		"messages": [
			{"role": "system", "content": "你是安全专家，负责指纹到POC的智能映射。"},
			{"role": "user", "content": "%s"}
		]
	}`, prompt)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer([]byte(reqBody)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// AI辅助指纹到POC映射
func (s *Scheduler) GetPocToolsByFingerprintAI(fp string, desc string, apiKey string) []models.Tool {
	prompt := fmt.Sprintf("已识别到指纹：%s，描述：%s，请推荐最适合的POC工具名（只返回工具名列表，逗号分隔）", fp, desc)
	aiResult, err := CallDeepSeek(prompt, apiKey)
	if err != nil {
		return nil
	}
	// 这里简单提取AI返回的工具名（实际可用正则或json解析）
	var toolNames []string
	// 假设AI返回：{"choices":[{"message":{"content":"poc_wordpress,poc_django"}}]}
	idx := strings.Index(aiResult, "content")
	if idx > 0 {
		left := strings.Index(aiResult[idx:], ":\"")
		right := strings.Index(aiResult[idx+left+2:], "\"")
		if left > 0 && right > 0 {
			names := aiResult[idx+left+2 : idx+left+2+right]
			toolNames = strings.Split(names, ",")
		}
	}
	return s.ToolManager.FindToolsByNames(toolNames)
}

func (tm *ToolManager) FindToolsByNames(names []string) []models.Tool {
	var result []models.Tool
	for _, n := range names {
		for _, t := range tm.Tools {
			if t.Name == strings.TrimSpace(n) {
				result = append(result, t)
			}
		}
	}
	return result
}
