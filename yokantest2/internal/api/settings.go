package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
	"yokantest2/internal/utils"

	"github.com/gin-gonic/gin"
)

type SettingsHandler struct {
	ConfigPath string
}

func NewSettingsHandler() *SettingsHandler {
	return &SettingsHandler{
		ConfigPath: filepath.Join("data", "global-config.json"),
	}
}

// ensureConfigDir 确保配置目录存在
func (s *SettingsHandler) ensureConfigDir() error {
	dir := filepath.Dir(s.ConfigPath)
	return os.MkdirAll(dir, 0755)
}

// GetGlobalConfig 获取全局配置
func (s *SettingsHandler) GetGlobalConfig(c *gin.Context) {
	// 检查配置文件是否存在
	if _, err := os.Stat(s.ConfigPath); os.IsNotExist(err) {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"data":    map[string]interface{}{},
		})
		return
	}

	// 读取配置文件
	configData, err := ioutil.ReadFile(s.ConfigPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "读取配置文件失败",
		})
		return
	}

	// 解析JSON
	var config map[string]interface{}
	if err := json.Unmarshal(configData, &config); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "解析配置文件失败",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    config,
	})
}

// SaveGlobalConfig 保存全局配置 - 支持配置合并
func (s *SettingsHandler) SaveGlobalConfig(c *gin.Context) {
	fmt.Printf("🌐 保存全局配置: %s %s\n", c.Request.Method, c.Request.URL.Path)

	var newData map[string]interface{}
	if err := c.ShouldBindJSON(&newData); err != nil {
		fmt.Printf("❌ JSON解析失败: %v\n", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的配置数据",
			"error":   err.Error(),
		})
		return
	}

	// 确保配置目录存在
	if err := s.ensureConfigDir(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建配置目录失败",
		})
		return
	}

	// 读取现有配置文件
	var existingConfig map[string]interface{}
	if _, err := os.Stat(s.ConfigPath); err == nil {
		// 配置文件存在，读取现有配置
		configData, err := ioutil.ReadFile(s.ConfigPath)
		if err != nil {
			fmt.Printf("⚠️ 读取现有配置失败: %v\n", err)
			existingConfig = make(map[string]interface{})
		} else {
			if err := json.Unmarshal(configData, &existingConfig); err != nil {
				fmt.Printf("⚠️ 解析现有配置失败: %v\n", err)
				existingConfig = make(map[string]interface{})
			}
		}
	} else {
		// 配置文件不存在，创建新的
		existingConfig = make(map[string]interface{})
		fmt.Printf("📝 创建新的全局配置文件\n")
	}

	// 合并配置：新配置覆盖现有配置的对应部分
	for key, value := range newData {
		// 🔥 深度合并：如果是map类型，进行深度合并
		if existingMap, ok := existingConfig[key].(map[string]interface{}); ok {
			if newMap, ok := value.(map[string]interface{}); ok {
				// 深度合并子配置
				for subKey, subValue := range newMap {
					existingMap[subKey] = subValue
				}
				existingConfig[key] = existingMap
			} else {
				existingConfig[key] = value
			}
		} else {
			existingConfig[key] = value
		}
	}

	// 将合并后的配置转换为JSON
	configBytes, err := json.MarshalIndent(existingConfig, "", "  ")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "序列化配置失败",
		})
		return
	}

	// 写入配置文件
	if err := ioutil.WriteFile(s.ConfigPath, configBytes, 0644); err != nil {
		fmt.Printf("❌ 保存配置文件失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "保存配置文件失败",
		})
		return
	}

	fmt.Printf("✅ 全局配置保存成功: %s（更新 %d 个配置段）\n", s.ConfigPath, len(newData))

	// 🔥 重置代理缓存，使新配置立即生效
	utils.ResetProxyCache()

	// 🔥 验证写入：立即读取文件确认保存成功
	verifyData, err := ioutil.ReadFile(s.ConfigPath)
	if err != nil {
		fmt.Printf("⚠️ 验证读取失败: %v\n", err)
	} else {
		var verifyConfig map[string]interface{}
		if err := json.Unmarshal(verifyData, &verifyConfig); err != nil {
			fmt.Printf("⚠️ 验证解析失败: %v\n", err)
		} else {
			fmt.Printf("✅ 全局配置写入校验通过（共 %d 个配置段）\n", len(verifyConfig))
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "配置保存成功",
	})
}

// TestAPIKey 测试各种 API Key 是否有效
func (s *SettingsHandler) TestAPIKey(c *gin.Context) {
	var req struct {
		Type   string `json:"type" binding:"required"` // fofa, hunter, quark, deepseek, zhipu
		APIKey string `json:"api_key"`
		Email  string `json:"email"` // FOFA 需要
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的请求参数",
		})
		return
	}

	var result gin.H

	switch req.Type {
	case "fofa":
		result = s.testFOFAKey(req.Email, req.APIKey)
	case "hunter":
		result = s.testHunterKey(req.APIKey)
	case "quark":
		result = s.testQuarkKey(req.APIKey)
	case "deepseek":
		result = s.testDeepSeekKey(req.APIKey)
	case "zhipu":
		result = s.testZhipuKey(req.APIKey)
	default:
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "不支持的 API 类型: " + req.Type,
		})
		return
	}

	c.JSON(http.StatusOK, result)
}

// testFOFAKey 测试 FOFA API Key
func (s *SettingsHandler) testFOFAKey(email, apiKey string) gin.H {
	if email == "" || apiKey == "" {
		return gin.H{"success": false, "message": "Email 和 API Key 不能为空"}
	}

	// FOFA 用户信息接口
	apiURL := fmt.Sprintf("https://fofa.info/api/v1/info/my?email=%s&key=%s", url.QueryEscape(email), url.QueryEscape(apiKey))

	client := utils.CreateHTTPClient(10 * time.Second)

	resp, err := client.Get(apiURL)
	if err != nil {
		return gin.H{"success": false, "message": "连接 FOFA 失败: " + err.Error()}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return gin.H{"success": false, "message": "解析响应失败"}
	}

	if errMsg, ok := result["error"].(bool); ok && errMsg {
		msg := "API Key 无效"
		if errStr, ok := result["errmsg"].(string); ok {
			msg = errStr
		}
		return gin.H{"success": false, "message": msg}
	}

	// 提取用户信息
	info := map[string]interface{}{}
	if email, ok := result["email"].(string); ok {
		info["email"] = email
	}
	if vip, ok := result["isvip"].(bool); ok {
		info["is_vip"] = vip
	}
	if fcoin, ok := result["fcoin"].(float64); ok {
		info["fcoin"] = int(fcoin)
	}

	return gin.H{"success": true, "message": "FOFA API Key 有效", "info": info}
}

// testHunterKey 测试 Hunter API Key
func (s *SettingsHandler) testHunterKey(apiKey string) gin.H {
	if apiKey == "" {
		return gin.H{"success": false, "message": "API Key 不能为空"}
	}

	// Hunter 用户信息接口
	apiURL := fmt.Sprintf("https://hunter.qianxin.com/openApi/search?api-key=%s&search=%s&page=1&page_size=1",
		url.QueryEscape(apiKey), base64.URLEncoding.EncodeToString([]byte("ip=1.1.1.1")))

	client := utils.CreateHTTPClient(10 * time.Second)

	resp, err := client.Get(apiURL)
	if err != nil {
		return gin.H{"success": false, "message": "连接 Hunter 失败: " + err.Error()}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return gin.H{"success": false, "message": "解析响应失败"}
	}

	code, _ := result["code"].(float64)
	if code != 200 {
		msg := "API Key 无效"
		if errMsg, ok := result["message"].(string); ok {
			msg = errMsg
		}
		return gin.H{"success": false, "message": msg}
	}

	// 提取配额信息
	info := map[string]interface{}{}
	if data, ok := result["data"].(map[string]interface{}); ok {
		if restQuota, ok := data["rest_quota"].(float64); ok {
			info["rest_quota"] = int(restQuota)
		}
	}

	return gin.H{"success": true, "message": "Hunter API Key 有效", "info": info}
}

// testQuarkKey 测试 360 Quark API Key
func (s *SettingsHandler) testQuarkKey(apiKey string) gin.H {
	if apiKey == "" {
		return gin.H{"success": false, "message": "API Key 不能为空"}
	}

	// Quake 用户信息接口
	apiURL := "https://quake.360.cn/api/v3/user/info"

	client := utils.CreateHTTPClient(10 * time.Second)

	req, _ := http.NewRequest("GET", apiURL, nil)
	req.Header.Set("X-QuakeToken", apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return gin.H{"success": false, "message": "连接 Quake 失败: " + err.Error()}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return gin.H{"success": false, "message": "解析响应失败"}
	}

	code, _ := result["code"].(float64)
	if code != 0 {
		msg := "API Key 无效"
		if errMsg, ok := result["message"].(string); ok {
			msg = errMsg
		}
		return gin.H{"success": false, "message": msg}
	}

	// 提取用户信息
	info := map[string]interface{}{}
	if data, ok := result["data"].(map[string]interface{}); ok {
		if credit, ok := data["credit"].(float64); ok {
			info["credit"] = int(credit)
		}
		if monthRemain, ok := data["month_remaining_credit"].(float64); ok {
			info["month_remaining"] = int(monthRemain)
		}
	}

	return gin.H{"success": true, "message": "Quake API Key 有效", "info": info}
}

// testDeepSeekKey 测试 DeepSeek API Key
func (s *SettingsHandler) testDeepSeekKey(apiKey string) gin.H {
	if apiKey == "" {
		return gin.H{"success": false, "message": "API Key 不能为空"}
	}

	// DeepSeek Chat API
	apiURL := "https://api.deepseek.com/v1/chat/completions"

	reqBody := map[string]interface{}{
		"model": "deepseek-chat",
		"messages": []map[string]string{
			{"role": "user", "content": "hi"},
		},
		"max_tokens": 5,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	client := utils.CreateHTTPClient(15 * time.Second)

	req, _ := http.NewRequest("POST", apiURL, bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return gin.H{"success": false, "message": "连接 DeepSeek 失败: " + err.Error()}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return gin.H{"success": false, "message": "解析响应失败"}
	}

	// 检查是否有错误
	if errObj, ok := result["error"].(map[string]interface{}); ok {
		msg := "API Key 无效"
		if errMsg, ok := errObj["message"].(string); ok {
			msg = errMsg
		}
		return gin.H{"success": false, "message": msg}
	}

	// 检查是否有有效响应
	if _, ok := result["choices"]; ok {
		info := map[string]interface{}{}
		if usage, ok := result["usage"].(map[string]interface{}); ok {
			info["usage"] = usage
		}
		return gin.H{"success": true, "message": "DeepSeek API Key 有效", "info": info}
	}

	return gin.H{"success": false, "message": "未知响应格式"}
}

// testZhipuKey 测试 智谱AI API Key
func (s *SettingsHandler) testZhipuKey(apiKey string) gin.H {
	if apiKey == "" {
		return gin.H{"success": false, "message": "API Key 不能为空"}
	}

	// 智谱AI Chat API
	apiURL := "https://open.bigmodel.cn/api/paas/v4/chat/completions"

	reqBody := map[string]interface{}{
		"model": "glm-4-flash",
		"messages": []map[string]string{
			{"role": "user", "content": "hi"},
		},
		"max_tokens": 5,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	client := utils.CreateHTTPClient(15 * time.Second)

	req, _ := http.NewRequest("POST", apiURL, bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return gin.H{"success": false, "message": "连接 智谱AI 失败: " + err.Error()}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return gin.H{"success": false, "message": "解析响应失败"}
	}

	// 检查是否有错误
	if errObj, ok := result["error"].(map[string]interface{}); ok {
		msg := "API Key 无效"
		if errMsg, ok := errObj["message"].(string); ok {
			msg = errMsg
		}
		return gin.H{"success": false, "message": msg}
	}

	// 检查是否有有效响应
	if _, ok := result["choices"]; ok {
		info := map[string]interface{}{}
		if usage, ok := result["usage"].(map[string]interface{}); ok {
			info["usage"] = usage
		}
		return gin.H{"success": true, "message": "智谱AI API Key 有效", "info": info}
	}

	return gin.H{"success": false, "message": "未知响应格式"}
}

// GetNdayFingerprints 获取Nday指纹库
func (s *SettingsHandler) GetNdayFingerprints(c *gin.Context) {
	// 指纹库文件路径
	fingerprintPath := filepath.Join("data", "nday_fingerprints.json")

	// 检查文件是否存在
	if _, err := os.Stat(fingerprintPath); os.IsNotExist(err) {
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "Nday指纹库文件不存在",
		})
		return
	}

	// 读取指纹库文件
	data, err := ioutil.ReadFile(fingerprintPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": fmt.Sprintf("读取指纹库失败: %v", err),
		})
		return
	}

	// 解析JSON
	var fingerprints interface{}
	if err := json.Unmarshal(data, &fingerprints); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": fmt.Sprintf("解析指纹库失败: %v", err),
		})
		return
	}

	c.JSON(http.StatusOK, fingerprints)
}

// TestProxy 测试代理连通性
func (s *SettingsHandler) TestProxy(c *gin.Context) {
	var req struct {
		ProxyURL string `json:"proxy_url" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请提供代理URL",
		})
		return
	}

	if err := utils.TestProxy(req.ProxyURL); err != nil {
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "代理连接正常",
	})
}
