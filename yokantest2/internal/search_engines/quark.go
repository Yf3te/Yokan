package search_engines

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

type QuarkParams struct {
	Query  string
	APIKey string
	Page   int
	Size   int
	Full   bool // 是否全量导出
}

type QuarkResult struct {
	Domain         string `json:"domain"`
	IP             string `json:"ip"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	Title          string `json:"title"`
	Server         string `json:"server"`
	City           string `json:"city"`
	Country        string `json:"country"`
	Region         string `json:"region"`
	AsOrganization string `json:"as_organization"`
	Banner         string `json:"banner"`
	LastSeen       string `json:"last_seen"`
}

// QuarkSearch Quark搜索 - 支持分页查询和全量导出
// 返回 (结果列表, 总数, error)
func QuarkSearch(params QuarkParams) ([]QuarkResult, int, error) {
	if params.Query == "" {
		return nil, 0, fmt.Errorf("查询语句不能为空")
	}
	if params.APIKey == "" {
		return nil, 0, fmt.Errorf("API Key 不能为空")
	}
	if params.Page <= 0 {
		params.Page = 1
	}
	if params.Size <= 0 {
		params.Size = 100
	}

	apiURL := "https://quake.360.cn/api/v3/search/quake_service"

	// 使用POST请求和JSON体
	requestBody := map[string]interface{}{
		"query": params.Query,
		"start": (params.Page - 1) * params.Size,
		"size":  params.Size,
	}

	jsonData, err := json.Marshal(requestBody)
	if err != nil {
		return nil, 0, fmt.Errorf("构建请求体失败: %v", err)
	}

	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, 0, fmt.Errorf("构建请求失败: %v", err)
	}

	req.Header.Set("X-QuakeToken", params.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	fmt.Printf("🔍 Quark分页查询: page=%d, size=%d, query=%s\n", params.Page, params.Size, params.Query)

	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("Quark代理配置无效: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("Quark API请求失败: %v", err)
	}
	defer resp.Body.Close()

	var data struct {
		Code int    `json:"code"`
		Msg  string `json:"message"`
		Data []struct {
			Domain   string `json:"domain"`
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Title    string `json:"title"`
			Server   string `json:"server"`
			City     string `json:"city"`
			Country  string `json:"country"`
			LastSeen string `json:"time"`
			Service  struct {
				HTTP struct {
					Title string `json:"title"`
				} `json:"http"`
			} `json:"service"`
		} `json:"data"`
		Meta struct {
			Pagination struct {
				Total int `json:"total"`
			} `json:"pagination"`
		} `json:"meta"`
	}
	// 读取响应体用于调试
	bodyBytes, _ := io.ReadAll(resp.Body)
	fmt.Printf("🔍 Quark API原始响应: %s\n", string(bodyBytes))

	if err := json.Unmarshal(bodyBytes, &data); err != nil {
		return nil, 0, fmt.Errorf("解析Quark响应失败: %v", err)
	}

	fmt.Printf("🔍 Quark API响应详情 - 状态码: %d, 代码: %d, 消息: %s, 数据长度: %d, 总数: %d\n",
		resp.StatusCode, data.Code, data.Msg, len(data.Data), data.Meta.Pagination.Total)

	if resp.StatusCode != 200 {
		return nil, 0, fmt.Errorf("Quark API HTTP状态码错误: %d", resp.StatusCode)
	}

	if data.Code != 0 && data.Code != 200 {
		// 🔥 检查是否是积分/配额相关错误
		errMsg := data.Msg
		if strings.Contains(errMsg, "积分") || strings.Contains(errMsg, "余额") ||
			strings.Contains(errMsg, "quota") || strings.Contains(errMsg, "balance") ||
			strings.Contains(errMsg, "insufficient") || strings.Contains(errMsg, "配额") {
			return nil, 0, fmt.Errorf("Quark API积分/配额不足：%s", errMsg)
		}
		return nil, 0, fmt.Errorf("Quark API返回错误：%s", errMsg)
	}

	total := data.Meta.Pagination.Total

	var results []QuarkResult
	for _, item := range data.Data {
		// 优先使用service.http.title，如果为空则使用title字段
		title := item.Title
		if item.Service.HTTP.Title != "" {
			title = item.Service.HTTP.Title
		}

		results = append(results, QuarkResult{
			Domain:   item.Domain,
			IP:       item.IP,
			Port:     item.Port,
			Protocol: item.Protocol,
			Title:    title,
			Server:   item.Server,
			City:     item.City,
			Country:  item.Country,
			LastSeen: item.LastSeen,
		})
	}

	fmt.Printf("✅ Quark查询完成: 当前页%d条, 总数%d条\n", len(results), total)
	return results, total, nil
}
