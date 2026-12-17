package search_engines

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"time"

	"yokantest2/internal/utils"
)

// HunterResult 鹰图平台搜索结果
type HunterResult struct {
	IsRisk         string `json:"is_risk"`
	URL            string `json:"url"`
	IP             string `json:"ip"`
	Port           int    `json:"port"`
	Title          string `json:"web_title"` // 映射 web_title 到 Title
	Domain         string `json:"domain"`
	IsRiskProtocol string `json:"is_risk_protocol"`
	Protocol       string `json:"protocol"`
	BaseProtocol   string `json:"base_protocol"`
	StatusCode     int    `json:"status_code"`
	Component      []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"component"`
	OS             string `json:"os"`
	Company        string `json:"company"`
	Number         string `json:"number"`
	Country        string `json:"country"`
	Province       string `json:"province"`
	City           string `json:"city"`
	UpdatedAt      string `json:"updated_at"`
	IsWeb          string `json:"is_web"`
	AsOrganization string `json:"as_org"`
	ISP            string `json:"isp"`
	Banner         string `json:"banner"`
	VulList        string `json:"vul_list"`
	Header         string `json:"header"`
}

// Hunter搜索响应（鹰图平台）
type HunterResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"message"`
	Data struct {
		Arr   []HunterResult `json:"arr"`
		Total int            `json:"total"`
	} `json:"data"`
}

// Hunter搜索参数
type HunterParams struct {
	Query    string `json:"query"`
	APIKey   string `json:"api_key"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
	Full     bool   `json:"full"` // 是否全量导出
}

// HunterSearch Hunter搜索 - 支持分页查询和全量导出
// 返回 (结果列表, 总数, error)
func HunterSearch(params HunterParams) ([]HunterResult, int, error) {
	// 支持网络空间搜索语法

	// 鹰图平台 Hunter API URL
	apiURL := "https://hunter.qianxin.com/openApi/search"

	// 构建请求参数，Hunter需要URL安全的Base64编码查询
	encodedQuery := base64.URLEncoding.EncodeToString([]byte(params.Query))

	queryParams := url.Values{}
	queryParams.Set("api-key", params.APIKey)
	queryParams.Set("search", encodedQuery)
	queryParams.Set("page", fmt.Sprintf("%d", params.Page))
	queryParams.Set("page_size", fmt.Sprintf("%d", params.PageSize))
	queryParams.Set("is_web", "3")

	// 发送请求
	fullURL := apiURL + "?" + queryParams.Encode()
	fmt.Printf("🔍 Hunter分页查询: page=%d, page_size=%d, query=%s\n", params.Page, params.PageSize, params.Query)

	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("Hunter代理配置无效: %v", err)
	}
	resp, err := client.Get(fullURL)
	if err != nil {
		return nil, 0, fmt.Errorf("网络请求失败: %v", err)
	}
	defer resp.Body.Close()

	// 读取响应体用于调试
	bodyBytes, _ := io.ReadAll(resp.Body)
	fmt.Printf("🔍 Hunter API原始响应: %s\n", string(bodyBytes))

	// 解析响应
	var hunterResp HunterResponse
	if err := json.Unmarshal(bodyBytes, &hunterResp); err != nil {
		return nil, 0, fmt.Errorf("解析响应失败: %v", err)
	}

	fmt.Printf("🔍 Hunter API响应: %+v\n", hunterResp)

	fmt.Printf("🔍 Hunter API响应详情 - 状态码: %d, 代码: %d, 消息: %s, 请求数量: %d, 实际返回数量: %d\n", resp.StatusCode, hunterResp.Code, hunterResp.Msg, params.PageSize, len(hunterResp.Data.Arr))

	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 {
			return nil, 0, fmt.Errorf("Hunter API密钥无效，请检查API Key配置")
		} else if resp.StatusCode == 403 {
			return nil, 0, fmt.Errorf("Hunter API访问被拒绝，请检查账户权限或配额")
		}
		return nil, 0, fmt.Errorf("Hunter API HTTP错误 (%d)，请稍后重试", resp.StatusCode)
	}

	if hunterResp.Code != 200 {
		if hunterResp.Code == 401 || hunterResp.Code == 40001 {
			return nil, 0, fmt.Errorf("Hunter API密钥无效或过期：%s", hunterResp.Msg)
		} else if hunterResp.Code == 40301 {
			return nil, 0, fmt.Errorf("Hunter API配额不足：%s", hunterResp.Msg)
		}
		return nil, 0, fmt.Errorf("Hunter API错误：%s", hunterResp.Msg)
	}

	total := hunterResp.Data.Total
	fmt.Printf("✅ Hunter查询完成: 当前页%d条, 总数%d条\n", len(hunterResp.Data.Arr), total)

	return hunterResp.Data.Arr, total, nil
}
