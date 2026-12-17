package search_engines

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

// min 返回两个整数中的较小值
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// FOFA搜索结果
type FofaResult struct {
	Host           string `json:"host"`
	Title          string `json:"title"`
	IP             string `json:"ip"`
	Port           int    `json:"port"`
	Domain         string `json:"domain"`
	Protocol       string `json:"protocol"`
	Server         string `json:"server"`
	Country        string `json:"country"`
	City           string `json:"city"`
	LastSeen       string `json:"last_seen"`
	LastUpdateTime string `json:"lastupdatetime"` // 更新时间
	Fid            string `json:"fid"`
	Structinfo     string `json:"structinfo"`
}

// FOFA搜索响应
type FofaResponse struct {
	Error   bool       `json:"error"`
	Size    int        `json:"size"`
	Results [][]string `json:"results"`
	Mode    string     `json:"mode"`
	Next    string     `json:"next"` // 用于连续翻页的nextid
}

// FOFA搜索参数
type FofaParams struct {
	Query      string `json:"query"`
	APIKey     string `json:"api_key"`
	APIEmail   string `json:"api_email"`
	Size       int    `json:"size"` // 每页数量
	Page       int    `json:"page"` // 页码（从1开始）
	Fields     string `json:"fields"`
	Full       bool   `json:"full"`        // 是否获取全部数据（用于导出）
	FullSearch bool   `json:"full_search"` // 是否全量搜索（搜索全部历史数据，而非仅1年内）
}

// FofaSearch FOFA搜索 - 支持分页查询和全量导出两种模式
// 分页模式(Full=false): 只获取指定页的数据，返回(当前页数据, 总数, error)
// 全量模式(Full=true): 获取所有数据用于导出
func FofaSearch(params FofaParams) ([]FofaResult, int, error) {
	apiURL := "https://fofa.info/api/v1/search/all"
	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("FOFA代理配置无效: %v", err)
	}

	// 设置默认值
	if params.Size <= 0 {
		params.Size = 100 // 默认每页100条
	}
	if params.Page <= 0 {
		params.Page = 1
	}

	// 分页模式：只请求一页数据
	if !params.Full {
		return fofaSearchSinglePage(client, apiURL, params)
	}

	// 全量导出模式：分批获取所有数据
	return fofaSearchAllPages(client, apiURL, params)
}

// fofaSearchSinglePage 单页查询 - 用于前端分页显示
func fofaSearchSinglePage(client *http.Client, apiURL string, params FofaParams) ([]FofaResult, int, error) {
	queryParams := url.Values{}
	queryParams.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(params.Query)))
	queryParams.Set("key", params.APIKey)
	queryParams.Set("email", params.APIEmail)
	queryParams.Set("size", fmt.Sprintf("%d", params.Size))
	queryParams.Set("page", fmt.Sprintf("%d", params.Page))
	queryParams.Set("fields", params.Fields)

	// 全量搜索参数：只在需要时传 full=true，不传则默认搜索1年内数据
	if params.FullSearch {
		queryParams.Set("full", "true")
	}

	requestURL := apiURL + "?" + queryParams.Encode()

	fmt.Printf("🔍 FOFA分页查询: page=%d, size=%d, full_search=%v, query=%s\n", params.Page, params.Size, params.FullSearch, params.Query)
	fmt.Printf("🔗 FOFA请求URL(脱敏): %s&key=***&email=***\n", strings.Split(requestURL, "key=")[0])

	fofaResp, err := fofaRequest(client, requestURL, params.APIKey, params.APIEmail)
	if err != nil {
		return nil, 0, err
	}

	// 解析结果
	results := parseFofaResults(fofaResp.Results, params.Fields)

	fmt.Printf("✅ FOFA查询完成: 当前页%d条, 总数%d条\n", len(results), fofaResp.Size)

	return results, fofaResp.Size, nil
}

// fofaSearchAllPages 全量查询 - 用于导出所有数据
func fofaSearchAllPages(client *http.Client, apiURL string, params FofaParams) ([]FofaResult, int, error) {
	pageSize := 10000 // FOFA API单次最大10000条
	var allResults []FofaResult
	totalSize := 0

	fmt.Printf("🔍 FOFA全量导出开始: query=%s\n", params.Query)

	for page := 1; ; page++ {
		if page > 1 {
			fmt.Printf("  ⏱️ 等待1秒避免触发频率限制...\n")
			time.Sleep(1 * time.Second)
		}

		queryParams := url.Values{}
		queryParams.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(params.Query)))
		queryParams.Set("key", params.APIKey)
		queryParams.Set("email", params.APIEmail)
		queryParams.Set("size", fmt.Sprintf("%d", pageSize))
		queryParams.Set("page", fmt.Sprintf("%d", page))
		queryParams.Set("fields", params.Fields)

		// 全量搜索参数：只在需要时传 full=true
		if params.FullSearch {
			queryParams.Set("full", "true")
		}

		requestURL := apiURL + "?" + queryParams.Encode()

		fofaResp, err := fofaRequest(client, requestURL, params.APIKey, params.APIEmail)
		if err != nil {
			if page == 1 {
				return nil, 0, err
			}
			break // 后续页失败则停止
		}

		if page == 1 {
			totalSize = fofaResp.Size
			fmt.Printf("📊 FOFA总数: %d 条\n", totalSize)
		}

		if len(fofaResp.Results) == 0 {
			break
		}

		results := parseFofaResults(fofaResp.Results, params.Fields)
		allResults = append(allResults, results...)

		fmt.Printf("  📄 第%d页: 获取%d条, 累计%d条\n", page, len(results), len(allResults))

		// 检查是否已获取所有数据
		if len(fofaResp.Results) < pageSize || len(allResults) >= totalSize {
			break
		}

		// 限制最多1000页（1000万条）
		if page >= 1000 {
			fmt.Printf("  ⚠️ 已达到最大页数限制(1000页)\n")
			break
		}
	}

	fmt.Printf("✅ FOFA全量导出完成: 共%d条\n", len(allResults))
	return allResults, totalSize, nil
}

// fofaRequest 发送FOFA请求（带重试）
func fofaRequest(client *http.Client, requestURL, apiKey, apiEmail string) (*FofaResponse, error) {
	maxRetries := 1
	retryDelay := 2 * time.Second

	for retry := 0; retry <= maxRetries; retry++ {
		if retry > 0 {
			fmt.Printf("  🔄 第%d次重试...\n", retry)
			time.Sleep(retryDelay)
			retryDelay *= 2
		}

		resp, err := client.Get(requestURL)
		if err != nil {
			if retry == maxRetries {
				return nil, fmt.Errorf("网络请求失败: %v", err)
			}
			continue
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var fofaResp FofaResponse
		if err := json.Unmarshal(bodyBytes, &fofaResp); err != nil {
			if retry == maxRetries {
				return nil, fmt.Errorf("解析响应失败: %v", err)
			}
			continue
		}

		// 🔥 检查FOFA API返回的错误
		if fofaResp.Error {
			var errorData map[string]interface{}
			errMsg := ""
			if err := json.Unmarshal(bodyBytes, &errorData); err == nil {
				if msg, ok := errorData["errmsg"].(string); ok {
					errMsg = msg
				}
			}
			// 不可重试的错误：积分/配额/认证问题
			if strings.Contains(errMsg, "积分") || strings.Contains(errMsg, "余额") ||
				strings.Contains(errMsg, "quota") || strings.Contains(errMsg, "balance") ||
				strings.Contains(errMsg, "insufficient") {
				return nil, fmt.Errorf("FOFA API积分/配额不足：%s", errMsg)
			}
			// 可重试的服务端错误（如 -501）
			if strings.Contains(errMsg, "服务错误") || strings.Contains(errMsg, "-501") ||
				strings.Contains(errMsg, "-500") || strings.Contains(errMsg, "server error") {
				fmt.Printf("  ⚠️ FOFA服务端错误: %s, 将重试\n", errMsg)
				if retry == maxRetries {
					return nil, fmt.Errorf("FOFA API错误：%s", errMsg)
				}
				continue
			}
			if errMsg != "" {
				return nil, fmt.Errorf("FOFA API错误：%s", errMsg)
			}
			return nil, fmt.Errorf("FOFA API返回错误")
		}

		if resp.StatusCode == 429 {
			if retry == maxRetries {
				return nil, fmt.Errorf("FOFA API频率限制(429)，请稍后重试")
			}
			continue
		}
		if resp.StatusCode == 401 {
			return nil, fmt.Errorf("FOFA API密钥无效，请检查API Key和Email配置")
		}
		if resp.StatusCode == 403 {
			return nil, fmt.Errorf("FOFA API访问被拒绝，可能是积分/配额不足或权限不足")
		}

		return &fofaResp, nil
	}

	return nil, fmt.Errorf("请求失败，已重试%d次", maxRetries)
}

// parseFofaResults 解析FOFA结果
func parseFofaResults(rawResults [][]string, fields string) []FofaResult {
	fieldList := strings.Split(fields, ",")
	var results []FofaResult

	for _, item := range rawResults {
		if len(item) < len(fieldList) {
			continue
		}

		result := FofaResult{}
		for i, field := range fieldList {
			if i >= len(item) {
				continue
			}
			field = strings.TrimSpace(field)
			value := item[i]

			switch field {
			case "host":
				result.Host = value
			case "title":
				result.Title = value
			case "ip":
				result.IP = value
			case "port":
				if value != "" {
					fmt.Sscanf(value, "%d", &result.Port)
				}
			case "domain":
				result.Domain = value
			case "protocol":
				result.Protocol = value
			case "server":
				result.Server = value
			case "country":
				result.Country = value
			case "city":
				result.City = value
			case "fid":
				result.Fid = value
			case "structinfo":
				result.Structinfo = value
			case "lastupdatetime":
				result.LastUpdateTime = value
			}
		}
		results = append(results, result)
	}

	return results
}
