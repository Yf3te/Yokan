package search

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"yokantest2/internal/utils"
)

// SearchResult 搜索结果
type SearchResult struct {
	Engine    string        `json:"engine"`    // 搜索引擎名称
	Query     string        `json:"query"`     // 搜索查询
	Total     int           `json:"total"`     // 结果总数
	Page      int           `json:"page"`      // 当前页码
	Size      int           `json:"size"`      // 每页大小
	Results   []interface{} `json:"results"`   // 搜索结果
	RawData   interface{}   `json:"raw_data"`  // 原始数据
	Timestamp time.Time     `json:"timestamp"` // 搜索时间
}

// SearchEngine 搜索引擎接口
type SearchEngine interface {
	Name() string
	Search(query string, page, size int) (*SearchResult, error)
}

// FofaConfig FOFA配置
type FofaConfig struct {
	Email string `json:"email"` // FOFA账号
	Key   string `json:"key"`   // FOFA API Key
}

// FofaClient FOFA客户端
type FofaClient struct {
	config FofaConfig
	client *http.Client
}

// NewFofaClient 创建FOFA客户端
func NewFofaClient(config FofaConfig) *FofaClient {
	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(30*time.Second, fmt.Errorf("FOFA代理配置无效: %w", err))
	}
	return &FofaClient{
		config: config,
		client: client,
	}
}

// Name 获取搜索引擎名称
func (c *FofaClient) Name() string {
	return "fofa"
}

// FofaResponse FOFA API响应
type FofaResponse struct {
	Error   bool          `json:"error"`
	Mode    string        `json:"mode"`
	Page    int           `json:"page"`
	Size    int           `json:"size"`
	Query   string        `json:"query"`
	Total   int           `json:"total"`
	Results []interface{} `json:"results"`
}

// Search 执行FOFA搜索
func (c *FofaClient) Search(query string, page, size int) (*SearchResult, error) {
	if page <= 0 {
		page = 1
	}
	if size <= 0 {
		size = 100
	}

	// Base64编码查询
	encodedQuery := base64.StdEncoding.EncodeToString([]byte(query))

	// 构建请求URL
	apiURL := fmt.Sprintf(
		"https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&page=%d&size=%d&fields=host,ip,port,protocol,title,domain,server",
		url.QueryEscape(c.config.Email),
		url.QueryEscape(c.config.Key),
		url.QueryEscape(encodedQuery),
		page,
		size,
	)

	// 发送请求
	resp, err := c.client.Get(apiURL)
	if err != nil {
		return nil, fmt.Errorf("FOFA API请求失败: %v", err)
	}
	defer resp.Body.Close()

	// 解析响应
	var fofaResp FofaResponse
	if err := json.NewDecoder(resp.Body).Decode(&fofaResp); err != nil {
		return nil, fmt.Errorf("解析FOFA响应失败: %v", err)
	}

	if fofaResp.Error {
		return nil, fmt.Errorf("FOFA API返回错误")
	}

	// 转换为通用结果
	result := &SearchResult{
		Engine:    c.Name(),
		Query:     query,
		Total:     fofaResp.Total,
		Page:      fofaResp.Page,
		Size:      fofaResp.Size,
		Results:   fofaResp.Results,
		RawData:   fofaResp,
		Timestamp: time.Now(),
	}

	return result, nil
}

// HunterConfig Hunter配置
type HunterConfig struct {
	Username string `json:"username"` // Hunter用户名
	APIKey   string `json:"api_key"`  // Hunter API Key
}

// HunterClient Hunter客户端
type HunterClient struct {
	config HunterConfig
	client *http.Client
}

// NewHunterClient 创建Hunter客户端
func NewHunterClient(config HunterConfig) *HunterClient {
	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(30*time.Second, fmt.Errorf("Hunter代理配置无效: %w", err))
	}
	return &HunterClient{
		config: config,
		client: client,
	}
}

// Name 获取搜索引擎名称
func (c *HunterClient) Name() string {
	return "hunter"
}

// HunterResponse Hunter API响应
type HunterResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Total   int           `json:"total"`
		Page    int           `json:"page"`
		Size    int           `json:"size"`
		Results []interface{} `json:"arr"`
	} `json:"data"`
}

// Search 执行Hunter搜索
func (c *HunterClient) Search(query string, page, size int) (*SearchResult, error) {
	if page <= 0 {
		page = 1
	}
	if size <= 0 {
		size = 100
	}

	// 构建请求URL
	apiURL := fmt.Sprintf(
		"https://hunter.qianxin.com/api/search?api-key=%s&search=%s&page=%d&page_size=%d&is_web=1",
		url.QueryEscape(c.config.APIKey),
		url.QueryEscape(query),
		page,
		size,
	)

	// 发送请求
	resp, err := c.client.Get(apiURL)
	if err != nil {
		return nil, fmt.Errorf("Hunter API请求失败: %v", err)
	}
	defer resp.Body.Close()

	// 解析响应
	var hunterResp HunterResponse
	if err := json.NewDecoder(resp.Body).Decode(&hunterResp); err != nil {
		return nil, fmt.Errorf("解析Hunter响应失败: %v", err)
	}

	if hunterResp.Code != 200 {
		return nil, fmt.Errorf("Hunter API返回错误: %s", hunterResp.Message)
	}

	// 转换为通用结果
	result := &SearchResult{
		Engine:    c.Name(),
		Query:     query,
		Total:     hunterResp.Data.Total,
		Page:      hunterResp.Data.Page,
		Size:      hunterResp.Data.Size,
		Results:   hunterResp.Data.Results,
		RawData:   hunterResp,
		Timestamp: time.Now(),
	}

	return result, nil
}

// QuarkConfig 360Quark配置
type QuarkConfig struct {
	Key    string `json:"key"`    // 360Quark API Key
	Secret string `json:"secret"` // 360Quark API Secret
}

// QuarkClient 360Quark客户端
type QuarkClient struct {
	config QuarkConfig
	client *http.Client
}

// NewQuarkClient 创建360Quark客户端
func NewQuarkClient(config QuarkConfig) *QuarkClient {
	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(30*time.Second, fmt.Errorf("Quark代理配置无效: %w", err))
	}
	return &QuarkClient{
		config: config,
		client: client,
	}
}

// Name 获取搜索引擎名称
func (c *QuarkClient) Name() string {
	return "quark"
}

// QuarkResponse 360Quark API响应
type QuarkResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Total   int           `json:"total"`
		Page    int           `json:"page"`
		Size    int           `json:"size"`
		Results []interface{} `json:"data"`
	} `json:"data"`
}

// Search 执行360Quark搜索
func (c *QuarkClient) Search(query string, page, size int) (*SearchResult, error) {
	if page <= 0 {
		page = 1
	}
	if size <= 0 {
		size = 100
	}

	// 构建请求URL (这里使用模拟API，实际需要根据360Quark API文档调整)
	apiURL := fmt.Sprintf(
		"https://quark.360.cn/api/search?key=%s&secret=%s&query=%s&page=%d&size=%d",
		url.QueryEscape(c.config.Key),
		url.QueryEscape(c.config.Secret),
		url.QueryEscape(query),
		page,
		size,
	)

	// 发送请求
	resp, err := c.client.Get(apiURL)
	if err != nil {
		return nil, fmt.Errorf("360Quark API请求失败: %v", err)
	}
	defer resp.Body.Close()

	// 解析响应
	var quarkResp QuarkResponse
	if err := json.NewDecoder(resp.Body).Decode(&quarkResp); err != nil {
		return nil, fmt.Errorf("解析360Quark响应失败: %v", err)
	}

	if quarkResp.Code != 200 {
		return nil, fmt.Errorf("360Quark API返回错误: %s", quarkResp.Message)
	}

	// 转换为通用结果
	result := &SearchResult{
		Engine:    c.Name(),
		Query:     query,
		Total:     quarkResp.Data.Total,
		Page:      quarkResp.Data.Page,
		Size:      quarkResp.Data.Size,
		Results:   quarkResp.Data.Results,
		RawData:   quarkResp,
		Timestamp: time.Now(),
	}

	return result, nil
}
