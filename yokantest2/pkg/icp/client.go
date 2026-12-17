package icp

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"time"
)

// init 函数用于初始化随机数种子
func init() {
	// 初始化随机数种子
	rand.Seed(time.Now().UnixNano())
}

// ICPInfo 备案信息结构
type ICPInfo struct {
	CompanyName    string   `json:"company_name"`    // 公司名称
	CompanyType    string   `json:"company_type"`    // 公司类型
	ICPNum         string   `json:"icp_num"`         // 备案号
	Domain         string   `json:"domain"`          // 域名
	MainDomain     string   `json:"main_domain"`     // 主域名
	VerifyTime     string   `json:"verify_time"`     // 验证时间
	RelatedDomains []string `json:"related_domains"` // 相关域名
}

// Client ICP查询客户端
type Client struct {
	apiKey   string
	endpoint string
	client   *http.Client
}

// NewClient 创建新的ICP查询客户端
func NewClient(apiKey, endpoint string) *Client {
	if endpoint == "" {
		// 默认使用ICP查询API接口
		endpoint = "https://api.devopscloud.cn/icp/query"
	}

	httpClient, err := newManagedICPHTTPClient(30*time.Second, nil)
	if err != nil {
		httpClient = newFailingICPHTTPClient(30*time.Second, err)
	}

	return &Client{
		apiKey:   apiKey,
		endpoint: endpoint,
		client:   httpClient,
	}
}

// QueryByCompany 通过公司名查询ICP备案信息
func (c *Client) QueryByCompany(companyName string) ([]ICPInfo, error) {
	params := url.Values{}
	params.Add("key", c.apiKey)
	params.Add("type", "company")
	params.Add("keyword", companyName)

	return c.doQuery(params)
}

// QueryByDomain 通过域名查询ICP备案信息
func (c *Client) QueryByDomain(domain string) ([]ICPInfo, error) {
	params := url.Values{}
	params.Add("key", c.apiKey)
	params.Add("type", "domain")
	params.Add("keyword", domain)

	return c.doQuery(params)
}

// doQuery 执行API查询
func (c *Client) doQuery(params url.Values) ([]ICPInfo, error) {
	req, err := http.NewRequest("GET", c.endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Yokan-Security-Scanner/1.0")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API返回错误状态码: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// 模拟API响应解析
	// 实际应根据实际API返回格式调整
	var response struct {
		Code int       `json:"code"`
		Msg  string    `json:"msg"`
		Data []ICPInfo `json:"data"`
	}

	err = json.Unmarshal(body, &response)
	if err != nil {
		return nil, err
	}

	if response.Code != 200 {
		return nil, fmt.Errorf("API错误: %s", response.Msg)
	}

	return response.Data, nil
}

// MockICPQuery 模拟ICP查询
// 注意：这是为了演示，实际应使用真实API
func MockICPQuery(input string) ([]ICPInfo, error) {
	var results []ICPInfo

	// 实际实现中应对接真实的ICP备案查询API
	// 目前返回空结果，避免生成虚拟数据
	fmt.Printf("🔍 ICP备案查询: 暂未配置真实API，返回空结果\n")

	return results, nil
}
