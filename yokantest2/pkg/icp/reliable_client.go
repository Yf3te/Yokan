package icp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ReliableClient 可靠的ICP查询客户端
type ReliableClient struct {
	httpClient *http.Client
}

// ReliableICPResponse 可靠接口响应
type ReliableICPResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		IsRecorded       bool   `json:"isRecorded"`
		Domain           string `json:"domain"`
		DomainID         int64  `json:"domainId"`
		HomeURL          string `json:"homeUrl"`
		MainID           int64  `json:"mainId"`
		MainLicence      string `json:"mainLicence"`
		NatureName       string `json:"natureName"`
		ServiceID        int64  `json:"serviceId"`
		ServiceLicence   string `json:"serviceLicence"`
		ServiceName      string `json:"serviceName"`
		UnitName         string `json:"unitName"`
		UpdateRecordTime string `json:"updateRecordTime"`
		LimitAccess      string `json:"limitAccess"`
	} `json:"data"`
}

// NewReliableClient 创建新的可靠ICP查询客户端
func NewReliableClient() *ReliableClient {
	client, err := newManagedICPHTTPClient(15*time.Second, nil)
	if err != nil {
		client = newFailingICPHTTPClient(15*time.Second, err)
	}
	return &ReliableClient{
		httpClient: client,
	}
}

// QueryByDomain 通过域名查询ICP备案信息
func (c *ReliableClient) QueryByDomain(domain string) ([]ICPInfo, error) {
	// 构建查询URL
	queryURL := fmt.Sprintf("https://api.vvhan.com/api/icp?domain=%s", url.QueryEscape(domain))

	req, err := http.NewRequest("GET", queryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}

	// 设置请求头
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Referer", "https://vvhan.com/")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("发送请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP状态码错误: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %v", err)
	}

	var icpResp ReliableICPResponse
	err = json.Unmarshal(body, &icpResp)
	if err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	if icpResp.Code != 200 {
		return nil, fmt.Errorf("API错误: %s", icpResp.Msg)
	}

	if !icpResp.Data.IsRecorded {
		return []ICPInfo{}, nil // 未备案
	}

	// 转换为标准格式
	icpInfo := ICPInfo{
		CompanyName:    icpResp.Data.UnitName,
		CompanyType:    icpResp.Data.NatureName,
		ICPNum:         icpResp.Data.ServiceLicence,
		Domain:         icpResp.Data.Domain,
		MainDomain:     icpResp.Data.Domain,
		VerifyTime:     icpResp.Data.UpdateRecordTime,
		RelatedDomains: []string{icpResp.Data.Domain},
	}

	if icpResp.Data.HomeURL != "" && icpResp.Data.HomeURL != icpResp.Data.Domain {
		icpInfo.RelatedDomains = append(icpInfo.RelatedDomains, icpResp.Data.HomeURL)
	}

	return []ICPInfo{icpInfo}, nil
}

// QueryByCompany 通过公司名模糊搜索（使用域名查询的方式）
func (c *ReliableClient) QueryByCompany(companyName string) ([]ICPInfo, error) {
	// 这个接口主要支持域名查询，对于公司名查询我们使用模拟数据
	// 在实际应用中，可以使用其他支持公司名查询的接口
	return []ICPInfo{}, fmt.Errorf("该接口不支持公司名查询")
}

// QueryMultipleDomains 批量查询多个域名
func (c *ReliableClient) QueryMultipleDomains(domains []string) ([]ICPInfo, error) {
	var allResults []ICPInfo

	for _, domain := range domains {
		// 添加延迟避免频率限制
		time.Sleep(time.Millisecond * 200)

		results, err := c.QueryByDomain(domain)
		if err != nil {
			fmt.Printf("查询域名 %s 失败: %v\n", domain, err)
			continue
		}

		allResults = append(allResults, results...)
	}

	return allResults, nil
}
