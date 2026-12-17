package icp

import (
	"bytes"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"time"
)

// MIITClient 工信部官方ICP查询客户端
type MIITClient struct {
	httpClient *http.Client
	baseURL    string
}

// MIITAuthResponse 工信部认证响应
type MIITAuthResponse struct {
	Code    int    `json:"code"`
	Msg     string `json:"msg"`
	Success bool   `json:"success"`
	Params  struct {
		Business string `json:"bussiness"` // 注意：官方API拼写为bussiness
		Expire   int    `json:"expire"`
		Refresh  string `json:"refresh"`
	} `json:"params"`
}

// MIITQueryResponse 工信部查询响应
type MIITQueryResponse struct {
	Code    int    `json:"code"`
	Msg     string `json:"msg"`
	Success bool   `json:"success"`
	Params  struct {
		EndRow           int          `json:"endRow"`
		FirstPage        int          `json:"firstPage"`
		HasNextPage      bool         `json:"hasNextPage"`
		HasPreviousPage  bool         `json:"hasPreviousPage"`
		IsFirstPage      bool         `json:"isFirstPage"`
		IsLastPage       bool         `json:"isLastPage"`
		LastPage         int          `json:"lastPage"`
		NavigatePages    int          `json:"navigatePages"`
		NavigatePageNums []int        `json:"navigatepageNums"`
		NextPage         int          `json:"nextPage"`
		PageNum          int          `json:"pageNum"`
		PageSize         int          `json:"pageSize"`
		Pages            int          `json:"pages"`
		PrePage          int          `json:"prePage"`
		Size             int          `json:"size"`
		StartRow         int          `json:"startRow"`
		Total            int          `json:"total"`
		List             []MIITRecord `json:"list"`
	} `json:"params"`
}

// MIITRecord 工信部备案记录
type MIITRecord struct {
	ContentTypeName  string `json:"contentTypeName"`
	Domain           string `json:"domain"`
	DomainID         int64  `json:"domainId"`
	HomeURL          string `json:"homeUrl"`
	LeaderName       string `json:"leaderName"`
	LimitAccess      string `json:"limitAccess"`
	MainID           int64  `json:"mainId"`
	MainLicence      string `json:"mainLicence"`
	NatureName       string `json:"natureName"`
	ServiceID        int64  `json:"serviceId"`
	ServiceLicence   string `json:"serviceLicence"`
	ServiceName      string `json:"serviceName"`
	UnitName         string `json:"unitName"`
	UpdateRecordTime string `json:"updateRecordTime"`
}

// NewMIITClient 创建新的工信部ICP查询客户端
func NewMIITClient() *MIITClient {
	client, err := newManagedICPHTTPClient(30*time.Second, nil)
	if err != nil {
		client = newFailingICPHTTPClient(30*time.Second, err)
	}
	return &MIITClient{
		httpClient: client,
		baseURL:    "https://hlwicpfwc.miit.gov.cn/icpproject_query/api",
	}
}

// generateRandomIP 生成随机IP地址
func (c *MIITClient) generateRandomIP() string {
	return fmt.Sprintf("%d.%d.%d.%d",
		rand.Intn(223)+1,
		rand.Intn(255),
		rand.Intn(255),
		rand.Intn(255))
}

// getAuthToken 获取认证token
func (c *MIITClient) getAuthToken() (string, error) {
	timestamp := time.Now().Unix()
	authKey := fmt.Sprintf("%x", md5.Sum([]byte(fmt.Sprintf("testtest%d", timestamp))))

	// 准备请求数据
	formData := fmt.Sprintf("authKey=%s&timeStamp=%d", authKey, timestamp)

	// 生成随机IP
	randomIP := c.generateRandomIP()

	req, err := http.NewRequest("POST", c.baseURL+"/auth", strings.NewReader(formData))
	if err != nil {
		return "", fmt.Errorf("创建认证请求失败: %v", err)
	}

	// 设置请求头
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8")
	req.Header.Set("Origin", "https://beian.miit.gov.cn/")
	req.Header.Set("Referer", "https://beian.miit.gov.cn/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("CLIENT-IP", randomIP)
	req.Header.Set("X-FORWARDED-FOR", randomIP)
	req.Header.Set("token", "0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("发送认证请求失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("读取认证响应失败: %v", err)
	}

	var authResp MIITAuthResponse
	err = json.Unmarshal(body, &authResp)
	if err != nil {
		return "", fmt.Errorf("解析认证响应失败: %v", err)
	}

	if !authResp.Success || authResp.Code != 200 {
		return "", fmt.Errorf("认证失败: %s", authResp.Msg)
	}

	return authResp.Params.Business, nil
}

// QueryByUnitName 通过单位名称查询ICP备案信息
func (c *MIITClient) QueryByUnitName(unitName string) ([]MIITRecord, error) {
	// 添加延迟避免被拦截
	time.Sleep(time.Millisecond * 500)

	// 获取token
	token, err := c.getAuthToken()
	if err != nil {
		return nil, fmt.Errorf("获取token失败: %v", err)
	}

	// 获取token后稍作延迟
	time.Sleep(time.Millisecond * 300)

	// 准备查询请求
	queryData := map[string]interface{}{
		"pageNum":  "1",
		"pageSize": "20",
		"unitName": unitName,
	}

	jsonData, err := json.Marshal(queryData)
	if err != nil {
		return nil, fmt.Errorf("编码查询数据失败: %v", err)
	}

	// 生成随机IP
	randomIP := c.generateRandomIP()

	req, err := http.NewRequest("POST", c.baseURL+"/icpAbbreviateInfo/queryByCondition", bytes.NewReader(jsonData))
	if err != nil {
		return nil, fmt.Errorf("创建查询请求失败: %v", err)
	}

	// 设置请求头
	req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	req.Header.Set("Origin", "https://beian.miit.gov.cn/")
	req.Header.Set("Referer", "https://beian.miit.gov.cn/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("CLIENT-IP", randomIP)
	req.Header.Set("X-FORWARDED-FOR", randomIP)
	req.Header.Set("token", token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("发送查询请求失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取查询响应失败: %v", err)
	}

	// 调试：打印原始响应内容
	fmt.Printf("🔍 [工信部接口] 原始响应: %s\n", string(body))

	var queryResp MIITQueryResponse
	err = json.Unmarshal(body, &queryResp)
	if err != nil {
		// 检查是否是HTML响应（被拦截）
		if strings.Contains(string(body), "<html") || strings.Contains(string(body), "<!DOCTYPE") {
			return nil, fmt.Errorf("工信部接口被防护机制拦截，返回HTML页面")
		}
		return nil, fmt.Errorf("解析查询响应失败: %v", err)
	}

	if !queryResp.Success || queryResp.Code != 200 {
		return nil, fmt.Errorf("查询失败: %s", queryResp.Msg)
	}

	return queryResp.Params.List, nil
}

// QueryByDomain 通过域名查询ICP备案信息
func (c *MIITClient) QueryByDomain(domain string) ([]MIITRecord, error) {
	return c.QueryByUnitName(domain)
}

// ConvertToICPInfo 将工信部记录转换为通用ICP信息格式
func (c *MIITClient) ConvertToICPInfo(records []MIITRecord) []ICPInfo {
	var results []ICPInfo

	for _, record := range records {
		icpInfo := ICPInfo{
			CompanyName:    record.UnitName,
			CompanyType:    record.NatureName,
			ICPNum:         record.ServiceLicence,
			Domain:         record.Domain,
			MainDomain:     record.Domain,
			VerifyTime:     record.UpdateRecordTime,
			RelatedDomains: []string{record.Domain},
		}

		if record.HomeURL != "" && record.HomeURL != record.Domain {
			icpInfo.RelatedDomains = append(icpInfo.RelatedDomains, record.HomeURL)
		}

		results = append(results, icpInfo)
	}

	return results
}
