package icp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"math/rand"

	"golang.org/x/net/proxy"
)

// 第三方免费备案查询API（备用方案）
func QueryByThirdPartyAPI(unitName string) (*IcpSearchResult, error) {
	apiURL := "https://icp.dwz.today/free/icp/name?name=" + url.QueryEscape(unitName)

	fmt.Printf("🌐 第三方API URL: %s\n", apiURL)

	// 增加重试机制（最多重试3次）
	var lastErr error
	for retry := 0; retry < 3; retry++ {
		if retry > 0 {
			sleepTime := time.Duration(2+retry) * time.Second
			fmt.Printf("⏳ 等待 %v 后重试...\n", sleepTime)
			time.Sleep(sleepTime)
			fmt.Printf("🔄 第三方API重试第%d次...\n", retry)
		}

		client, err := newManagedICPHTTPClient(15*time.Second, nil)
		if err != nil {
			client = newFailingICPHTTPClient(15*time.Second, err)
		}

		fmt.Printf("📤 发起HTTP GET请求...\n")
		resp, err := client.Get(apiURL)
		if err != nil {
			lastErr = fmt.Errorf("请求失败: %v", err)
			fmt.Printf("❌ 网络错误: %v\n", err)
			continue
		}

		fmt.Printf("📥 收到HTTP响应: %d\n", resp.StatusCode)

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("读取响应失败: %v", err)
			fmt.Printf("❌ 读取错误: %v\n", err)
			continue
		}

		fmt.Printf("📄 响应体长度: %d 字节\n", len(body))

		var apiResp struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    []struct {
				Domain      string `json:"domain"`
				IsICP       bool   `json:"is_icp"`
				Type        string `json:"type"`
				CompanyName string `json:"company_name"`
				SiteName    string `json:"site_name"`
				ICP         string `json:"icp"`
				HomeURL     string `json:"home_url"`
				Date        string `json:"date"`
			} `json:"data"`
		}

		err = json.Unmarshal(body, &apiResp)
		if err != nil {
			lastErr = fmt.Errorf("解析响应失败: %v, 响应内容: %s", err, string(body))
			fmt.Printf("❌ JSON解析错误: %v\n响应内容: %s\n", err, string(body))
			continue
		}

		if apiResp.Code != 200 {
			lastErr = fmt.Errorf("API返回错误(code=%d): %s", apiResp.Code, apiResp.Message)
			fmt.Printf("⚠️ API返回非200状态: code=%d, message=%s\n", apiResp.Code, apiResp.Message)
			continue
		}

		// 成功！返回结果
		result := &IcpSearchResult{
			UnitName: unitName,
			Domains:  []string{},
		}

		for _, item := range apiResp.Data {
			if item.IsICP {
				result.Domains = append(result.Domains, item.Domain)
			}
		}

		fmt.Printf("✅ 第三方API查询成功，找到 %d 个域名\n", len(result.Domains))
		return result, nil
	}

	return nil, fmt.Errorf("第三方API多次重试失败: %v", lastErr)
}

// IcpSearchClient ICP查询客户端
type IcpSearchClient struct {
	httpClient *http.Client
	sessionIP  string // 会话IP，整个查询过程保持一致
}

// IcpSearchResult 查询结果
type IcpSearchResult struct {
	UnitName    string   `json:"unit_name"`    // 单位名称
	Domains     []string `json:"domains"`      // 域名列表
	Apps        []string `json:"apps"`         // APP列表
	MiniApps    []string `json:"mini_apps"`    // 小程序列表
	QuickApps   []string `json:"quick_apps"`   // 快应用列表
	ServiceType string   `json:"service_type"` // 服务类型
	IcpNumber   string   `json:"icp_number"`   // 备案号
}

// QueryRequest 查询请求结构
type QueryRequest struct {
	UnitName    string `json:"unitName"`
	PageNum     int    `json:"pageNum"`
	PageSize    int    `json:"pageSize"`
	ServiceType string `json:"serviceType"`
}

// QueryResponse 查询响应结构
type QueryResponse struct {
	Code   int    `json:"code"`
	Msg    string `json:"msg"`
	Params struct {
		List []struct {
			Domain      string `json:"domain"`
			ServiceName string `json:"serviceName"`
			UnitName    string `json:"unitName"`
		} `json:"list"`
	} `json:"params"`
}

// AuthResp 认证响应结构
type AuthResp struct {
	Code   int    `json:"code"`
	Msg    string `json:"msg"`
	Params struct {
		Token string `json:"bussiness"`
		Sign  string `json:"sign"`
	} `json:"params"`
}

// 服务类型映射
var typeMap = map[string]string{
	"website": "1", // 网站
	"app":     "6", // APP
	"miniapp": "7", // 小程序
}

// 添加缓存的token和sign
var cachedToken string
var cachedSign string
var tokenExpireAt int64
var tokenMutex sync.Mutex // 保护token缓存的互斥锁

// NewIcpSearchClient 创建新的ICP查询客户端
func NewIcpSearchClient(proxyURL string) (*IcpSearchClient, error) {
	client := &IcpSearchClient{}

	// 创建cookie jar以支持会话
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("创建cookie jar失败: %v", err)
	}

	// 设置HTTP客户端（增加超时时间避免timeout）
	if proxyURL == "" {
		managedClient, err := newManagedICPHTTPClient(30*time.Second, nil)
		if err != nil {
			client.httpClient = newFailingICPHTTPClient(30*time.Second, err)
			client.httpClient.Jar = jar
		} else {
			managedClient.Jar = jar
			client.httpClient = managedClient
		}
	} else {
		client.httpClient = &http.Client{
			Timeout: 30 * time.Second,
			Jar:     jar,
		}
		if err := client.setProxy(proxyURL); err != nil {
			return nil, fmt.Errorf("解析代理URL失败: %v", err)
		}
		client.httpClient.Jar = jar
	}

	return client, nil
}

// setProxy 设置代理
func (c *IcpSearchClient) setProxy(proxyStr string) error {
	var jar http.CookieJar
	if c.httpClient != nil {
		jar = c.httpClient.Jar
	}

	if proxyStr == "" {
		managedClient, err := newManagedICPHTTPClient(20*time.Second, nil)
		if err != nil {
			c.httpClient = newFailingICPHTTPClient(20*time.Second, err)
		} else {
			c.httpClient = managedClient
		}
		c.httpClient.Jar = jar
		return nil
	}

	u, err := url.Parse(proxyStr)
	if err != nil {
		return err
	}

	var transport http.RoundTripper
	switch u.Scheme {
	case "http", "https":
		transport = &http.Transport{
			Proxy: http.ProxyURL(u),
		}
	case "socks5":
		dialer, err := proxy.SOCKS5("tcp", u.Host, nil, proxy.Direct)
		if err != nil {
			return err
		}
		transport = &http.Transport{
			Dial: dialer.Dial,
		}
	default:
		return errors.New("不支持的代理协议")
	}
	c.httpClient = &http.Client{Transport: transport, Timeout: 20 * time.Second, Jar: jar}
	return nil
}

// getTokenAndSign 获取查询API所需的Token和Sign
func (c *IcpSearchClient) getTokenAndSign() (string, string, error) {
	tokenMutex.Lock()
	defer tokenMutex.Unlock()

	now := time.Now().Unix()
	if cachedToken != "" && tokenExpireAt > now+10 {
		return cachedToken, cachedSign, nil
	}

	// 检查HTTP客户端是否已初始化
	if c.httpClient == nil {
		managedClient, err := newManagedICPHTTPClient(30*time.Second, nil)
		if err != nil {
			c.httpClient = newFailingICPHTTPClient(30*time.Second, err)
		} else {
			c.httpClient = managedClient
		}
	}

	urlStr := "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/auth"
	timeStamp := strconv.FormatInt(time.Now().UnixNano()/1e6, 10) // 毫秒
	authKey := fmt.Sprintf("%x", md5.Sum([]byte("testtest"+timeStamp)))

	data := url.Values{}
	data.Set("authKey", authKey)
	data.Set("timeStamp", timeStamp)

	req, err := http.NewRequest("POST", urlStr, strings.NewReader(data.Encode()))
	if err != nil {
		return "", "", err
	}

	// 增强请求头，模拟真实浏览器
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("Origin", "https://beian.miit.gov.cn")
	req.Header.Set("Referer", "https://beian.miit.gov.cn/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	// 读取响应体
	var reader io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		gzipReader, err := gzip.NewReader(resp.Body)
		if err != nil {
			return "", "", fmt.Errorf("gzip解压失败: %v", err)
		}
		defer gzipReader.Close()
		reader = gzipReader
	}
	body, _ := io.ReadAll(reader)

	if len(body) > 0 && body[0] == '<' {
		preview := string(body)
		if len(preview) > 100 {
			preview = preview[:100] + "..."
		}
		return "", "", fmt.Errorf("返回HTML页面，需要更换IP: %s", preview)
	}

	var auth struct {
		Code   int    `json:"code"`
		Msg    string `json:"msg"`
		Params struct {
			Token  string `json:"bussiness"`
			Sign   string `json:"sign"`
			Expire int64  `json:"expire"`
		} `json:"params"`
	}

	err = json.Unmarshal(body, &auth)
	if err != nil {
		return "", "", fmt.Errorf("JSON解析失败: %v, 响应内容: %s", err, string(body))
	}

	fmt.Printf("📋 API响应: code=%d, msg=%s\n", auth.Code, auth.Msg)
	fmt.Printf("📋 Params: Token长度=%d, Sign长度=%d, Expire=%d\n",
		len(auth.Params.Token), len(auth.Params.Sign), auth.Params.Expire)
	fmt.Printf("📋 完整响应体: %s\n", string(body))

	if auth.Code != 200 {
		return "", "", fmt.Errorf("工信部API认证失败(code=%d): %s", auth.Code, auth.Msg)
	}

	// 设置token过期时间
	expire := auth.Params.Expire
	if expire == 0 {
		expire = 60000 // 默认60秒
	}
	tokenExpireAt = time.Now().Unix() + expire/1000
	cachedToken = auth.Params.Token
	cachedSign = auth.Params.Sign

	fmt.Printf("✅ 成功获取Token (有效期:%d秒)\n", expire/1000)
	fmt.Printf("🔑 实际Token: %s\n", cachedToken)
	fmt.Printf("🔑 实际Sign: %s\n", cachedSign)

	return cachedToken, cachedSign, nil
}

// queryByUnitNameAndType 根据单位名称和服务类型查询
func (c *IcpSearchClient) queryByUnitNameAndType(unitName, serviceType string) ([]string, error) {
	// 添加随机延迟，模拟真人操作（1-3秒）
	sleepTime := time.Duration(1000+rand.Intn(2000)) * time.Millisecond
	time.Sleep(sleepTime)

	var try int
	for try = 0; try < 2; try++ {
		token, _, err := c.getTokenAndSign()
		if err != nil {
			return nil, err
		}

		query := struct {
			UnitName    string `json:"unitName"`
			PageNum     int    `json:"pageNum"`
			PageSize    int    `json:"pageSize"`
			ServiceType string `json:"serviceType"`
		}{
			UnitName:    unitName,
			PageNum:     1,
			PageSize:    10, // 使用默认值10，避免触发限制
			ServiceType: serviceType,
		}

		jsonData, _ := json.Marshal(query)
		url := "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/icpAbbreviateInfo/queryByCondition"

		req, err := http.NewRequest("POST", url, bytes.NewReader(jsonData))
		if err != nil {
			return nil, err
		}

		// 增强请求头，模拟真实浏览器
		req.Header.Set("Accept", "application/json, text/plain, */*")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://beian.miit.gov.cn")
		req.Header.Set("Referer", "https://beian.miit.gov.cn/")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36")
		// 关键：只设置Token（API不再返回Sign）
		req.Header.Set("Token", token)

		tokenPreview := token
		if len(tokenPreview) > 20 {
			tokenPreview = tokenPreview[:20] + "..."
		}
		fmt.Printf("🔑 使用Token: %s\n", tokenPreview)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		// 读取响应体，支持gzip解压
		var reader io.Reader = resp.Body
		if resp.Header.Get("Content-Encoding") == "gzip" {
			gzipReader, err := gzip.NewReader(resp.Body)
			if err != nil {
				return nil, fmt.Errorf("gzip解压失败: %v", err)
			}
			defer gzipReader.Close()
			reader = gzipReader
		}
		body, _ := io.ReadAll(reader)

		// 添加详细的响应日志
		fmt.Printf("📡 查询响应: HTTP状态=%d\n", resp.StatusCode)
		fmt.Printf("📡 响应体长度: %d字节\n", len(body))
		if len(body) < 500 {
			fmt.Printf("📡 完整响应: %s\n", string(body))
		} else {
			fmt.Printf("📡 响应预览: %s...\n", string(body[:500]))
		}

		var qr struct {
			Code   int    `json:"code"`
			Msg    string `json:"msg"`
			Params struct {
				List []struct {
					Domain      string `json:"domain"`
					ServiceName string `json:"serviceName"`
					UnitName    string `json:"unitName"`
				} `json:"list"`
			} `json:"params"`
		}

		err = json.Unmarshal(body, &qr)
		if err != nil {
			return nil, err
		}

		if qr.Code == 401 {
			// 401错误，检查是否是验证码问题
			if strings.Contains(qr.Msg, "验证码") {
				return nil, fmt.Errorf("工信部API已启用验证码机制：%s（程序无法自动完成人机验证）", qr.Msg)
			}
			fmt.Printf("⚠️ Token失效(code=%d, msg=%s)，清除缓存并重新获取\n", qr.Code, qr.Msg)
			cachedToken = ""
			cachedSign = ""
			tokenExpireAt = 0
			continue
		}

		if qr.Code != 200 && strings.Contains(qr.Msg, "token") {
			fmt.Printf("⚠️ Token相关错误(code=%d)，清除缓存并重新获取\n", qr.Code)
			cachedToken = ""
			cachedSign = ""
			tokenExpireAt = 0
			continue
		}

		if qr.Code != 200 {
			// 服务器异常时也清除token，避免用旧token重试
			if strings.Contains(qr.Msg, "服务器异常") || strings.Contains(qr.Msg, "异常") {
				fmt.Printf("⚠️ 服务器异常(code=%d, msg=%s)，清除token缓存\n", qr.Code, qr.Msg)
				fmt.Printf("📄 完整响应: %s\n", string(body))
				cachedToken = ""
				cachedSign = ""
				tokenExpireAt = 0
			}
			return nil, fmt.Errorf("工信部查询失败: %s", qr.Msg)
		}

		if len(qr.Params.List) == 0 {
			return nil, nil
		}

		var result []string
		for _, item := range qr.Params.List {
			if serviceType == "1" {
				result = append(result, item.Domain)
			} else {
				result = append(result, item.ServiceName)
			}
		}

		// 日志记录
		serviceTypeDesc := map[string]string{
			"1": "网站",
			"6": "APP",
			"7": "小程序",
		}[serviceType]

		fmt.Printf("查询到 %s 的%s %d 个\n", unitName, serviceTypeDesc, len(result))

		return result, nil
	}

	return nil, fmt.Errorf("多次尝试后仍然失败")
}

// searchWebsites 查询网站备案信息
func (c *IcpSearchClient) searchWebsites(unitName string) ([]string, error) {
	return c.queryWithRetry(unitName, "1")
}

// searchApps 查询APP备案信息
func (c *IcpSearchClient) searchApps(unitName string) ([]string, error) {
	return c.queryWithRetry(unitName, "6")
}

// searchMiniApps 查询小程序备案信息
func (c *IcpSearchClient) searchMiniApps(unitName string) ([]string, error) {
	return c.queryWithRetry(unitName, "7")
}

// queryWithRetry 带重试的查询函数
func (c *IcpSearchClient) queryWithRetry(unitName, serviceType string) ([]string, error) {
	// 检查HTTP客户端是否已初始化
	if c.httpClient == nil {
		managedClient, err := newManagedICPHTTPClient(10*time.Second, nil)
		if err != nil {
			c.httpClient = newFailingICPHTTPClient(10*time.Second, err)
		} else {
			c.httpClient = managedClient
		}
	}

	// 最多重试3次
	maxRetries := 3
	var lastErr error

	for i := 0; i < maxRetries; i++ {
		results, err := c.queryByUnitNameAndType(unitName, serviceType)
		if err == nil {
			return results, nil
		}

		lastErr = err
		fmt.Printf("查询失败(第%d次尝试): %v\n", i+1, err)

		// 如果是服务器异常，增加更长的延迟
		if strings.Contains(err.Error(), "服务器异常") || strings.Contains(err.Error(), "500") {
			if i < maxRetries-1 {
				fmt.Printf("⚠️ 服务器异常，延迟15-20秒后重试\n")
				sleepTime := time.Duration(15+rand.Intn(5)) * time.Second
				time.Sleep(sleepTime)
			}
		} else if strings.Contains(err.Error(), "invalid character '<'") || strings.Contains(err.Error(), "HTML") {
			// 如果返回HTML，说明IP被限制，增加更长的延迟
			fmt.Printf("⚠️ 检测到反爬虫拦截，延迟10-15秒后重试\n")
			sleepTime := time.Duration(10+rand.Intn(5)) * time.Second
			time.Sleep(sleepTime)
		} else {
			// 随机延迟5-8秒后重试
			sleepTime := time.Duration(5+rand.Intn(3)) * time.Second
			time.Sleep(sleepTime)
		}
	}

	return nil, lastErr
}

// QueryByUnitName 根据单位名称查询ICP备案信息
func (c *IcpSearchClient) QueryByUnitName(ctx context.Context, unitName string) (*IcpSearchResult, error) {
	unitName = strings.TrimSpace(unitName)
	if unitName == "" {
		return nil, fmt.Errorf("单位名称不能为空")
	}

	fmt.Printf("开始查询单位: %s\n", unitName)

	captchaClient := NewICPCaptchaClient("")

	result, err := captchaClient.QueryByUnitNameWithCaptcha(ctx, unitName)
	if err != nil {
		return nil, fmt.Errorf("ICP查询失败: %w", err)
	}

	fmt.Printf("查询完成: %s，找到域名%d 个、APP %d 个、小程序%d 个、快应用%d 个\n", unitName, len(result.Domains), len(result.Apps), len(result.MiniApps), len(result.QuickApps))
	return result, nil
}
