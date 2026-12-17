package icp

import (
	"bytes"
	"context"
	"crypto/md5"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	miitAuthURL                    = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/auth"
	miitGetCheckImageURL           = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/image/getCheckImagePoint"
	miitCheckImageURL              = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/image/checkImage"
	miitQueryByConditionURL        = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/icpAbbreviateInfo/queryByCondition"
	miitQueryDetailByAppAndMiniURL = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/icpAbbreviateInfo/queryDetailByAppAndMiniId"
	defaultQueryPageSize           = 26
	serviceTypeWebsite             = 1
	serviceTypeApp                 = 6
	serviceTypeMiniApp             = 7
	serviceTypeQuickApp            = 8
)

// ICPCaptchaClient 纯 Go 的工信部 ICP 查询客户端。
// modelDir 参数仅保留兼容旧调用方，当前实现不再依赖 ONNX 模型。
type ICPCaptchaClient struct {
	httpClient    *http.Client
	hardcodedSign string
}

type captchaImageParams struct {
	BigImage   string `json:"bigImage"`
	SmallImage string `json:"smallImage"`
	UUID       string `json:"uuid"`
}

type queryCredential struct {
	token       string
	sign        string
	uuid        string
	header      map[string]string
	withCaptcha bool
}

type queryPageItem struct {
	DataID           interface{} `json:"dataId"`
	Domain           string      `json:"domain"`
	ServiceName      string      `json:"serviceName"`
	UnitName         string      `json:"unitName"`
	ServiceLicence   string      `json:"serviceLicence"`
	NatureName       string      `json:"natureName"`
	UpdateRecordTime string      `json:"updateRecordTime"`
	Version          string      `json:"version"`
}

type queryPageResponse struct {
	Code    int    `json:"code"`
	Msg     string `json:"msg"`
	Message string `json:"message"`
	Success bool   `json:"success"`
	Params  struct {
		List  []queryPageItem `json:"list"`
		Total int             `json:"total"`
	} `json:"params"`
}

type serviceQuery struct {
	serviceType int
	label       string
}

type queryExecutionOptions struct {
	requireAllSuccess bool
	confirmEmpty      bool
	maxAttempts       int
}

// WebsiteRecord ICP 网站备案记录。
type WebsiteRecord struct {
	Domain           string `json:"domain"`
	ServiceName      string `json:"serviceName"`
	UnitName         string `json:"unitName"`
	ServiceLicence   string `json:"serviceLicence"`
	NatureName       string `json:"natureName"`
	UpdateRecordTime string `json:"updateRecordTime"`
}

func newHTTPClient() *http.Client {
	baseTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 30,
		IdleConnTimeout:     30 * time.Second,
	}
	client, err := newManagedICPHTTPClient(30*time.Second, baseTransport)
	if err != nil {
		return newFailingICPHTTPClient(30*time.Second, err)
	}
	return client
}

func NewICPCaptchaClient(modelDir string) *ICPCaptchaClient {
	_ = modelDir
	return &ICPCaptchaClient{
		httpClient:    newHTTPClient(),
		hardcodedSign: "eyJ0eXBlIjozLCJleHREYXRhIjp7InZhZnljb2RlX2ltYWdlX2tleSI6IjUyZWI1ZTcyODViNzRmNWJhM2YwYzBkNTg0YTg3NmVmIn0sImUiOjE3NTY5NzAyNDg4MjN9.Ngpkwn4T7sQoQF9pCk_sQQpH61wQUEKnK2sQ8hDIq-Q",
	}
}

func (c *ICPCaptchaClient) baseHeader() map[string]string {
	return map[string]string{
		"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.41 Safari/537.36 Edg/101.0.1210.32",
		"Origin":     "https://beian.miit.gov.cn",
		"Referer":    "https://beian.miit.gov.cn/",
		"Cookie":     fmt.Sprintf("__jsluid_s=%s", randomHex(32)),
		"Accept":     "application/json, text/plain, */*",
	}
}

func (c *ICPCaptchaClient) QueryByUnitNameWithCaptcha(ctx context.Context, unitName string) (*IcpSearchResult, error) {
	unitName = strings.TrimSpace(unitName)
	if unitName == "" {
		return nil, fmt.Errorf("单位名称不能为空")
	}

	result, err := c.queryByKeyword(ctx, "unitName", unitName, []serviceQuery{
		{serviceTypeWebsite, "网站"},
		{serviceTypeApp, "APP"},
		{serviceTypeMiniApp, "小程序"},
		{serviceTypeQuickApp, "快应用"},
	}, queryExecutionOptions{
		requireAllSuccess: false,
		confirmEmpty:      false,
		maxAttempts:       3,
	})
	if err != nil {
		return nil, err
	}
	if result.UnitName == "" {
		result.UnitName = unitName
	}

	return result, nil
}

// QueryWebsiteRecordsByUnitName queries only website ICP records for a unit.
// The ICP query page only renders domain/website rows, so avoiding APP/mini-app
// service types keeps each company target within its single-target timeout.
func (c *ICPCaptchaClient) QueryWebsiteRecordsByUnitName(ctx context.Context, unitName string) ([]WebsiteRecord, error) {
	unitName = strings.TrimSpace(unitName)
	if unitName == "" {
		return nil, fmt.Errorf("单位名称不能为空")
	}

	items, err := c.queryServiceStableByKeyword(ctx, "unitName", unitName, serviceTypeWebsite, queryExecutionOptions{
		requireAllSuccess: true,
		confirmEmpty:      false,
		maxAttempts:       3,
	})
	if err != nil {
		return nil, err
	}

	records := make([]WebsiteRecord, 0, len(items))
	for _, item := range items {
		records = append(records, WebsiteRecord{
			Domain:           strings.TrimSpace(item.Domain),
			ServiceName:      strings.TrimSpace(item.ServiceName),
			UnitName:         strings.TrimSpace(item.UnitName),
			ServiceLicence:   strings.TrimSpace(item.ServiceLicence),
			NatureName:       strings.TrimSpace(item.NatureName),
			UpdateRecordTime: strings.TrimSpace(item.UpdateRecordTime),
		})
	}
	return records, nil
}

// QueryProductsByUnitName 仅查询 APP/小程序/快应用。
// strict 模式下任一所选产品类型查询失败都会返回错误，避免上层把不完整结果误当成最终结果。
func (c *ICPCaptchaClient) QueryProductsByUnitName(ctx context.Context, unitName string, productTypes []string) (*IcpSearchResult, error) {
	unitName = strings.TrimSpace(unitName)
	if unitName == "" {
		return nil, fmt.Errorf("单位名称不能为空")
	}

	queries := buildProductServiceQueries(productTypes)
	result, err := c.queryByKeyword(ctx, "unitName", unitName, queries, queryExecutionOptions{
		requireAllSuccess: true,
		confirmEmpty:      true,
		maxAttempts:       4,
	})
	if err != nil {
		return nil, err
	}
	if result.UnitName == "" {
		result.UnitName = unitName
	}

	return result, nil
}

func buildProductServiceQueries(productTypes []string) []serviceQuery {
	seen := make(map[int]struct{})
	queries := make([]serviceQuery, 0, 3)
	appendQuery := func(serviceType int, label string) {
		if _, exists := seen[serviceType]; exists {
			return
		}
		seen[serviceType] = struct{}{}
		queries = append(queries, serviceQuery{serviceType: serviceType, label: label})
	}

	for _, productType := range productTypes {
		switch strings.ToLower(strings.TrimSpace(productType)) {
		case "", "all":
			// ignore
		case "app", "apps", "android", "ios":
			appendQuery(serviceTypeApp, "APP")
		case "miniapp", "mini_app", "mini-program", "miniprogram", "wxapp", "wechat", "wechat_miniapp", "小程序":
			appendQuery(serviceTypeMiniApp, "小程序")
		case "quickapp", "quick_app", "quick-app", "快应用":
			appendQuery(serviceTypeQuickApp, "快应用")
		}
	}

	if len(queries) == 0 {
		return []serviceQuery{
			{serviceTypeApp, "APP"},
			{serviceTypeMiniApp, "小程序"},
			{serviceTypeQuickApp, "快应用"},
		}
	}

	return queries
}

func (c *ICPCaptchaClient) QueryWebsiteRecordsByICPNumber(ctx context.Context, icpNumber string) ([]WebsiteRecord, error) {
	items, err := c.queryServiceStableByKeyword(ctx, "serviceLicence", strings.TrimSpace(icpNumber), serviceTypeWebsite, queryExecutionOptions{
		requireAllSuccess: true,
		confirmEmpty:      false,
		maxAttempts:       3,
	})
	if err != nil {
		return nil, err
	}

	records := make([]WebsiteRecord, 0, len(items))
	for _, item := range items {
		records = append(records, WebsiteRecord{
			Domain:           strings.TrimSpace(item.Domain),
			ServiceName:      strings.TrimSpace(item.ServiceName),
			UnitName:         strings.TrimSpace(item.UnitName),
			ServiceLicence:   strings.TrimSpace(item.ServiceLicence),
			NatureName:       strings.TrimSpace(item.NatureName),
			UpdateRecordTime: strings.TrimSpace(item.UpdateRecordTime),
		})
	}

	return records, nil
}

func (c *ICPCaptchaClient) queryByKeyword(ctx context.Context, fieldKey, keyword string, queries []serviceQuery, opts queryExecutionOptions) (*IcpSearchResult, error) {
	if len(queries) == 0 {
		return nil, fmt.Errorf("查询类型不能为空")
	}

	result := &IcpSearchResult{
		Domains:   make([]string, 0),
		Apps:      make([]string, 0),
		MiniApps:  make([]string, 0),
		QuickApps: make([]string, 0),
	}

	seenDomains := make(map[string]struct{})
	seenApps := make(map[string]struct{})
	seenMiniApps := make(map[string]struct{})
	seenQuickApps := make(map[string]struct{})

	var errs []string
	successCount := 0

	for idx, query := range queries {
		items, err := c.queryServiceStableByKeyword(ctx, fieldKey, keyword, query.serviceType, opts)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s查询失败: %v", query.label, err))
			if opts.requireAllSuccess {
				return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
			}
		} else {
			successCount++
			appendQueryItems(result, query.serviceType, seenDomains, seenApps, seenMiniApps, seenQuickApps, items)
		}

		if idx < len(queries)-1 {
			if err := sleepWithContext(ctx, 300*time.Millisecond); err != nil {
				return nil, err
			}
		}
	}

	if successCount == 0 {
		return nil, fmt.Errorf("ICP查询失败: %s", strings.Join(errs, "; "))
	}
	if opts.requireAllSuccess && len(errs) > 0 {
		return nil, fmt.Errorf("ICP查询不完整: %s", strings.Join(errs, "; "))
	}

	return result, nil
}

func (c *ICPCaptchaClient) queryServiceStableByKeyword(ctx context.Context, fieldKey, keyword string, serviceType int, opts queryExecutionOptions) ([]queryPageItem, error) {
	attempts := opts.maxAttempts
	if attempts <= 0 {
		attempts = 3
	}

	needsEmptyConfirmation := opts.confirmEmpty
	var lastErr error

	for attempt := 1; attempt <= attempts; attempt++ {
		items, err := c.queryServiceAllPagesByKeyword(ctx, fieldKey, keyword, serviceType)
		if err == nil {
			if len(items) == 0 && needsEmptyConfirmation {
				needsEmptyConfirmation = false
				if attempt < attempts {
					if err := sleepWithContext(ctx, time.Duration(attempt)*350*time.Millisecond); err != nil {
						return nil, err
					}
					continue
				}
			}
			return items, nil
		}

		lastErr = err
		if attempt < attempts {
			if err := sleepWithContext(ctx, time.Duration(attempt)*500*time.Millisecond); err != nil {
				return nil, err
			}
		}
	}

	if lastErr == nil {
		return []queryPageItem{}, nil
	}
	return nil, lastErr
}

func (c *ICPCaptchaClient) queryServiceAllPagesByKeyword(ctx context.Context, fieldKey, keyword string, serviceType int) ([]queryPageItem, error) {
	firstPage, total, err := c.queryPageWithFallbackByKeyword(ctx, fieldKey, keyword, 1, defaultQueryPageSize, serviceType)
	if err != nil {
		return nil, err
	}

	allItems := append([]queryPageItem{}, firstPage...)
	if total <= len(firstPage) || total == 0 {
		return allItems, nil
	}

	totalPages := (total + defaultQueryPageSize - 1) / defaultQueryPageSize
	for page := 2; page <= totalPages; page++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		items, _, err := c.queryPageWithFallbackByKeyword(ctx, fieldKey, keyword, page, defaultQueryPageSize, serviceType)
		if err != nil {
			return nil, fmt.Errorf("第%d页查询失败: %w", page, err)
		}
		allItems = append(allItems, items...)

		if page < totalPages {
			if err := sleepWithContext(ctx, 300*time.Millisecond); err != nil {
				return nil, err
			}
		}
	}

	return allItems, nil
}

func appendQueryItems(
	result *IcpSearchResult,
	serviceType int,
	seenDomains, seenApps, seenMiniApps, seenQuickApps map[string]struct{},
	items []queryPageItem,
) {
	for _, item := range items {
		if result.UnitName == "" && item.UnitName != "" {
			result.UnitName = item.UnitName
		}
		if result.IcpNumber == "" && item.ServiceLicence != "" {
			result.IcpNumber = item.ServiceLicence
		}
		if result.ServiceType == "" && item.NatureName != "" {
			result.ServiceType = item.NatureName
		}

		switch serviceType {
		case serviceTypeWebsite:
			name := strings.TrimSpace(item.Domain)
			if name == "" {
				continue
			}
			if _, exists := seenDomains[name]; exists {
				continue
			}
			seenDomains[name] = struct{}{}
			result.Domains = append(result.Domains, name)
		case serviceTypeApp:
			appendUniqueProduct(result.Apps, seenApps, strings.TrimSpace(item.ServiceName), &result.Apps)
		case serviceTypeMiniApp:
			appendUniqueProduct(result.MiniApps, seenMiniApps, strings.TrimSpace(item.ServiceName), &result.MiniApps)
		case serviceTypeQuickApp:
			appendUniqueProduct(result.QuickApps, seenQuickApps, strings.TrimSpace(item.ServiceName), &result.QuickApps)
		}
	}
}

func appendUniqueProduct(_ []string, seen map[string]struct{}, name string, target *[]string) {
	if name == "" {
		return
	}
	if _, exists := seen[name]; exists {
		return
	}
	seen[name] = struct{}{}
	*target = append(*target, name)
}

func (c *ICPCaptchaClient) queryPageWithFallbackByKeyword(ctx context.Context, fieldKey, keyword string, pageNum, pageSize, serviceType int) ([]queryPageItem, int, error) {
	noCaptchaCred, noCaptchaErr := c.prepareNoCaptchaCredential(ctx)
	if noCaptchaErr == nil {
		items, total, err := c.miitQueryPageByKeyword(ctx, fieldKey, keyword, pageNum, pageSize, serviceType, noCaptchaCred)
		if err == nil {
			return items, total, nil
		}
		noCaptchaErr = err
	}

	var captchaErr error
	for attempt := 1; attempt <= 5; attempt++ {
		cred, err := c.prepareCaptchaCredential(ctx)
		if err == nil {
			items, total, queryErr := c.miitQueryPageByKeyword(ctx, fieldKey, keyword, pageNum, pageSize, serviceType, cred)
			if queryErr == nil {
				return items, total, nil
			}
			captchaErr = queryErr
		} else {
			captchaErr = err
		}

		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if attempt < 5 {
			if err := sleepWithContext(ctx, time.Duration(attempt)*500*time.Millisecond); err != nil {
				return nil, 0, err
			}
		}
	}

	if noCaptchaErr != nil && captchaErr != nil {
		return nil, 0, fmt.Errorf("非验证码模式失败: %v; 滑块模式失败: %v", noCaptchaErr, captchaErr)
	}
	if captchaErr != nil {
		return nil, 0, captchaErr
	}
	return nil, 0, noCaptchaErr
}

func (c *ICPCaptchaClient) prepareNoCaptchaCredential(ctx context.Context) (queryCredential, error) {
	token, header, err := c.miitAuth(ctx)
	if err != nil {
		return queryCredential{}, err
	}
	return queryCredential{
		token:  token,
		sign:   c.hardcodedSign,
		header: header,
	}, nil
}

func (c *ICPCaptchaClient) prepareCaptchaCredential(ctx context.Context) (queryCredential, error) {
	token, header, err := c.miitAuth(ctx)
	if err != nil {
		return queryCredential{}, err
	}

	params, err := c.miitGetImage(ctx, token, header)
	if err != nil {
		return queryCredential{}, err
	}

	matched, offset := matchSliderOffset(params.SmallImage, params.BigImage)
	if !matched {
		return queryCredential{}, fmt.Errorf("滑块缺口识别失败")
	}

	sign, err := c.miitCheckImage(ctx, token, params.UUID, offset, header)
	if err != nil {
		return queryCredential{}, err
	}

	return queryCredential{
		token:       token,
		sign:        sign,
		uuid:        params.UUID,
		header:      header,
		withCaptcha: true,
	}, nil
}

func (c *ICPCaptchaClient) miitAuth(ctx context.Context) (string, map[string]string, error) {
	header := c.baseHeader()
	timeStamp := time.Now().UnixMilli()
	authKey := fmt.Sprintf("%x", md5.Sum([]byte(fmt.Sprintf("testtest%d", timeStamp))))
	formData := fmt.Sprintf("authKey=%s&timeStamp=%d", authKey, timeStamp)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, miitAuthURL, strings.NewReader(formData))
	if err != nil {
		return "", nil, err
	}
	applyHeaders(req, header)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	body, err := c.doRequest(req)
	if err != nil {
		return "", nil, err
	}

	var resp struct {
		Code   int    `json:"code"`
		Msg    string `json:"msg"`
		Params struct {
			Token string `json:"bussiness"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", nil, fmt.Errorf("auth 解析失败: %v, body=%s", err, truncateBytes(body, 200))
	}
	if resp.Code != 200 {
		return "", nil, fmt.Errorf("auth 失败 code=%d msg=%s", resp.Code, resp.Msg)
	}
	if resp.Params.Token == "" {
		return "", nil, fmt.Errorf("auth 未返回 token")
	}

	return resp.Params.Token, header, nil
}

func (c *ICPCaptchaClient) miitGetImage(ctx context.Context, token string, baseHeader map[string]string) (*captchaImageParams, error) {
	payload, _ := json.Marshal(map[string]string{"clientUid": "point-" + newUUID()})
	header := copyStringMap(baseHeader)
	header["Token"] = token

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, miitGetCheckImageURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	applyHeaders(req, header)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(payload)))

	body, err := c.doRequest(req)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Code   int                `json:"code"`
		Msg    string             `json:"msg"`
		Params captchaImageParams `json:"params"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("验证码响应解析失败: %v, body=%s", err, truncateBytes(body, 200))
	}
	if resp.Code != 0 && resp.Code != 200 {
		return nil, fmt.Errorf("获取验证码失败 code=%d msg=%s", resp.Code, resp.Msg)
	}
	if resp.Params.UUID == "" || resp.Params.BigImage == "" || resp.Params.SmallImage == "" {
		return nil, fmt.Errorf("验证码数据不完整")
	}

	return &resp.Params, nil
}

func (c *ICPCaptchaClient) miitCheckImage(ctx context.Context, token, uuid string, offset int, baseHeader map[string]string) (string, error) {
	payload, _ := json.Marshal(map[string]string{
		"key":   uuid,
		"value": fmt.Sprintf("%d", offset),
	})
	header := copyStringMap(baseHeader)
	header["Token"] = token

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, miitCheckImageURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	applyHeaders(req, header)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(payload)))

	body, err := c.doRequest(req)
	if err != nil {
		return "", err
	}

	var resp struct {
		Code    int             `json:"code"`
		Msg     string          `json:"msg"`
		Success bool            `json:"success"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("checkImage 解析失败: %v, body=%s", err, truncateBytes(body, 200))
	}
	if !resp.Success {
		return "", fmt.Errorf("验证码校验失败 code=%d msg=%s", resp.Code, resp.Msg)
	}

	var sign string
	if err := json.Unmarshal(resp.Params, &sign); err != nil {
		var params struct {
			Sign string `json:"sign"`
		}
		if err := json.Unmarshal(resp.Params, &params); err != nil {
			return "", fmt.Errorf("checkImage 未返回 sign")
		}
		sign = params.Sign
	}
	if sign == "" {
		return "", fmt.Errorf("checkImage sign 为空")
	}

	return sign, nil
}

func (c *ICPCaptchaClient) miitQueryPageByKeyword(ctx context.Context, fieldKey, keyword string, pageNum, pageSize, serviceType int, cred queryCredential) ([]queryPageItem, int, error) {
	fieldKey = strings.TrimSpace(fieldKey)
	if fieldKey == "" {
		fieldKey = "unitName"
	}
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, 0, fmt.Errorf("查询内容不能为空")
	}

	payloadMap := map[string]interface{}{
		"pageNum":     pageNum,
		"pageSize":    pageSize,
		"serviceType": serviceType,
		fieldKey:      keyword,
	}
	payload, _ := json.Marshal(payloadMap)

	url := miitQueryByConditionURL
	header := copyStringMap(cred.header)
	header["Token"] = cred.token
	header["Sign"] = cred.sign
	if cred.withCaptcha {
		header["Uuid"] = cred.uuid
	} else {
		url += "/"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	applyHeaders(req, header)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(payload)))

	body, err := c.doRequest(req)
	if err != nil {
		return nil, 0, err
	}

	var resp queryPageResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("查询响应解析失败: %v, body=%s", err, truncateBytes(body, 200))
	}

	msg := firstNonEmpty(resp.Msg, resp.Message)
	if resp.Code != 0 && resp.Code != 200 {
		return nil, 0, fmt.Errorf("查询失败 code=%d msg=%s", resp.Code, msg)
	}
	if resp.Code == 0 && !resp.Success && msg != "" {
		return nil, 0, fmt.Errorf("查询失败 msg=%s", msg)
	}

	items := resp.Params.List
	if serviceType != serviceTypeWebsite && len(items) > 0 {
		items = c.processDetailResults(ctx, items, serviceType, cred)
	}

	return items, resp.Params.Total, nil
}

func (c *ICPCaptchaClient) processDetailResults(ctx context.Context, items []queryPageItem, serviceType int, cred queryCredential) []queryPageItem {
	if len(items) == 0 {
		return items
	}

	maxConc := 4
	if len(items) < maxConc {
		maxConc = len(items)
	}

	sem := make(chan struct{}, maxConc)
	detailed := make([]queryPageItem, len(items))
	filled := make([]bool, len(items))
	var wg sync.WaitGroup

	for i, item := range items {
		if item.DataID == nil {
			detailed[i] = item
			filled[i] = true
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, base queryPageItem) {
			defer wg.Done()
			defer func() { <-sem }()

			detail, err := c.getAppAndMiniDetail(ctx, base.DataID, serviceType, cred)
			if err != nil {
				detailed[idx] = base
				filled[idx] = true
				return
			}
			detailed[idx] = mergeQueryItem(base, detail)
			filled[idx] = true
		}(i, item)
	}

	wg.Wait()
	for i := range items {
		if !filled[i] {
			detailed[i] = items[i]
		}
	}

	return detailed
}

func (c *ICPCaptchaClient) getAppAndMiniDetail(ctx context.Context, dataID interface{}, serviceType int, cred queryCredential) (queryPageItem, error) {
	payload, _ := json.Marshal(map[string]interface{}{
		"dataId":      dataID,
		"serviceType": serviceType,
	})

	header := copyStringMap(cred.header)
	header["Token"] = cred.token
	header["Sign"] = cred.sign
	if cred.withCaptcha {
		header["Uuid"] = cred.uuid
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, miitQueryDetailByAppAndMiniURL, bytes.NewReader(payload))
	if err != nil {
		return queryPageItem{}, err
	}
	applyHeaders(req, header)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(payload)))

	body, err := c.doRequest(req)
	if err != nil {
		return queryPageItem{}, err
	}

	var resp struct {
		Code    int           `json:"code"`
		Msg     string        `json:"msg"`
		Message string        `json:"message"`
		Success bool          `json:"success"`
		Params  queryPageItem `json:"params"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return queryPageItem{}, fmt.Errorf("详情响应解析失败: %v, body=%s", err, truncateBytes(body, 200))
	}

	msg := firstNonEmpty(resp.Msg, resp.Message)
	if resp.Code != 0 && resp.Code != 200 {
		return queryPageItem{}, fmt.Errorf("详情查询失败 code=%d msg=%s", resp.Code, msg)
	}
	if resp.Code == 0 && !resp.Success && msg != "" {
		return queryPageItem{}, fmt.Errorf("详情查询失败 msg=%s", msg)
	}

	return resp.Params, nil
}

func mergeQueryItem(base, detail queryPageItem) queryPageItem {
	if detail.DataID == nil {
		detail.DataID = base.DataID
	}
	if detail.Domain == "" {
		detail.Domain = base.Domain
	}
	if detail.ServiceName == "" {
		detail.ServiceName = base.ServiceName
	}
	if detail.UnitName == "" {
		detail.UnitName = base.UnitName
	}
	if detail.ServiceLicence == "" {
		detail.ServiceLicence = base.ServiceLicence
	}
	if detail.NatureName == "" {
		detail.NatureName = base.NatureName
	}
	if detail.UpdateRecordTime == "" {
		detail.UpdateRecordTime = base.UpdateRecordTime
	}
	if detail.Version == "" {
		detail.Version = base.Version
	}
	return detail
}

func (c *ICPCaptchaClient) doRequest(req *http.Request) ([]byte, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	bodyStr := string(body)
	if strings.Contains(bodyStr, "当前访问疑似黑客攻击") {
		return nil, fmt.Errorf("当前访问已被创宇盾拦截")
	}
	if err := checkWAFBlock(body); err != nil {
		return nil, err
	}

	return body, nil
}

func applyHeaders(req *http.Request, header map[string]string) {
	for k, v := range header {
		req.Header.Set(k, v)
	}
}

func copyStringMap(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := crand.Read(b); err != nil {
		return fmt.Sprintf("%s-%s-%s-%s-%s", randomHex(8), randomHex(4), randomHex(4), randomHex(4), randomHex(12))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4],
		b[4:6],
		b[6:8],
		b[8:10],
		b[10:16],
	)
}

func randomHex(length int) string {
	if length <= 0 {
		return ""
	}
	buf := make([]byte, (length+1)/2)
	if _, err := crand.Read(buf); err != nil {
		fallback := fmt.Sprintf("%x", time.Now().UnixNano())
		if len(fallback) >= length {
			return fallback[:length]
		}
		return fallback + strings.Repeat("0", length-len(fallback))
	}
	hexStr := hex.EncodeToString(buf)
	if len(hexStr) > length {
		return hexStr[:length]
	}
	return hexStr
}

func truncateBytes(data []byte, maxLen int) string {
	if len(data) <= maxLen {
		return string(data)
	}
	return string(data[:maxLen]) + "..."
}

func checkWAFBlock(body []byte) error {
	if len(body) == 0 {
		return fmt.Errorf("响应体为空")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		s := string(trimmed)
		if strings.Contains(s, "frequency_high") || strings.Contains(s, "访问频率") {
			return fmt.Errorf("请求频率过高，被 WAF 限流")
		}
		if strings.Contains(s, "error_403") || strings.Contains(s, "黑客") {
			return fmt.Errorf("被 WAF 拦截(403): %s", truncateBytes(trimmed, 100))
		}
		return fmt.Errorf("收到 HTML 响应: %s", truncateBytes(trimmed, 100))
	}
	return nil
}

// CheckHealth 保留兼容旧接口，纯滑块实现无需外部模型服务。
func (c *ICPCaptchaClient) CheckHealth() error {
	return nil
}
