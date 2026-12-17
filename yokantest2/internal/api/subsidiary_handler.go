package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// mask 对敏感值做脱敏（显示前8个字符 + 长度）
func mask(v string) string {
	if v == "" {
		return "<empty>"
	}
	r := []rune(strings.TrimSpace(v))
	n := len(r)
	head := 8
	if n < head {
		head = n
	}
	return fmt.Sprintf("%s*** (len=%d)", string(r[:head]), n)
}

// 使用相对路径（相对于服务运行目录，一般为 yokantest2）
const subsidiaryConfigRelPath = "data/global-config.json"

func getSubsidiaryConfigPath() string {
	abs, err := filepath.Abs(subsidiaryConfigRelPath)
	if err != nil {
		return subsidiaryConfigRelPath
	}
	return abs
}

// newHTTPClient 统一创建 HTTP 客户端，优先使用 global-config，全局不可用时允许环境变量兜底。
func newHTTPClient(timeout time.Duration) (*http.Client, error) {
	transport := newSubsidiaryTransport()

	managedTransport, err := utils.CreateManagedHTTPTransport(transport, utils.ManagedTransportOptions{
		TrafficClass:     utils.ProxyClassThirdPartyAPI,
		AllowEnvFallback: true,
	})
	if err != nil {
		return nil, err
	}
	disableSubsidiaryHTTP2(managedTransport)

	return &http.Client{
		Timeout:   timeout,
		Transport: managedTransport,
	}, nil
}

func newSubsidiaryTransport() *http.Transport {
	transport := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
	}
	disableSubsidiaryHTTP2(transport)
	return transport
}

func disableSubsidiaryHTTP2(transport *http.Transport) {
	if transport == nil {
		return
	}
	transport.ForceAttemptHTTP2 = false
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	}
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
}

func isHTTP2FrameOnHTTP1Error(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "malformed HTTP response") && strings.Contains(msg, "\x00\x00")
}

func explainSubsidiaryHTTPError(source string, err error) error {
	if isHTTP2FrameOnHTTP1Error(err) {
		return fmt.Errorf("%s 数据源协议协商异常：对端或代理返回了 HTTP/2 帧，但当前连接按 HTTP/1.x 解析。已在子公司查询客户端禁用 HTTP/2；如果仍出现，请检查全局代理是否会强制 HTTP/2 或拦截 TLS。原始错误: %w", source, err)
	}
	return err
}

// 从任意 JSON 结构里按 key 名候选查找第一个字符串值
func findStringByKeys(obj interface{}, keys ...string) (string, bool) {
	switch v := obj.(type) {
	case map[string]interface{}:
		// 直接命中
		for _, k := range keys {
			if val, ok := v[k]; ok {
				if s, ok2 := val.(string); ok2 && s != "" {
					return s, true
				}
				// 有可能是数字
				switch n := val.(type) {
				case float64:
					return fmt.Sprintf("%.0f", n), true
				case int:
					return fmt.Sprintf("%d", n), true
				}
			}
		}
		// 递归子节点
		for _, child := range v {
			if s, ok := findStringByKeys(child, keys...); ok {
				return s, true
			}
		}
	case []interface{}:
		for _, it := range v {
			if s, ok := findStringByKeys(it, keys...); ok {
				return s, true
			}
		}
	}
	return "", false
}

func getStringField(m map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if val, ok := m[key]; ok {
			switch vv := val.(type) {
			case string:
				s := strings.TrimSpace(vv)
				if s != "" {
					return s
				}
			case float64:
				return strings.TrimSpace(fmt.Sprintf("%.4f", vv))
			case int:
				return fmt.Sprintf("%d", vv)
			}
		}
	}
	return ""
}

func normalizeRatioValue(val interface{}) (float64, string) {
	switch vv := val.(type) {
	case string:
		raw := strings.TrimSpace(vv)
		if raw == "" {
			return 0, ""
		}
		noPercent := strings.TrimSuffix(raw, "%")
		noPercent = strings.ReplaceAll(noPercent, ",", "")
		if parsed, err := strconv.ParseFloat(noPercent, 64); err == nil {
			if !strings.Contains(raw, "%") && parsed > 0 && parsed <= 1 {
				return parsed * 100, raw
			}
			return parsed, raw
		}
		return 0, raw
	case float64:
		if vv > 0 && vv <= 1 {
			return vv * 100, fmt.Sprintf("%.4f", vv)
		}
		return vv, fmt.Sprintf("%.4f", vv)
	case int:
		return float64(vv), fmt.Sprintf("%d", vv)
	}
	return 0, ""
}

func extractRatio(m map[string]interface{}, keys ...string) (float64, string) {
	for _, key := range keys {
		if val, ok := m[key]; ok {
			if ratio, raw := normalizeRatioValue(val); raw != "" || ratio != 0 {
				return ratio, raw
			}
		}
	}
	return 0, ""
}

func mergeSource(existing, incoming string) string {
	if incoming == "" {
		return existing
	}
	if existing == "" {
		return incoming
	}
	if strings.Contains(existing, incoming) {
		return existing
	}
	return existing + ", " + incoming
}

func (h *SubsidiaryHandler) syncTycDerived(explicitTycid string) {
	explicitTycid = strings.TrimSpace(explicitTycid)
	h.tycID = explicitTycid
	h.tycAuthToken = ""
	if h.tycCookie == "" {
		return
	}
	for _, p := range strings.Split(h.tycCookie, ";") {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(strings.ToUpper(kv[0]))
		value := strings.TrimSpace(kv[1])
		switch key {
		case "TYCID":
			if h.tycID == "" {
				h.tycID = value
			}
		case "AUTH_TOKEN":
			h.tycAuthToken = value
		}
	}
}

// SubsidiaryHandler 子公司查询处理器
type SubsidiaryHandler struct {
	// API配置
	tianYanChaToken string
	qiChaChaToken   string
	aiQiChaToken    string
	fengBirdToken   string
	// 兼容 ENSCan：使用站点 Cookie 和 Tycid
	tycCookie    string
	tycID        string
	tycAuthToken string
	aqcCookie    string
	rbCookie     string
	// 🔥 asynq 任务客户端
	TaskClient *taskqueue.TaskClient
	DB         *gorm.DB
}

// globalConfig 用于解析/写回全局配置文件（兼容新旧字段）
type globalConfig struct {
	Subsidiary struct {
		TianYanCha struct {
			Token   string `json:"token"`
			Cookie  string `json:"cookie"`
			Tycid   string `json:"tycid"`
			BaseURL string `json:"base_url"`
		} `json:"tianyancha"`
		AiQiCha struct {
			Token   string `json:"token"`
			Cookie  string `json:"cookie"`
			BaseURL string `json:"base_url"`
		} `json:"aiqicha"`
		RiskBird struct {
			Token   string `json:"token"`
			Cookie  string `json:"cookie"`
			BaseURL string `json:"base_url"`
		} `json:"riskbird"`
		FengBird struct {
			Token   string `json:"token"`
			Cookie  string `json:"cookie"`
			BaseURL string `json:"base_url"`
		} `json:"fengbird"`
	} `json:"subsidiary"`
}

// loadTokensFromFile 热加载：从配置文件读取并更新到内存
func (h *SubsidiaryHandler) loadTokensFromFile() {
	path := getSubsidiaryConfigPath()
	data, err := os.ReadFile(path)
	if err != nil {
		// 文件不存在或读失败时不打断流程
		fmt.Printf("[CONF] read failed: %s err=%v\n", path, err)
		return
	}
	var cfg globalConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		fmt.Printf("[CONF] json unmarshal failed: %s err=%v\n", path, err)
		return
	}
	// 读取天眼查配置
	tycCookie := cfg.Subsidiary.TianYanCha.Cookie
	if tycCookie == "" {
		tycCookie = cfg.Subsidiary.TianYanCha.Token
	}
	h.tycCookie = tycCookie
	h.tianYanChaToken = tycCookie
	h.syncTycDerived(cfg.Subsidiary.TianYanCha.Tycid)
	// 从 Cookie 解析 X-Auth-Token（部分接口需要）
	authToken := ""
	if h.tycCookie != "" {
		for _, p := range strings.Split(h.tycCookie, ";") {
			pp := strings.TrimSpace(p)
			if strings.HasPrefix(pp, "auth_token=") || strings.HasPrefix(pp, "AUTH_TOKEN=") {
				authToken = strings.TrimPrefix(pp, "auth_token=")
				authToken = strings.TrimPrefix(authToken, "AUTH_TOKEN=")
				break
			}
		}
	}

	// 读取爱企查配置
	aqcCookie := cfg.Subsidiary.AiQiCha.Cookie
	if aqcCookie == "" {
		aqcCookie = cfg.Subsidiary.AiQiCha.Token
	}
	h.aqcCookie = aqcCookie
	h.aiQiChaToken = aqcCookie

	// 读取风鸟/风险鸟配置（两者兼容）
	riskCookie := cfg.Subsidiary.RiskBird.Cookie
	if riskCookie == "" {
		riskCookie = cfg.Subsidiary.RiskBird.Token
	}
	if riskCookie == "" {
		riskCookie = cfg.Subsidiary.FengBird.Cookie
	}
	if riskCookie == "" {
		riskCookie = cfg.Subsidiary.FengBird.Token
	}
	h.rbCookie = riskCookie
	h.fengBirdToken = riskCookie

	fmt.Printf("[CONF] loaded from %s\n", path)
	fmt.Printf("       tianyancha.cookie=%s tycid=%s\n", mask(h.tycCookie), mask(h.tycID))
	fmt.Printf("       aiqicha.cookie=%s\n", mask(h.aqcCookie))
	fmt.Printf("       riskbird.cookie=%s\n", mask(h.rbCookie))
}

// writeTokensToFile 将内存的 token 写回到配置文件（与现有字段合并，保留其他配置）
func (h *SubsidiaryHandler) writeTokensToFile() error {
	path := getSubsidiaryConfigPath()

	// 读取现有配置文件为 map，保留所有字段
	existingConfig := make(map[string]interface{})
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &existingConfig)
	}

	// 构建新的 subsidiary 配置（只使用 riskbird，前端统一用这个字段）
	subsidiaryConfig := map[string]interface{}{
		"tianyancha": map[string]interface{}{
			"token":    h.tycCookie,
			"cookie":   h.tycCookie,
			"tycid":    h.tycID,
			"base_url": "",
		},
		"aiqicha": map[string]interface{}{
			"token":    h.aqcCookie,
			"cookie":   h.aqcCookie,
			"base_url": "",
		},
		"riskbird": map[string]interface{}{
			"token":    h.rbCookie,
			"cookie":   h.rbCookie,
			"base_url": "",
		},
	}

	// 只更新 subsidiary 字段，保留其他配置
	existingConfig["subsidiary"] = subsidiaryConfig

	out, err := json.MarshalIndent(existingConfig, "", "  ")
	if err != nil {
		fmt.Printf("[CONF] marshal failed: %v\n", err)
		return err
	}
	if err := os.WriteFile(path, out, 0644); err != nil {
		fmt.Printf("[CONF] write failed: %s err=%v\n", path, err)
		return err
	}
	fmt.Printf("[CONF] wrote to %s (preserved other config fields)\n", path)
	return nil
}

// NewSubsidiaryHandler 创建子公司查询处理器
func NewSubsidiaryHandler() *SubsidiaryHandler {
	h := &SubsidiaryHandler{}
	// 启动时先尝试加载一次
	h.loadTokensFromFile()
	return h
}

// SubsidiaryInfo 子公司信息
type SubsidiaryInfo struct {
	Name            string  `json:"name"`             // 公司名称
	LegalPerson     string  `json:"legal_person"`     // 法人
	RegisterCapital string  `json:"register_capital"` // 注册资本
	EstablishDate   string  `json:"establish_date"`   // 成立日期
	Status          string  `json:"status"`           // 状态
	HoldingRatio    float64 `json:"holding_ratio"`    // 控股比例
	Investment      string  `json:"investment"`       // 投资金额
	UnifiedCode     string  `json:"unified_code"`     // 统一社会信用代码
	Source          string  `json:"source"`           // 数据来源
}

// SubsidiaryQueryRequest 查询请求
type SubsidiaryQueryRequest struct {
	CompanyName     string   `json:"company_name"`      // 单个公司名称（兼容老参数）
	CompanyNames    []string `json:"company_names"`     // 多个公司名称（新参数）
	MinHoldingRatio float64  `json:"min_holding_ratio"` // 最小控股比例，默认50%
	Sources         []string `json:"sources"`           // 数据源：tianyancha, qichacha, aiqicha
}

// SubsidiaryQueryResponse 查询响应
type SubsidiaryQueryResponse struct {
	Success      bool             `json:"success"`
	Message      string           `json:"message"`
	CompanyName  string           `json:"company_name"`
	TotalCount   int              `json:"total_count"`
	Subsidiaries []SubsidiaryInfo `json:"subsidiaries"`
	QueryTime    string           `json:"query_time"`
}

// QuerySubsidiaries 查询子公司（异步，通过 asynq + Redis 队列）
func (h *SubsidiaryHandler) QuerySubsidiaries(c *gin.Context) {
	h.loadTokensFromFile()
	var req SubsidiaryQueryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请求参数错误: " + err.Error()})
		return
	}

	names := make([]string, 0)
	if len(req.CompanyNames) > 0 {
		for _, n := range req.CompanyNames {
			n = strings.TrimSpace(n)
			if n != "" {
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 && strings.TrimSpace(req.CompanyName) != "" {
		names = []string{strings.TrimSpace(req.CompanyName)}
	}
	if len(names) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "company_name 或 company_names 不能为空"})
		return
	}

	asyncTaskID := uuid.New().String()

	if h.DB != nil {
		h.DB.Create(&models.AsyncTask{
			ID: asyncTaskID, Type: taskqueue.TypeSubsidiaryQuery, Status: "pending",
		})
	}

	rawReq, _ := json.Marshal(req)
	payload, _ := json.Marshal(taskqueue.SubsidiaryQueryPayload{
		TaskID:     asyncTaskID,
		RawRequest: rawReq,
	})

	if h.TaskClient != nil {
		_, err := h.TaskClient.EnqueueTask(taskqueue.TypeSubsidiaryQuery, payload,
			asynq.MaxRetry(0), asynq.Timeout(10*time.Minute), asynq.Queue("default"),
		)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "任务入队失败", "error": err.Error()})
			return
		}
	}

	taskqueue.SetTaskStatus(asyncTaskID, taskqueue.TypeSubsidiaryQuery, "pending", 0, "等待执行")

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("子公司查询任务已提交，共 %d 个公司", len(names)),
		"task_id": asyncTaskID,
	})
}

// queryFromTianYanCha 从天眼查查询
func (h *SubsidiaryHandler) queryFromTianYanCha(ctx context.Context, companyName string, minRatio float64) ([]SubsidiaryInfo, error) {
	// 优先使用 ENSCan 同款：站点 Cookie + 必要头访问 capi
	if h.tycCookie == "" {
		return nil, fmt.Errorf("天眼查 Cookie 未配置")
	}

	// 搜索公司
	searchURL := "https://capi.tianyancha.com/cloud-tempest/web/searchCompanyV4"

	client, err := newHTTPClient(30 * time.Second)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", searchURL, strings.NewReader(fmt.Sprintf(`{"word":"%s","pageSize":10,"sortType":0}`, companyName)))
	if err != nil {
		return nil, err
	}

	// 设置请求头（参考 ENScan）
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", h.tycCookie)
	req.Header.Set("Origin", "https://www.tianyancha.com")
	req.Header.Set("Referer", "https://www.tianyancha.com/")
	req.Header.Set("Version", "TYC-Web")
	if h.tycID != "" {
		req.Header.Set("X-Tycid", h.tycID)
	}
	if h.tycAuthToken != "" {
		req.Header.Set("X-Auth-Token", h.tycAuthToken)
	}
	fmt.Printf("[TYC] search URL=%s\n", searchURL)

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[TYC] search request error: %v\n", err)
		return nil, err
	}
	defer resp.Body.Close()
	fmt.Printf("[TYC] search status=%d\n", resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// 解析搜索响应，拿到公司 PID
	var result struct {
		Data struct {
			CompanyList []struct {
				ID          any    `json:"id"` // 兼容 number 或 string
				Name        string `json:"name"`
				LegalPerson string `json:"legalPerson"`
			} `json:"companyList"`
		} `json:"data"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		prefix := string(body)
		if len(prefix) > 256 {
			prefix = prefix[:256]
		}
		fmt.Printf("[TYC] search json error: %v body_prefix=%s\n", err, prefix)
		return nil, err
	}

	if len(result.Data.CompanyList) == 0 {
		return nil, fmt.Errorf("天眼查未找到结果")
	}

	// 兼容数值/字符串 ID
	var pid string
	switch v := result.Data.CompanyList[0].ID.(type) {
	case float64:
		pid = fmt.Sprintf("%.0f", v)
	case int:
		pid = fmt.Sprintf("%d", v)
	case string:
		pid = v
	default:
		pid = fmt.Sprint(v)
	}

	// 获取股权/投资分页（示例取第一页）
	infoURL := "https://capi.tianyancha.com/cloud-other-information/companyinfo/baseinfo/web?id=" + pid
	req2, _ := http.NewRequestWithContext(ctx, "GET", infoURL, nil)
	req2.Header = req.Header.Clone()
	// 确保二次请求也携带 X-Auth-Token
	if req.Header.Get("X-Auth-Token") != "" {
		req2.Header.Set("X-Auth-Token", req.Header.Get("X-Auth-Token"))
	}
	resp2, err := client.Do(req2)
	if err != nil {
		fmt.Printf("[TYC] baseinfo request error: %v\n", err)
		return nil, err
	}
	defer resp2.Body.Close()
	fmt.Printf("[TYC] baseinfo status=%d\n", resp2.StatusCode)
	body2, _ := io.ReadAll(resp2.Body)

	var baseInfo map[string]interface{}
	if err := json.Unmarshal(body2, &baseInfo); err != nil {
		prefix := string(body2)
		if len(prefix) > 256 {
			prefix = prefix[:256]
		}
		fmt.Printf("[TYC] baseinfo json error: %v body_prefix=%s\n", err, prefix)
	}

	subMap := make(map[string]SubsidiaryInfo)
	addSubsidiary := func(info SubsidiaryInfo) {
		if info.Name == "" {
			return
		}
		key := info.UnifiedCode
		if key == "" {
			key = info.Name
		}
		if key == "" {
			return
		}
		if existing, ok := subMap[key]; ok {
			if info.HoldingRatio > existing.HoldingRatio {
				existing.HoldingRatio = info.HoldingRatio
			}
			if info.LegalPerson != "" {
				existing.LegalPerson = info.LegalPerson
			}
			if info.Status != "" {
				existing.Status = info.Status
			}
			if info.Investment != "" {
				existing.Investment = info.Investment
			}
			if info.EstablishDate != "" {
				existing.EstablishDate = info.EstablishDate
			}
			if info.RegisterCapital != "" {
				existing.RegisterCapital = info.RegisterCapital
			}
			existing.Source = mergeSource(existing.Source, info.Source)
			subMap[key] = existing
		} else {
			subMap[key] = info
		}
	}

	var formatDate func(interface{}) string
	formatDate = func(val interface{}) string {
		switch vv := val.(type) {
		case float64:
			if vv <= 0 {
				return ""
			}
			if vv > 1e12 {
				return time.UnixMilli(int64(vv)).Format("2006-01-02")
			}
			return time.Unix(int64(vv), 0).Format("2006-01-02")
		case int64:
			if vv <= 0 {
				return ""
			}
			if vv > 1e12 {
				return time.UnixMilli(vv).Format("2006-01-02")
			}
			return time.Unix(vv, 0).Format("2006-01-02")
		case string:
			s := strings.TrimSpace(vv)
			if s == "" {
				return ""
			}
			if strings.Count(s, "-") >= 1 {
				return s
			}
			if num, err := strconv.ParseFloat(s, 64); err == nil {
				return formatDate(num)
			}
		}
		return ""
	}

	getEstablishDate := func(item map[string]interface{}) string {
		if v := formatDate(item["establishTime"]); v != "" {
			return v
		}
		if v := formatDate(item["estiblishTime"]); v != "" {
			return v
		}
		if v := getStringField(item, "establishDate", "fromTime"); v != "" {
			return v
		}
		return ""
	}

	// 抓取控股企业列表
	holdsURL := fmt.Sprintf("https://capi.tianyancha.com/cloud-equity-provider/v4/hold/companyholding?_=%d&pageSize=100&graphId=%s&id=%s&gid=%s&pageNum=1", time.Now().UnixMilli(), pid, pid, pid)
	reqHold, _ := http.NewRequestWithContext(ctx, "GET", holdsURL, nil)
	reqHold.Header = req.Header.Clone()
	reqHold.Header.Del("Content-Type")
	respHold, err := client.Do(reqHold)
	if err != nil {
		fmt.Printf("[TYC] holds request error: %v\n", err)
		return nil, err
	}
	defer respHold.Body.Close()
	bodyHold, _ := io.ReadAll(respHold.Body)

	var holdRes struct {
		State   string `json:"state"`
		Message string `json:"message"`
		Data    struct {
			List     []map[string]interface{} `json:"list"`
			PageBean struct {
				Total int `json:"total"`
			} `json:"pageBean"`
		} `json:"data"`
	}
	if err := json.Unmarshal(bodyHold, &holdRes); err != nil {
		prefix := string(bodyHold)
		if len(prefix) > 256 {
			prefix = prefix[:256]
		}
		fmt.Printf("[TYC] holds json error: %v body_prefix=%s\n", err, prefix)
	} else {
		fmt.Printf("[TYC] holds fetched=%d total=%d\n", len(holdRes.Data.List), holdRes.Data.PageBean.Total)
		for idx, item := range holdRes.Data.List {
			name := getStringField(item, "name", "companyName", "entName")
			legal := getStringField(item, "legalPersonName", "legalName", "legalPerson", "operName")
			status := getStringField(item, "regStatus", "status")
			investment := getStringField(item, "investAmount", "shouldCapi", "regCapital", "registerCapital")
			code := getStringField(item, "creditCode", "companyOrgNumber", "cid", "id", "pid", "companyNumber")
			if code == "" && baseInfo != nil {
				code = getStringField(baseInfo, "creditCode", "uscc")
			}
			ratio, raw := extractRatio(item, "percent", "percentStr", "sharePercent", "holdingPercent", "finalPercent", "percentValue")
			if idx < 3 {
				fmt.Printf("[TYC] holds sample #%d name=%s percent_raw=%s parsed=%.2f\n", idx+1, name, raw, ratio)
			}
			if ratio < minRatio {
				continue
			}
			info := SubsidiaryInfo{
				Name:            name,
				LegalPerson:     legal,
				Status:          status,
				Investment:      investment,
				UnifiedCode:     code,
				Source:          "天眼查",
				HoldingRatio:    math.Round(ratio*100) / 100,
				RegisterCapital: getStringField(item, "registerCapital", "regCapitalAmount"),
				EstablishDate:   getEstablishDate(item),
			}
			addSubsidiary(info)
		}
	}

	// 抓取投资信息列表
	investURL := fmt.Sprintf("https://capi.tianyancha.com/cloud-company-background/company/investListV2?_=%d", time.Now().UnixMilli())
	investPayload := map[string]interface{}{
		"id":           pid,
		"gid":          pid,
		"graphId":      pid,
		"pageNum":      1,
		"pageSize":     100,
		"category":     "-100",
		"percentLevel": "-100",
		"province":     "-100",
	}
	payloadBytes, _ := json.Marshal(investPayload)
	reqInvest, _ := http.NewRequestWithContext(ctx, "POST", investURL, bytes.NewReader(payloadBytes))
	reqInvest.Header = req.Header.Clone()
	reqInvest.Header.Set("Content-Type", "application/json")
	respInvest, err := client.Do(reqInvest)
	if err != nil {
		fmt.Printf("[TYC] invest request error: %v\n", err)
		return nil, err
	}
	defer respInvest.Body.Close()
	bodyInvest, _ := io.ReadAll(respInvest.Body)

	var investRes struct {
		State   string `json:"state"`
		Message string `json:"message"`
		Data    struct {
			Result   []map[string]interface{} `json:"result"`
			PageBean struct {
				Total int `json:"total"`
			} `json:"pageBean"`
		} `json:"data"`
	}
	if err := json.Unmarshal(bodyInvest, &investRes); err != nil {
		prefix := string(bodyInvest)
		if len(prefix) > 256 {
			prefix = prefix[:256]
		}
		fmt.Printf("[TYC] invest json error: %v body_prefix=%s\n", err, prefix)
	} else {
		fmt.Printf("[TYC] invest fetched=%d total=%d\n", len(investRes.Data.Result), investRes.Data.PageBean.Total)
		for idx, item := range investRes.Data.Result {
			name := getStringField(item, "name", "companyName", "entName")
			legal := getStringField(item, "legalPersonName", "legalPerson")
			status := getStringField(item, "regStatus", "status")
			investment := getStringField(item, "shouldCapi", "subscribeAmount", "investAmount", "contributionAmount")
			code := getStringField(item, "creditCode", "companyOrgNumber", "id", "cid", "pid", "tycId")
			if code == "" && baseInfo != nil {
				code = getStringField(baseInfo, "creditCode", "uscc")
			}
			ratio, raw := extractRatio(item, "percent", "percentStr", "sharePercent", "holdingPercent", "regRate")
			if idx < 3 {
				fmt.Printf("[TYC] invest sample #%d name=%s percent_raw=%s parsed=%.2f\n", idx+1, name, raw, ratio)
			}
			if ratio < minRatio {
				continue
			}
			info := SubsidiaryInfo{
				Name:            name,
				LegalPerson:     legal,
				Status:          status,
				Investment:      investment,
				UnifiedCode:     code,
				Source:          "天眼查",
				HoldingRatio:    math.Round(ratio*100) / 100,
				RegisterCapital: getStringField(item, "registerCapital", "regCapitalAmount"),
				EstablishDate:   getEstablishDate(item),
			}
			addSubsidiary(info)
		}
	}

	if len(subMap) == 0 {
		fmt.Printf("[TYC] no subsidiaries matched min_ratio %.2f\n", minRatio)
		return []SubsidiaryInfo{}, nil
	}

	results := make([]SubsidiaryInfo, 0, len(subMap))
	for _, info := range subMap {
		results = append(results, info)
	}
	fmt.Printf("[TYC] total subsidiaries=%d\n", len(results))
	return results, nil
}

// queryFromQiChaCha 从企查查查询
func (h *SubsidiaryHandler) queryFromQiChaCha(ctx context.Context, companyName string, minRatio float64) ([]SubsidiaryInfo, error) {
	if h.qiChaChaToken == "" {
		return nil, fmt.Errorf("企查查 Token 未配置")
	}

	// 企查查API示例
	apiURL := "https://api.qichacha.com/ECIInvestment/GetInvestList"

	client, err := newHTTPClient(30 * time.Second)
	if err != nil {
		return nil, err
	}

	// 构建请求参数
	params := url.Values{}
	params.Add("keyword", companyName)
	params.Add("pageSize", "100")

	req, err := http.NewRequestWithContext(ctx, "POST", apiURL, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Token", h.qiChaChaToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// 解析响应
	var result struct {
		Status  string `json:"Status"`
		Message string `json:"Message"`
		Result  []struct {
			Name         string  `json:"Name"`
			OperName     string  `json:"OperName"`
			RegistCapi   string  `json:"RegistCapi"`
			StartDate    string  `json:"StartDate"`
			Status       string  `json:"Status"`
			StockPercent float64 `json:"StockPercent"`
			ShouldCapi   string  `json:"ShouldCapi"`
			CreditCode   string  `json:"CreditCode"`
		} `json:"Result"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	if result.Status != "200" {
		return nil, fmt.Errorf("企查查API错误: %s", result.Message)
	}

	subsidiaries := make([]SubsidiaryInfo, 0)
	for _, item := range result.Result {
		if item.StockPercent >= minRatio {
			subsidiaries = append(subsidiaries, SubsidiaryInfo{
				Name:            item.Name,
				LegalPerson:     item.OperName,
				RegisterCapital: item.RegistCapi,
				EstablishDate:   item.StartDate,
				Status:          item.Status,
				HoldingRatio:    item.StockPercent,
				Investment:      item.ShouldCapi,
				UnifiedCode:     item.CreditCode,
				Source:          "企查查",
			})
		}
	}

	return subsidiaries, nil
}

// parsePageData 从 HTML 中解析 window.pageData（ENScan 方式）
func parsePageData(html string) (string, error) {
	tag1 := "window.pageData ="
	tag2 := "window.isSpider ="
	idx1 := strings.Index(html, tag1)
	idx2 := strings.Index(html, tag2)
	if idx2 > idx1 && idx1 != -1 {
		str := html[idx1+len(tag1) : idx2]
		str = strings.ReplaceAll(str, "\n", "")
		str = strings.ReplaceAll(str, " ", "")
		if len(str) > 0 && str[len(str)-1] == ';' {
			str = str[:len(str)-1]
		}
		// 解析 JSON 获取第一个结果的 pid
		var pageData struct {
			Result struct {
				ResultList []struct {
					Pid string `json:"pid"`
				} `json:"resultList"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(str), &pageData); err == nil {
			if len(pageData.Result.ResultList) > 0 {
				return pageData.Result.ResultList[0].Pid, nil
			}
		}
	}
	return "", fmt.Errorf("无法解析页面数据")
}

// queryFromAiQiCha 从爱企查查询（完全按照 ENScan 实现）
func (h *SubsidiaryHandler) queryFromAiQiCha(ctx context.Context, companyName string, minRatio float64) ([]SubsidiaryInfo, error) {
	if h.aqcCookie == "" {
		return nil, fmt.Errorf("爱企查 Cookie 未配置")
	}

	client, err := newHTTPClient(30 * time.Second)
	if err != nil {
		return nil, err
	}
	// 第一步：搜索页（HTML），提取 pid（ENScan 方式）
	searchURL := "https://aiqicha.baidu.com/s?q=" + url.QueryEscape(companyName) + "&t=0"
	req, _ := http.NewRequestWithContext(ctx, "GET", searchURL, nil)
	req.Header.Set("Cookie", h.aqcCookie)
	req.Header.Set("Referer", "https://aiqicha.baidu.com/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.80 Safari/537.36 Edg/98.0.1108.43")
	req.Header.Set("Accept", "text/html, application/xhtml+xml, image/jxr, */*")
	fmt.Printf("[AQC] search URL=%s\n", searchURL)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[AQC] search error: %v\n", err)
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	if strings.Contains(html, "百度安全验证") {
		fmt.Printf("[AQC] search 触发安全验证\n")
		return nil, fmt.Errorf("爱企查需要安全验证，请打开浏览器进行验证")
	}
	pid, err := parsePageData(html)
	if err != nil || pid == "" {
		prefix := html
		if len(prefix) > 512 {
			prefix = prefix[:512]
		}
		fmt.Printf("[AQC] pid not found in search HTML, error=%v, prefix=%s\n", err, prefix)
		return []SubsidiaryInfo{}, nil
	}
	fmt.Printf("[AQC] extracted pid=%s\n", pid)

	// 辅助函数：解析带百分号的字符串为 float64
	parsePercent := func(s string) float64 {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0
		}
		// 去掉百分号
		s = strings.TrimSuffix(s, "%")
		if parsed, err := strconv.ParseFloat(s, 64); err == nil {
			return parsed
		}
		return 0
	}

	// 辅助函数：分页获取数据
	fetchAllPages := func(apiPath string, pid string) ([]map[string]interface{}, error) {
		allItems := make([]map[string]interface{}, 0)
		pageSize := 100 // 使用较大的页面大小以减少请求次数
		page := 1
		totalPages := 1

		for page <= totalPages {
			url := fmt.Sprintf("https://aiqicha.baidu.com/%s?size=%d&pid=%s&p=%d", apiPath, pageSize, pid, page)
			req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
			req.Header.Set("Cookie", h.aqcCookie)
			req.Header.Set("Referer", "https://aiqicha.baidu.com/")
			req.Header.Set("Accept", "text/html, application/xhtml+xml, image/jxr, */*")
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.80 Safari/537.36 Edg/98.0.1108.43")
			fmt.Printf("[AQC] %s page=%d URL=%s\n", apiPath, page, url)
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("[AQC] %s page=%d error: %v\n", apiPath, page, err)
				return nil, err
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 {
				fmt.Printf("[AQC] %s page=%d status=%d\n", apiPath, page, resp.StatusCode)
				break
			}
			if strings.Contains(string(body), "百度安全验证") {
				return nil, fmt.Errorf("爱企查需要安全验证")
			}

			var result struct {
				Data struct {
					Total     int                      `json:"total"`
					PageCount int                      `json:"pageCount"`
					List      []map[string]interface{} `json:"list"`
				} `json:"data"`
				Status int `json:"status"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				fmt.Printf("[AQC] %s page=%d json error: %v\n", apiPath, page, err)
				break
			}
			if result.Status != 0 {
				break
			}
			if page == 1 {
				totalPages = result.Data.PageCount
				fmt.Printf("[AQC] %s total=%d pageCount=%d\n", apiPath, result.Data.Total, totalPages)
			}
			allItems = append(allItems, result.Data.List...)
			fmt.Printf("[AQC] %s page=%d fetched %d items (total so far: %d)\n", apiPath, page, len(result.Data.List), len(allItems))
			page++
		}
		return allItems, nil
	}

	// 获取所有控股企业
	holdsItems, err := fetchAllPages("detail/holdsAjax", pid)
	if err != nil {
		fmt.Printf("[AQC] holdsAjax fetch error: %v\n", err)
	}

	// 获取所有投资信息
	investItems, err := fetchAllPages("detail/investajax", pid)
	if err != nil {
		fmt.Printf("[AQC] investAjax fetch error: %v\n", err)
	}

	// 解析并合并结果
	subsidiaries := make([]SubsidiaryInfo, 0)

	// 解析控股企业
	for idx, item := range holdsItems {
		entName, _ := item["entName"].(string)
		legalPerson, _ := item["legalPerson"].(string)
		regStatus, _ := item["openStatus"].(string)
		proportionStr := ""
		if p, ok := item["proportion"].(string); ok {
			proportionStr = p
		} else if p, ok := item["proportion"].(float64); ok {
			proportionStr = fmt.Sprintf("%.2f", p)
		}
		proportion := parsePercent(proportionStr)
		if idx < 3 {
			fmt.Printf("[AQC] holds sample #%d name=%s proportion=%s (parsed=%.2f)\n", idx+1, entName, proportionStr, proportion)
		}
		if proportion >= minRatio {
			subsidiaries = append(subsidiaries, SubsidiaryInfo{
				Name:            entName,
				LegalPerson:     legalPerson,
				RegisterCapital: "",
				EstablishDate:   "",
				Status:          regStatus,
				HoldingRatio:    proportion,
				Investment:      "",
				UnifiedCode:     "",
				Source:          "爱企查",
			})
		}
	}

	// 解析投资信息
	for idx, item := range investItems {
		entName, _ := item["entName"].(string)
		legalPerson, _ := item["legalPerson"].(string)
		regStatus, _ := item["openStatus"].(string)
		regRateStr := ""
		if r, ok := item["regRate"].(string); ok {
			regRateStr = r
		} else if r, ok := item["regRate"].(float64); ok {
			regRateStr = fmt.Sprintf("%.2f", r)
		}
		regRate := parsePercent(regRateStr)
		if idx < 3 {
			fmt.Printf("[AQC] invest sample #%d name=%s regRate=%s (parsed=%.2f)\n", idx+1, entName, regRateStr, regRate)
		}
		if regRate >= minRatio {
			subsidiaries = append(subsidiaries, SubsidiaryInfo{
				Name:            entName,
				LegalPerson:     legalPerson,
				RegisterCapital: "",
				EstablishDate:   "",
				Status:          regStatus,
				HoldingRatio:    regRate,
				Investment:      "",
				UnifiedCode:     "",
				Source:          "爱企查",
			})
		}
	}

	fmt.Printf("[AQC] total subsidiaries=%d (holds=%d, invest=%d)\n", len(subsidiaries), len(holdsItems), len(investItems))
	return subsidiaries, nil
}

// queryFromFengBird 从风鸟查询
func (h *SubsidiaryHandler) queryFromFengBird(ctx context.Context, companyName string, minRatio float64) ([]SubsidiaryInfo, error) {
	if h.rbCookie == "" {
		return nil, fmt.Errorf("风鸟 Cookie 未配置")
	}

	client, err := newHTTPClient(30 * time.Second)
	if err != nil {
		return nil, err
	}

	// 先搜索获取 entId / orderNo（参考 ENScan 实现）
	searchURL := "https://www.riskbird.com/riskbird-api/newSearch"
	searchBody := map[string]string{
		"searchKey":           companyName,
		"pageNo":              "1",
		"range":               "10",
		"referer":             "search",
		"queryType":           "1",
		"selectConditionData": "{\"status\":\"\",\"sort_field\":\"\"}",
	}
	sb, _ := json.Marshal(searchBody)
	reqSearch, _ := http.NewRequestWithContext(ctx, "POST", searchURL, bytes.NewReader(sb))
	reqSearch.Header.Set("Content-Type", "application/json;charset=utf-8")
	reqSearch.Header.Set("Accept", "application/json, text/plain, */*")
	reqSearch.Header.Set("Cookie", h.rbCookie)
	reqSearch.Header.Set("Origin", "https://www.riskbird.com")
	reqSearch.Header.Set("Referer", "https://www.riskbird.com/ent/")
	reqSearch.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.60 Safari/537.36")
	reqSearch.Header.Set("App-Device", "WEB")
	fmt.Printf("[RB] search URL=%s\n", searchURL)
	respSearch, err := client.Do(reqSearch)
	if err != nil {
		err = explainSubsidiaryHTTPError("RiskBird", err)
		fmt.Printf("[RB] search request error: %v\n", err)
		return nil, err
	}
	defer respSearch.Body.Close()
	fmt.Printf("[RB] search status=%d\n", respSearch.StatusCode)
	bs, _ := io.ReadAll(respSearch.Body)
	var searchParsed struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			TotalCount int                      `json:"totalCount"`
			List       []map[string]interface{} `json:"list"`
		} `json:"data"`
	}
	_ = json.Unmarshal(bs, &searchParsed)

	entId := ""
	orderNo := ""
	if len(searchParsed.Data.List) > 0 {
		first := searchParsed.Data.List[0]
		entId = getStringField(first, "entId", "entid", "ENTID", "id")
		orderNo = getStringField(first, "orderNo", "ORDERNO", "order_no")
	}

	// 兼容不同结构，尽量提取 entId
	var generic interface{}
	if entId == "" {
		_ = json.Unmarshal(bs, &generic)
		entFromGeneric, ok := findStringByKeys(generic, "entId", "ent_id", "ENTID", "enterpriseId", "id")
		if ok {
			entId = entFromGeneric
		}
	}

	if entId == "" && (strings.Contains(string(bs), "搜索词不能为空") || searchParsed.Code == 300) {
		// 若 POST 返回“搜索词不能为空”，尝试 GET 方式
		getURL := "https://www.riskbird.com/riskbird-api/newSearch?searchKey=" + url.QueryEscape(companyName)
		reqGet, _ := http.NewRequestWithContext(ctx, "GET", getURL, nil)
		reqGet.Header.Set("Cookie", h.rbCookie)
		reqGet.Header.Set("Referer", "https://www.riskbird.com/ent/")
		reqGet.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.60 Safari/537.36")
		reqGet.Header.Set("Accept", "application/json, text/plain, */*")
		reqGet.Header.Set("App-Device", "WEB")
		fmt.Printf("[RB] fallback GET search URL=%s\n", getURL)
		respGet, err2 := client.Do(reqGet)
		if err2 == nil {
			defer respGet.Body.Close()
			bsg, _ := io.ReadAll(respGet.Body)
			bs = bsg
			_ = json.Unmarshal(bsg, &searchParsed)
			if len(searchParsed.Data.List) > 0 {
				first := searchParsed.Data.List[0]
				entId = getStringField(first, "entId", "entid", "ENTID", "id")
				orderNo = getStringField(first, "orderNo", "ORDERNO", "order_no")
			}
			var fallback interface{}
			_ = json.Unmarshal(bsg, &fallback)
			if entId == "" {
				if v, ok := findStringByKeys(fallback, "entId", "ent_id", "ENTID", "enterpriseId", "id"); ok {
					entId = v
				}
			}
		}
	}

	if entId == "" {
		prefix := string(bs)
		if len(prefix) > 256 {
			prefix = prefix[:256]
		}
		fmt.Printf("[RB] search empty result, cannot find entId. body_prefix=%s\n", prefix)
		return []SubsidiaryInfo{}, nil
	}
	fmt.Printf("[RB] search success entId=%s orderNo=%s total=%d\n", entId, orderNo, searchParsed.Data.TotalCount)

	// 获取 orderNo（若搜索结果未提供则从详情接口获取）
	baseURL := "https://www.riskbird.com/api/ent/query?entId=" + url.QueryEscape(entId)
	reqBase, _ := http.NewRequestWithContext(ctx, "GET", baseURL, nil)
	reqBase.Header.Set("Cookie", h.rbCookie)
	reqBase.Header.Set("Referer", "https://www.riskbird.com/ent/")
	reqBase.Header.Set("Origin", "https://www.riskbird.com")
	reqBase.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.60 Safari/537.36")
	reqBase.Header.Set("Accept", "application/json, text/plain, */*")
	reqBase.Header.Set("App-Device", "WEB")
	respBase, err := client.Do(reqBase)
	if err != nil {
		err = explainSubsidiaryHTTPError("RiskBird", err)
		fmt.Printf("[RB] baseinfo request error: %v\n", err)
		return nil, err
	}
	defer respBase.Body.Close()
	baseBody, _ := io.ReadAll(respBase.Body)
	var baseObj map[string]interface{}
	_ = json.Unmarshal(baseBody, &baseObj)
	if orderNo == "" {
		if v, ok := findStringByKeys(baseObj, "orderNo", "ORDERNO", "order_no"); ok {
			orderNo = v
		}
	}
	fmt.Printf("[RB] baseinfo orderNo=%s\n", orderNo)

	if orderNo == "" {
		orderNo = entId
	}

	// 根据 orderNo 获取子公司列表
	listURL := "https://www.riskbird.com/riskbird-api/companyInfo/list"
	payload := map[string]string{
		"filterCnd":   "1",
		"page":        "1",
		"size":        "100",
		"orderNo":     orderNo,
		"extractType": "companyInvest",
		"sortField":   "",
	}
	jsonData, _ := json.Marshal(payload)
	req, _ := http.NewRequestWithContext(ctx, "POST", listURL, bytes.NewReader(jsonData))
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("Xs-Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Cookie", h.rbCookie)
	req.Header.Set("Origin", "https://www.riskbird.com")
	req.Header.Set("Referer", "https://www.riskbird.com/ent/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.60 Safari/537.36")
	req.Header.Set("App-Device", "WEB")
	fmt.Printf("[RB] list URL=%s orderNo=%s\n", listURL, orderNo)
	resp, err := client.Do(req)
	if err != nil {
		err = explainSubsidiaryHTTPError("RiskBird", err)
		fmt.Printf("[RB] list request error: %v\n", err)
		return nil, err
	}
	defer resp.Body.Close()
	fmt.Printf("[RB] list status=%d\n", resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)

	var listResp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			TotalCount int                      `json:"totalCount"`
			ApiData    []map[string]interface{} `json:"apiData"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		prefix := string(body)
		if len(prefix) > 256 {
			prefix = prefix[:256]
		}
		fmt.Printf("[RB] list json error: %v body_prefix=%s\n", err, prefix)
		return nil, err
	}
	if listResp.Code != 0 && listResp.Code != 200 && listResp.Code != 20000 {
		fmt.Printf("[RB] api error: code=%d msg=%s\n", listResp.Code, listResp.Msg)
		return nil, fmt.Errorf("风鸟API错误: %s", listResp.Msg)
	}

	fmt.Printf("[RB] list total=%d fetched=%d\n", listResp.Data.TotalCount, len(listResp.Data.ApiData))

	subsidiaries := make([]SubsidiaryInfo, 0)
	for idx, item := range listResp.Data.ApiData {
		name := getStringField(item, "entName", "companyName", "ENTNAME", "name")
		legal := getStringField(item, "legalPerson", "personName", "legalPersonName", "faren")
		status := getStringField(item, "entStatus", "companyStatus", "ENTSTATUS", "status")
		investment := getStringField(item, "investAmount", "conAmount", "subConAm", "investMoney", "fundAmount")
		regCapital := getStringField(item, "registerCapital", "regConcat", "regCapital", "regAmt", "regAmount")
		code := getStringField(item, "creditCode", "uniscid", "UNISCID", "entid", "ENTID")
		establish := getStringField(item, "esDate", "establishDate", "openTime", "estiblishTime")
		ratio, raw := extractRatio(item, "holdingRatio", "funderRatio", "stockPercent", "sharePercent", "ratio", "percent", "holdingRate")
		if idx < 3 {
			fmt.Printf("[RB] sample #%d name=%s ratio_raw=%s parsed=%.2f\n", idx+1, name, raw, ratio)
		}
		if ratio < minRatio {
			continue
		}
		subsidiaries = append(subsidiaries, SubsidiaryInfo{
			Name:            name,
			LegalPerson:     legal,
			RegisterCapital: regCapital,
			EstablishDate:   establish,
			Status:          status,
			HoldingRatio:    math.Round(ratio*100) / 100,
			Investment:      investment,
			UnifiedCode:     code,
			Source:          "风鸟",
		})
	}
	fmt.Printf("[RB] total subsidiaries=%d\n", len(subsidiaries))
	return subsidiaries, nil
}

// deduplicateSubsidiaries 去重子公司
func (h *SubsidiaryHandler) deduplicateSubsidiaries(subsidiaries []SubsidiaryInfo) []SubsidiaryInfo {
	seen := make(map[string]bool)
	unique := make([]SubsidiaryInfo, 0)

	for _, sub := range subsidiaries {
		// 使用统一社会信用代码作为唯一标识，如果没有则使用公司名称
		key := sub.UnifiedCode
		if key == "" {
			key = sub.Name
		}

		if !seen[key] {
			seen[key] = true
			unique = append(unique, sub)
		}
	}

	return unique
}

// GetAPIConfig 获取API配置
func (h *SubsidiaryHandler) GetAPIConfig(c *gin.Context) {
	// 读取最新配置，返回实时状态
	h.loadTokensFromFile()
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"status": gin.H{
			"tianyancha_configured": h.tianYanChaToken != "",
			"aiqicha_configured":    h.aiQiChaToken != "",
			"riskbird_configured":   h.rbCookie != "",
		},
		"configs": gin.H{
			"tianyancha": gin.H{
				"cookie": h.tycCookie,
				"tycid":  h.tycID,
			},
			"aiqicha": gin.H{
				"cookie": h.aqcCookie,
			},
			"riskbird": gin.H{
				"cookie": h.rbCookie,
			},
		},
	})
}

// UpdateAPIConfig 更新API配置
func (h *SubsidiaryHandler) UpdateAPIConfig(c *gin.Context) {
	// 兼容两种结构：扁平 和 嵌套 subsidiary.{source}.{token|cookie}
	var flatReq struct {
		TianYanChaToken string `json:"tianyancha_token"`
		QiChaChaToken   string `json:"qichacha_token"`
		AiQiChaToken    string `json:"aiqicha_token"`
		FengBirdToken   string `json:"fengbird_token"`
	}
	var nestedReq struct {
		TianYanCha *struct {
			Token  string `json:"token"`
			Cookie string `json:"cookie"`
			Tycid  string `json:"tycid"`
		} `json:"tianyancha"`
		AiQiCha *struct {
			Token  string `json:"token"`
			Cookie string `json:"cookie"`
		} `json:"aiqicha"`
		FengBird *struct {
			Token  string `json:"token"`
			Cookie string `json:"cookie"`
		} `json:"fengbird"`
		RiskBird *struct {
			Token  string `json:"token"`
			Cookie string `json:"cookie"`
		} `json:"riskbird"`
	}

	body, _ := io.ReadAll(c.Request.Body)
	_ = json.Unmarshal(body, &flatReq)
	_ = json.Unmarshal(body, &nestedReq)

	// 将请求体复位给 gin（以免后续中间件使用）
	c.Request.Body = io.NopCloser(strings.NewReader(string(body)))

	// 优先取嵌套，再取扁平
	explicitTycid := ""
	if nestedReq.TianYanCha != nil {
		if nestedReq.TianYanCha.Cookie != "" {
			h.tycCookie = nestedReq.TianYanCha.Cookie
		} else if nestedReq.TianYanCha.Token != "" {
			h.tycCookie = nestedReq.TianYanCha.Token
		} else if flatReq.TianYanChaToken != "" {
			h.tycCookie = flatReq.TianYanChaToken
		}
		if nestedReq.TianYanCha.Tycid != "" {
			explicitTycid = nestedReq.TianYanCha.Tycid
		}
	} else if flatReq.TianYanChaToken != "" {
		h.tycCookie = flatReq.TianYanChaToken
	}
	h.tianYanChaToken = h.tycCookie
	if flatReq.QiChaChaToken != "" {
		h.qiChaChaToken = flatReq.QiChaChaToken
	}
	if nestedReq.AiQiCha != nil {
		if nestedReq.AiQiCha.Cookie != "" {
			h.aqcCookie = nestedReq.AiQiCha.Cookie
		} else if nestedReq.AiQiCha.Token != "" {
			h.aqcCookie = nestedReq.AiQiCha.Token
		} else if flatReq.AiQiChaToken != "" {
			h.aqcCookie = flatReq.AiQiChaToken
		}
	} else if flatReq.AiQiChaToken != "" {
		h.aqcCookie = flatReq.AiQiChaToken
	}
	h.aiQiChaToken = h.aqcCookie
	// 风鸟：cookie 或 token 皆可
	if nestedReq.FengBird != nil {
		if nestedReq.FengBird.Cookie != "" {
			h.rbCookie = nestedReq.FengBird.Cookie
		} else if nestedReq.FengBird.Token != "" {
			h.rbCookie = nestedReq.FengBird.Token
		}
	} else if nestedReq.RiskBird != nil {
		if nestedReq.RiskBird.Cookie != "" {
			h.rbCookie = nestedReq.RiskBird.Cookie
		} else if nestedReq.RiskBird.Token != "" {
			h.rbCookie = nestedReq.RiskBird.Token
		}
	} else if flatReq.FengBirdToken != "" {
		h.rbCookie = flatReq.FengBirdToken
	}
	if h.rbCookie != "" {
		h.fengBirdToken = h.rbCookie
	}

	h.syncTycDerived(explicitTycid)

	// 写回文件，确保持久化
	if err := h.writeTokensToFile(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "写入配置失败: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "配置更新成功",
	})
}
