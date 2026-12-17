package api

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/internal/scanner/active"
	infogathering "yokantest2/internal/scanner/infogathering"
	"yokantest2/internal/scanner/port"
	"yokantest2/internal/scanner/subdomain"
	"yokantest2/internal/services"
	"yokantest2/internal/utils"

	"golang.org/x/net/proxy"
)

type SiteBreakthroughHandler struct {
	db      *gorm.DB
	tasksMu sync.RWMutex
	tasks   map[string]*SiteBreakthroughTask
}

type SiteBreakthroughRequest struct {
	Target                     string   `json:"target"`
	Targets                    []string `json:"targets"`
	Checks                     []string `json:"checks"`
	Timeout                    int      `json:"timeout"`
	Concurrency                int      `json:"concurrency"`
	Headers                    string   `json:"headers"`
	SecondaryHeaders           string   `json:"secondary_headers"`
	RiskLevel                  string   `json:"risk_level"`
	MaxRequests                int      `json:"max_requests"`
	SSRFCanaryURL              string   `json:"ssrf_canary_url"`
	EnableAI                   bool     `json:"enable_ai"`
	AIBaseURL                  string   `json:"ai_base_url"`
	AIAPIKey                   string   `json:"ai_api_key"`
	AIModel                    string   `json:"ai_model"`
	ProxyEnabled               bool     `json:"proxy_enabled"`
	ProxyURL                   string   `json:"proxy_url"`
	ProxyType                  string   `json:"proxy_type"`
	ProxyHost                  string   `json:"proxy_host"`
	ProxyPort                  int      `json:"proxy_port"`
	ProxyUsername              string   `json:"proxy_username"`
	ProxyPassword              string   `json:"proxy_password"`
	FileLeakModes              []string `json:"file_leak_modes"`
	FileLeakBaseAPIPath        string   `json:"file_leak_base_api_path"`
	FileLeakCustomDict         []string `json:"file_leak_custom_dict"`
	FileLeakDictCategory       string   `json:"file_leak_dict_category"`
	FileLeakExcludeExtensions  []string `json:"file_leak_exclude_extensions"`
	FileLeakExcludeStatusCodes []int    `json:"file_leak_exclude_status_codes"`
}

type SiteBreakthroughFinding struct {
	ID       string `json:"id"`
	Module   string `json:"module"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Evidence string `json:"evidence"`
	Advice   string `json:"advice"`
}

type SiteBreakthroughProbe struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	StatusCode int    `json:"status_code"`
	Length     int64  `json:"length"`
	DurationMS int64  `json:"duration_ms"`
	Risk       string `json:"risk"`
	Note       string `json:"note"`
}

type SiteBreakthroughResult struct {
	Target         string                    `json:"target"`
	BaseURL        string                    `json:"base_url"`
	Host           string                    `json:"host"`
	IPAddresses    []string                  `json:"ip_addresses"`
	OpenPorts      []int                     `json:"open_ports"`
	Fingerprints   []map[string]interface{}  `json:"fingerprints"`
	Routes         []string                  `json:"routes"`
	FuzzPaths      []string                  `json:"fuzz_paths"`
	Probes         []SiteBreakthroughProbe   `json:"probes"`
	Findings       []SiteBreakthroughFinding `json:"findings"`
	Summary        map[string]int            `json:"summary"`
	Headers        map[string]string         `json:"headers"`
	FileLeakTaskID uint                      `json:"file_leak_task_id,omitempty"`
	FileLeakConfig map[string]interface{}    `json:"file_leak_config,omitempty"`
	ElapsedMS      int64                     `json:"elapsed_ms"`
}

func NewSiteBreakthroughHandler(db *gorm.DB) *SiteBreakthroughHandler {
	return &SiteBreakthroughHandler{db: db, tasks: map[string]*SiteBreakthroughTask{}}
}

type SiteBreakthroughTask struct {
	ID            string                  `json:"id"`
	Status        string                  `json:"status"`
	Progress      int                     `json:"progress"`
	Message       string                  `json:"message"`
	CurrentTarget string                  `json:"current_target"`
	Result        *SiteBreakthroughResult `json:"result,omitempty"`
	Error         string                  `json:"error,omitempty"`
	CreatedAt     time.Time               `json:"created_at"`
	UpdatedAt     time.Time               `json:"updated_at"`
	Cancel        context.CancelFunc      `json:"-"`
}

type siteBreakthroughChecks map[string]bool

func newSiteBreakthroughChecks(values []string) siteBreakthroughChecks {
	all := len(values) == 0
	checks := siteBreakthroughChecks{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		checks[value] = true
		if value == "接口发现" || value == "JS爬取" || value == "API未授权" || value == "AI路径Fuzz" || value == "接口探测" || value == "历史快照" || value == "页面爬取" || value == "智能字典" || value == "备份文件" || value == "浏览器渲染" {
			checks["接口发现"] = true
			checks["JS爬取"] = true
			checks["API未授权"] = true
			checks["AI路径Fuzz"] = true
			checks["接口探测"] = true
		}
	}
	if all {
		for _, value := range []string{"接口发现", "浏览器渲染", "历史快照", "页面爬取", "智能字典", "备份文件", "点击劫持", "越权检测", "SQL注入", "XSS", "任意文件读取", "SSRF", "开放重定向", "文件上传", "双击劫持", "CORS", "JSONP", "postMessage", "信息泄漏", "AI路径Fuzz", "接口探测", "域名解析", "指纹识别", "端口扫描", "漏洞扫描", "弱口令检测"} {
			checks[value] = true
		}
	}
	return checks
}

func (checks siteBreakthroughChecks) any(values ...string) bool {
	for _, value := range values {
		if checks[value] {
			return true
		}
	}
	return false
}

func (h *SiteBreakthroughHandler) Scan(c *gin.Context) {
	var req SiteBreakthroughRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}
	result, err := h.runScan(c.Request.Context(), req, nil)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "扫描完成", "data": result})
}

func (h *SiteBreakthroughHandler) StartTask(c *gin.Context) {
	var req SiteBreakthroughRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}
	if len(siteBreakthroughTargets(req)) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请输入目标站点"})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	taskID := newSiteBreakthroughTaskID(req)
	task := &SiteBreakthroughTask{ID: taskID, Status: "pending", Progress: 1, Message: "任务已创建", CreatedAt: now, UpdatedAt: now, Cancel: cancel}
	h.tasksMu.Lock()
	h.tasks[taskID] = task
	h.pruneSiteBreakthroughTasksLocked(now)
	h.tasksMu.Unlock()

	go func() {
		h.updateSiteBreakthroughTask(taskID, func(t *SiteBreakthroughTask) {
			t.Status = "running"
			t.Progress = 5
			t.Message = "任务运行中"
		})
		result, err := h.runScan(ctx, req, func(progress int, message string) {
			h.updateSiteBreakthroughTask(taskID, func(t *SiteBreakthroughTask) {
				t.Status = "running"
				t.Progress = clampInt(progress, 1, 99, t.Progress)
				t.Message = message
				t.CurrentTarget = message
			})
		})
		if err != nil {
			status := "failed"
			if ctx.Err() == context.Canceled {
				status = "cancelled"
			}
			h.updateSiteBreakthroughTask(taskID, func(t *SiteBreakthroughTask) {
				t.Status = status
				t.Progress = 100
				t.Error = err.Error()
				t.Message = err.Error()
			})
			return
		}
		h.updateSiteBreakthroughTask(taskID, func(t *SiteBreakthroughTask) {
			t.Status = "completed"
			t.Progress = 100
			t.Message = "扫描完成"
			t.CurrentTarget = ""
			t.Result = result
		})
	}()

	c.JSON(http.StatusOK, gin.H{"success": true, "message": "任务已启动", "data": gin.H{"task_id": taskID, "status": "pending", "progress": 1}})
}

func (h *SiteBreakthroughHandler) GetTaskStatus(c *gin.Context) {
	task := h.getSiteBreakthroughTask(c.Param("task_id"))
	if task == nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "任务不存在或已过期"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": task})
}

func (h *SiteBreakthroughHandler) GetTaskResult(c *gin.Context) {
	task := h.getSiteBreakthroughTask(c.Param("task_id"))
	if task == nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "任务不存在或已过期"})
		return
	}
	if task.Status != "completed" || task.Result == nil {
		c.JSON(http.StatusAccepted, gin.H{"success": false, "message": "任务尚未完成", "data": task})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "扫描完成", "data": task.Result})
}

func (h *SiteBreakthroughHandler) CancelTask(c *gin.Context) {
	taskID := c.Param("task_id")
	h.tasksMu.Lock()
	task := h.tasks[taskID]
	if task == nil {
		h.tasksMu.Unlock()
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "任务不存在或已过期"})
		return
	}
	if task.Cancel != nil {
		task.Cancel()
	}
	task.Status = "cancelled"
	task.Progress = 100
	task.Message = "任务已取消"
	task.UpdatedAt = time.Now()
	h.tasksMu.Unlock()
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "任务已取消", "data": task})
}

func (h *SiteBreakthroughHandler) runScan(ctx context.Context, req SiteBreakthroughRequest, progress func(int, string)) (*SiteBreakthroughResult, error) {
	targets := siteBreakthroughTargets(req)
	if len(targets) == 0 {
		return nil, fmt.Errorf("请输入目标站点")
	}
	if progress == nil {
		progress = func(int, string) {}
	}
	if len(targets) == 1 {
		req.Target = targets[0]
		return h.runSingleScan(ctx, req, func(p int, msg string) { progress(p, msg) })
	}
	items := make([]SiteBreakthroughResult, 0, len(targets))
	for index, target := range targets {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		baseProgress := 5 + int(float64(index)/float64(len(targets))*88)
		progress(baseProgress, target)
		itemReq := req
		itemReq.Target = target
		itemReq.Targets = nil
		result, err := h.runSingleScan(ctx, itemReq, func(p int, msg string) {
			progress(5+int((float64(index)+float64(p)/100.0)/float64(len(targets))*88), msg)
		})
		if err != nil {
			items = append(items, SiteBreakthroughResult{Target: target, BaseURL: target, Host: target, Findings: []SiteBreakthroughFinding{{ID: "scan-failed-" + strconv.Itoa(index), Module: "任务", Title: "目标扫描失败", Severity: "medium", Target: target, Evidence: err.Error(), Advice: "检查目标连通性、代理配置、超时时间和请求头"}}, Summary: map[string]int{"medium": 1, "total": 1}})
			continue
		}
		items = append(items, *result)
	}
	merged := mergeSiteBreakthroughResults(items)
	progress(100, "批量扫描完成")
	return &merged, nil
}

func (h *SiteBreakthroughHandler) runSingleScan(ctx context.Context, req SiteBreakthroughRequest, progress func(int, string)) (*SiteBreakthroughResult, error) {
	started := time.Now()
	baseURL, err := normalizeSiteTarget(req.Target)
	if err != nil {
		return nil, err
	}
	timeout := clampInt(req.Timeout, 3, 45, 12)
	concurrency := clampInt(req.Concurrency, 2, 32, 10)
	maxRequests := clampInt(req.MaxRequests, 40, 1200, 260)
	// Timeout is the per-request network timeout. The whole site task needs a larger budget,
	// otherwise authenticated targets can login successfully but get cancelled before
	// vulnerability probes finish.
	taskTimeout := time.Duration(clampInt(timeout*maxRequests/concurrency, timeout*4, 300, timeout*12)) * time.Second
	ctx, cancel := context.WithTimeout(ctx, taskTimeout)
	defer cancel()
	progress(8, req.Target)

	client, proxyFinding := buildSiteBreakthroughHTTPClient(timeout, req)
	headers := parseHeaderLines(req.Headers)
	secondaryHeaders := parseHeaderLines(req.SecondaryHeaders)
	parsed, _ := url.Parse(baseURL)
	host := parsed.Hostname()
	checks := newSiteBreakthroughChecks(req.Checks)

	result := SiteBreakthroughResult{
		Target:         req.Target,
		BaseURL:        baseURL,
		Host:           host,
		IPAddresses:    []string{},
		OpenPorts:      []int{},
		Fingerprints:   []map[string]interface{}{},
		Routes:         []string{},
		FuzzPaths:      []string{},
		Probes:         []SiteBreakthroughProbe{},
		Findings:       []SiteBreakthroughFinding{},
		Summary:        map[string]int{},
		Headers:        map[string]string{},
		FileLeakConfig: buildSiteFileLeakConfigSnapshot(req, checks),
	}
	if proxyFinding != nil {
		result.Findings = append(result.Findings, *proxyFinding)
	}

	body, statusCode, respHeaders, finalURL := fetchSite(ctx, client, baseURL, headers)
	if finalURL != "" {
		result.BaseURL = finalURL
	}
	seedRoutes := []string{}
	if authBaseURL, authFindings, authRoutes := tryAdaptiveAutoLogin(ctx, client, result.BaseURL, body, headers); authBaseURL != "" {
		result.BaseURL = authBaseURL
		baseURL = authBaseURL
		seedRoutes = append(seedRoutes, authRoutes...)
		result.Findings = append(result.Findings, authFindings...)
		body, statusCode, respHeaders, finalURL = fetchSite(ctx, client, result.BaseURL, headers)
		if finalURL != "" {
			result.BaseURL = finalURL
		}
	}
	for k, v := range respHeaders {
		result.Headers[k] = strings.Join(v, "; ")
	}
	result.Probes = append(result.Probes, SiteBreakthroughProbe{URL: result.BaseURL, Method: "GET", StatusCode: statusCode, Length: int64(len(body)), Risk: riskFromStatus(statusCode), Note: "首页响应"})

	if checks.any("漏洞扫描", "点击劫持", "双击劫持", "信息泄漏") {
		result.Findings = append(result.Findings, analyzeSecurityHeaders(result.BaseURL, respHeaders)...)
	}
	if checks.any("CORS") {
		result.Findings = append(result.Findings, analyzeCors(ctx, client, result.BaseURL, headers)...)
	}
	if checks.any("JSONP", "postMessage", "信息泄漏") {
		result.Findings = append(result.Findings, analyzeHtmlLeaks(result.BaseURL, body)...)
	}
	if checks.any("点击劫持", "双击劫持") {
		result.Findings = append(result.Findings, analyzeClickJacking(result.BaseURL, respHeaders)...)
	}

	dnsError := ""
	if checks.any("域名解析", "端口扫描", "指纹识别", "弱口令检测") {
		if resolvedIPs, err := net.LookupHost(host); err == nil {
			result.IPAddresses = dedupeStrings(resolvedIPs, 12)
		} else {
			dnsError = err.Error()
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	if checks.any("域名解析", "端口扫描", "指纹识别", "弱口令检测") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gathered, findings := h.runInheritedInfoGathering(ctx, host, result.BaseURL, timeout, concurrency, checks)
			mu.Lock()
			mergeInheritedInfoGathering(&result, gathered, checks)
			result.Findings = append(result.Findings, findings...)
			mu.Unlock()
		}()
	}
	if checks.any("JS爬取", "API未授权", "AI路径Fuzz", "接口探测", "接口发现", "浏览器渲染", "历史快照", "页面爬取", "智能字典", "备份文件", "漏洞扫描", "越权检测", "SQL注入", "XSS", "任意文件读取", "SSRF", "开放重定向", "文件上传") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			routes, fileLeakProbes, fileLeakFindings, fileLeakTaskID := h.collectSiteRoutesWithFileLeak(ctx, result.BaseURL, req.Target, req, headers, checks, concurrency, timeout)
			routes = dedupeStrings(append(routes, seedRoutes...), 5000)
			fuzz := []string{}
			if checks.any("AI路径Fuzz", "API未授权", "接口探测", "漏洞扫描", "越权检测", "SQL注入", "XSS", "任意文件读取", "SSRF", "开放重定向", "文件上传") {
				fuzz = buildFuzzPaths(routes)
			}
			probes := append([]SiteBreakthroughProbe{}, fileLeakProbes...)
			findings := append([]SiteBreakthroughFinding{}, fileLeakFindings...)
			if checks.any("API未授权", "接口探测", "漏洞扫描") {
				pathProbes, pathFindings := probePaths(ctx, client, result.BaseURL, append(routes, fuzz...), headers, concurrency)
				probes = append(probes, pathProbes...)
				findings = append(findings, pathFindings...)
			}
			if checks.any("越权检测", "SQL注入", "XSS", "任意文件读取", "SSRF", "开放重定向", "文件上传") {
				advancedProbes, advancedFindings := runAdaptivePentest(ctx, client, result.BaseURL, append(routes, fuzz...), headers, secondaryHeaders, checks, concurrency, maxRequests, req.RiskLevel, req.SSRFCanaryURL)
				probes = append(probes, advancedProbes...)
				findings = append(findings, advancedFindings...)
			}
			mu.Lock()
			result.Routes = routes
			if fileLeakTaskID > 0 {
				result.FileLeakTaskID = fileLeakTaskID
			}
			result.FuzzPaths = fuzz
			result.Probes = append(result.Probes, probes...)
			result.Findings = append(result.Findings, findings...)
			mu.Unlock()
		}()
	}
	wg.Wait()

	result.Findings = dedupeFindings(result.Findings)
	result.Summary = summarizeFindings(result.Findings)
	result.ElapsedMS = time.Since(started).Milliseconds()
	if len(result.IPAddresses) == 0 && dnsError != "" {
		result.Findings = append(result.Findings, SiteBreakthroughFinding{ID: "dns-unresolved", Module: "域名解析", Title: "域名解析失败", Severity: "medium", Target: host, Evidence: dnsError, Advice: "确认域名、DNS 或内网解析配置"})
	}

	progress(100, "扫描完成")
	return &result, nil
}

func siteBreakthroughTargets(req SiteBreakthroughRequest) []string {
	values := append([]string{}, req.Targets...)
	for _, raw := range strings.FieldsFunc(req.Target, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ';' }) {
		values = append(values, raw)
	}
	return dedupeStrings(values, 200)
}

func newSiteBreakthroughTaskID(req SiteBreakthroughRequest) string {
	h := sha1.New()
	_, _ = h.Write([]byte(strings.Join(siteBreakthroughTargets(req), "\n")))
	_, _ = h.Write([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
	return "sbt-" + hex.EncodeToString(h.Sum(nil))[:16]
}

func (h *SiteBreakthroughHandler) getSiteBreakthroughTask(taskID string) *SiteBreakthroughTask {
	h.tasksMu.RLock()
	defer h.tasksMu.RUnlock()
	task := h.tasks[taskID]
	if task == nil {
		return nil
	}
	copyTask := *task
	return &copyTask
}

func (h *SiteBreakthroughHandler) updateSiteBreakthroughTask(taskID string, update func(*SiteBreakthroughTask)) {
	h.tasksMu.Lock()
	defer h.tasksMu.Unlock()
	if task := h.tasks[taskID]; task != nil {
		update(task)
		task.UpdatedAt = time.Now()
	}
}

func (h *SiteBreakthroughHandler) pruneSiteBreakthroughTasksLocked(now time.Time) {
	for id, task := range h.tasks {
		if now.Sub(task.UpdatedAt) > 6*time.Hour {
			delete(h.tasks, id)
		}
	}
}

func mergeSiteBreakthroughResults(items []SiteBreakthroughResult) SiteBreakthroughResult {
	if len(items) == 0 {
		return SiteBreakthroughResult{Summary: map[string]int{}, Findings: []SiteBreakthroughFinding{}, Routes: []string{}, FuzzPaths: []string{}, Probes: []SiteBreakthroughProbe{}}
	}
	if len(items) == 1 {
		return items[0]
	}
	merged := SiteBreakthroughResult{
		Target:       strings.Join(resultTargets(items), "\n"),
		BaseURL:      fmt.Sprintf("%d targets", len(items)),
		Host:         fmt.Sprintf("batch-%d", len(items)),
		IPAddresses:  []string{},
		OpenPorts:    []int{},
		Fingerprints: []map[string]interface{}{},
		Routes:       []string{},
		FuzzPaths:    []string{},
		Probes:       []SiteBreakthroughProbe{},
		Findings:     []SiteBreakthroughFinding{},
		Summary:      map[string]int{},
		Headers:      map[string]string{},
	}
	ports := map[int]bool{}
	for _, item := range items {
		merged.IPAddresses = append(merged.IPAddresses, item.IPAddresses...)
		for _, port := range item.OpenPorts {
			ports[port] = true
		}
		merged.Fingerprints = append(merged.Fingerprints, item.Fingerprints...)
		merged.Routes = append(merged.Routes, item.Routes...)
		merged.FuzzPaths = append(merged.FuzzPaths, item.FuzzPaths...)
		merged.Probes = append(merged.Probes, item.Probes...)
		merged.Findings = append(merged.Findings, item.Findings...)
		merged.ElapsedMS += item.ElapsedMS
	}
	for port := range ports {
		merged.OpenPorts = append(merged.OpenPorts, port)
	}
	sort.Ints(merged.OpenPorts)
	merged.IPAddresses = dedupeStrings(merged.IPAddresses, 200)
	merged.Routes = dedupeStrings(merged.Routes, 500)
	merged.FuzzPaths = dedupeStrings(merged.FuzzPaths, 500)
	merged.Findings = dedupeFindings(merged.Findings)
	merged.Summary = summarizeFindings(merged.Findings)
	return merged
}

func resultTargets(items []SiteBreakthroughResult) []string {
	values := make([]string, 0, len(items))
	for _, item := range items {
		if item.Target != "" {
			values = append(values, item.Target)
			continue
		}
		values = append(values, item.BaseURL)
	}
	return values
}

func (h *SiteBreakthroughHandler) createHiddenFileLeakTask(baseURL, parentTaskID string, modes []string, req SiteBreakthroughRequest) uint {
	if h.db == nil {
		return 0
	}
	modesJSON, _ := json.Marshal(modes)
	task := models.FileLeakScanTask{
		TaskName:     "站点渗透_文件泄漏子任务_" + safeTaskName(baseURL),
		TargetURL:    baseURL,
		Status:       "running",
		ScanModes:    string(modesJSON),
		MaxDepth:     siteFileLeakMaxDepth(req),
		MaxWorkers:   clampInt(req.Concurrency, 2, 80, 10),
		VerifyFiles:  true,
		TaskSource:   "site_breakthrough",
		ParentTaskID: parentTaskID,
		Hidden:       true,
	}
	if err := h.db.Create(&task).Error; err != nil {
		fmt.Printf("⚠️ [站点渗透] 创建隐藏文件泄漏子任务失败，尝试补偿迁移: %v\n", err)
		_ = database.AutoMigrate(h.db, &models.FileLeakScanTask{}, &models.FileLeakResult{}, &models.FileLeakDict{}, &models.SensitiveInfo{})
		if retryErr := h.db.Create(&task).Error; retryErr != nil {
			fmt.Printf("⚠️ [站点渗透] 隐藏文件泄漏子任务创建失败: %v\n", retryErr)
			return 0
		}
	}
	return task.ID
}

func (h *SiteBreakthroughHandler) updateHiddenFileLeakTaskStatus(taskID uint, status string, fallbackCount int64, errorMsg string) {
	if taskID == 0 || h.db == nil {
		return
	}
	var count int64
	if err := h.db.Unscoped().Model(&models.FileLeakResult{}).Where("task_id = ?", taskID).Count(&count).Error; err != nil {
		fmt.Printf("⚠️ [站点渗透] 统计隐藏文件泄漏子任务 %d 结果失败: %v\n", taskID, err)
	}
	if count == 0 && fallbackCount > 0 {
		count = fallbackCount
	}
	updates := map[string]interface{}{
		"status":         status,
		"verified_paths": count,
	}
	if errorMsg != "" {
		updates["error_msg"] = errorMsg
	}
	if err := h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", taskID).Updates(updates).Error; err != nil {
		fmt.Printf("⚠️ [站点渗透] 更新隐藏文件泄漏子任务 %d 状态失败: %v\n", taskID, err)
	}
}

func (h *SiteBreakthroughHandler) loadFileLeakDiscoveredRoutes(taskID uint) []string {
	if taskID == 0 || h.db == nil {
		return nil
	}
	var task models.FileLeakScanTask
	if err := h.db.Unscoped().Select("discovered_routes").First(&task, taskID).Error; err != nil || task.DiscoveredRoutes == "" {
		return nil
	}
	var rows []map[string]string
	if err := json.Unmarshal([]byte(task.DiscoveredRoutes), &rows); err != nil {
		fmt.Printf("⚠️ [站点渗透] 解析文件泄漏发现路由失败: %v\n", err)
		return nil
	}
	routes := make([]string, 0, len(rows))
	for _, row := range rows {
		pathValue := strings.TrimSpace(row["path"])
		if pathValue == "" {
			continue
		}
		pathValue = strings.Trim(pathValue, `"'`)
		if !strings.HasPrefix(pathValue, "/") && !strings.HasPrefix(pathValue, "http://") && !strings.HasPrefix(pathValue, "https://") {
			pathValue = "/" + pathValue
		}
		routes = append(routes, pathValue)
	}
	return dedupeStrings(routes, 5000)
}

func (h *SiteBreakthroughHandler) loadFileLeakSensitiveFindings(taskID uint, baseURL string) []SiteBreakthroughFinding {
	if taskID == 0 || h.db == nil {
		return nil
	}
	var infos []models.SensitiveInfo
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		h.db.Where("task_id = ?", taskID).
			Order("CASE risk_level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, created_at DESC").
			Limit(120).Find(&infos)
		if len(infos) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	findings := make([]SiteBreakthroughFinding, 0, len(infos))
	for _, info := range infos {
		target := strings.TrimSpace(info.SourceURL)
		if target == "" {
			target = baseURL
		}
		findings = append(findings, SiteBreakthroughFinding{
			ID:       "fileleak-sensitive-" + shortHash(fmt.Sprintf("%d:%s:%s", info.ID, info.SourceURL, info.InfoValue)),
			Module:   "敏感信息",
			Title:    "文件泄漏 JS 敏感信息：" + firstNonEmpty(info.InfoType, info.Category),
			Severity: normalizeFileLeakSensitiveSeverity(info.RiskLevel),
			Target:   target,
			Evidence: fmt.Sprintf("type=%s category=%s value=%s context=%s", info.InfoType, info.Category, maskSensitiveEvidence(info.InfoValue), truncateFileLeakContext(info.Context, 180)),
			Advice:   "复用文件泄漏敏感信息扫描结果：移除前端硬编码密钥/Token/接口凭据，后端轮换已泄露凭据，并通过服务端代理或鉴权接口下发临时凭证。",
		})
	}
	return findings
}

func normalizeFileLeakSensitiveSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(value))
	case "严重":
		return "critical"
	case "高危":
		return "high"
	case "中危":
		return "medium"
	case "低危":
		return "low"
	default:
		return "medium"
	}
}

func maskSensitiveEvidence(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	if len(value) <= 12 {
		return value
	}
	return value[:6] + "..." + value[len(value)-4:]
}

func truncateFileLeakContext(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 || len([]rune(value)) <= limit {
		return value
	}
	runes := []rune(value)
	return string(runes[:limit]) + "…"
}

func safeTaskName(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(strings.TrimPrefix(value, "https://"), "http://")
	value = strings.Map(func(r rune) rune {
		if r == '/' || r == '?' || r == '&' || r == '=' || r == ':' || r == '*' || r == '|' || r == '"' || r == '<' || r == '>' {
			return '_'
		}
		return r
	}, value)
	if len(value) > 80 {
		return value[:80]
	}
	if value == "" {
		return "target"
	}
	return value
}

func siteFileLeakMaxDepth(req SiteBreakthroughRequest) int {
	// 文件泄漏页面默认深度是 5；站点渗透继承该能力时不能降级成浅爬。
	return clampInt(req.MaxRequests/120, 5, 8, 5)
}

func defaultFileLeakExcludeExtensions(req SiteBreakthroughRequest) []string {
	items := services.NormalizeExtensionsList(req.FileLeakExcludeExtensions)
	if len(items) == 0 {
		return services.DefaultFileLeakExcludeExtensions
	}
	return items
}

func defaultFileLeakExcludeStatusCodes(req SiteBreakthroughRequest) []int {
	if len(req.FileLeakExcludeStatusCodes) == 0 {
		return []int{404, 403, 500, 503, 412, 418}
	}
	return req.FileLeakExcludeStatusCodes
}

func buildSiteFileLeakConfigSnapshot(req SiteBreakthroughRequest, checks siteBreakthroughChecks) map[string]interface{} {
	modes := siteFileLeakScanModesForRequest(req, checks)
	preview := req.FileLeakCustomDict
	if len(preview) > 10 {
		preview = preview[:10]
	}
	return map[string]interface{}{
		"scan_modes":           modes,
		"base_api_path":        strings.TrimSpace(req.FileLeakBaseAPIPath),
		"custom_dict_count":    len(req.FileLeakCustomDict),
		"custom_dict_preview":  preview,
		"dict_category":        strings.TrimSpace(req.FileLeakDictCategory),
		"exclude_extensions":   defaultFileLeakExcludeExtensions(req),
		"exclude_status_codes": defaultFileLeakExcludeStatusCodes(req),
		"enable_ai_filter":     false,
	}
}

func siteFileLeakScanModesForRequest(req SiteBreakthroughRequest, checks siteBreakthroughChecks) []string {
	if len(req.FileLeakModes) > 0 {
		valid := map[string]bool{"headless": true, "wayback": true, "crawler": true, "smart_dict": true, "backup": true}
		modes := []string{}
		for _, mode := range req.FileLeakModes {
			mode = strings.TrimSpace(mode)
			if valid[mode] {
				modes = append(modes, mode)
			}
		}
		return dedupeStrings(modes, 8)
	}
	modes := siteFileLeakScanModes(checks)
	if len(modes) > 0 {
		return modes
	}
	modes = []string{"wayback", "crawler", "backup"}
	if strings.EqualFold(req.RiskLevel, "aggressive") || strings.EqualFold(req.RiskLevel, "激进") {
		modes = append(modes, "headless", "smart_dict")
	}
	return dedupeStrings(modes, 8)
}

func (h *SiteBreakthroughHandler) collectSiteRoutesWithFileLeak(ctx context.Context, baseURL, parentTaskID string, req SiteBreakthroughRequest, headers map[string]string, checks siteBreakthroughChecks, concurrency, requestTimeout int) ([]string, []SiteBreakthroughProbe, []SiteBreakthroughFinding, uint) {
	modes := siteFileLeakScanModesForRequest(req, checks)
	if len(modes) == 0 {
		extractor := services.NewRouteExtractor(buildSiteBreakthroughHTTPClientMust(requestTimeout, req))
		return dedupeStrings(extractor.ExtractRoutes(ctx, baseURL), 1200), nil, nil, 0
	}

	scanner := services.NewFileLeakScanner(h.db)
	scanner.SetCustomHeaders(headerLines(headers))
	if req.FileLeakBaseAPIPath != "" {
		scanner.SetBaseApiPath(req.FileLeakBaseAPIPath)
	}
	if len(req.FileLeakCustomDict) > 0 {
		category := strings.TrimSpace(req.FileLeakDictCategory)
		if category == "" {
			category = "custom"
		}
		_ = scanner.AddCustomPathsToDict(req.FileLeakCustomDict, category)
	}
	fileLeakTaskID := uint(0)
	if h.db != nil {
		fileLeakTaskID = h.createHiddenFileLeakTask(baseURL, parentTaskID, modes, req)
	}
	results, _, err := scanner.ExecuteScan(
		ctx,
		baseURL,
		modes,
		siteFileLeakMaxDepth(req),
		clampInt(concurrency, 2, 80, 10),
		true,
		clampInt(requestTimeout, 2, 20, 6),
		defaultFileLeakExcludeExtensions(req),
		defaultFileLeakExcludeStatusCodes(req),
		false,
		false,
		fileLeakTaskID,
	)
	if err != nil {
		h.updateHiddenFileLeakTaskStatus(fileLeakTaskID, "failed", 0, err.Error())
		extractor := services.NewRouteExtractor(buildSiteBreakthroughHTTPClientMust(requestTimeout, req))
		routes := dedupeStrings(extractor.ExtractRoutes(ctx, baseURL), 1200)
		return routes, nil, []SiteBreakthroughFinding{{ID: "fileleak-integration-failed", Module: "接口发现/文件泄漏", Title: "文件泄漏能力调用失败", Severity: "low", Target: baseURL, Evidence: err.Error(), Advice: "检查浏览器渲染依赖、网络连通性和字典文件；已回退基础路由提取"}}, fileLeakTaskID
	}
	h.updateHiddenFileLeakTaskStatus(fileLeakTaskID, "completed", int64(len(results)), "")
	discoveredRoutes := h.loadFileLeakDiscoveredRoutes(fileLeakTaskID)
	sensitiveFindings := h.loadFileLeakSensitiveFindings(fileLeakTaskID, baseURL)

	routes := make([]string, 0, len(results)+len(discoveredRoutes))
	routes = append(routes, discoveredRoutes...)
	probes := make([]SiteBreakthroughProbe, 0, len(results))
	findings := append([]SiteBreakthroughFinding{}, sensitiveFindings...)
	for _, item := range results {
		pathValue := strings.TrimSpace(item.FilePath)
		if pathValue == "" {
			pathValue = strings.TrimSpace(item.FullURL)
		}
		routes = append(routes, pathValue)
		if item.StatusCode > 0 {
			probes = append(probes, SiteBreakthroughProbe{URL: firstNonEmpty(item.FullURL, item.URL), Method: "GET", StatusCode: item.StatusCode, Length: item.ContentSize, Risk: riskFromStatus(item.StatusCode), Note: strings.TrimSpace("文件泄漏/" + item.Source + " " + item.ContentType)})
		}
		if item.StatusCode >= 200 && item.StatusCode < 300 && looksSensitivePath(pathValue, item.ContentPreview, http.Header{"Content-Type": []string{item.ContentType}}) {
			findings = append(findings, SiteBreakthroughFinding{ID: "fileleak-" + shortHash(firstNonEmpty(item.FullURL, pathValue)), Module: "文件泄漏", Title: "文件泄漏路径可访问", Severity: severityFromFileLeak(item.RiskLevel, item.AIRiskLevel), Target: firstNonEmpty(item.FullURL, pathValue), Evidence: fmt.Sprintf("source=%s status=%d size=%d", item.Source, item.StatusCode, item.ContentSize), Advice: "复用文件泄漏模块发现：限制敏感文件访问、清理备份/配置/源码文件，并为接口和静态资源加鉴权或发布白名单"})
		}
	}
	if len(routes) == 0 {
		extractor := services.NewRouteExtractor(buildSiteBreakthroughHTTPClientMust(requestTimeout, req))
		routes = extractor.ExtractRoutes(ctx, baseURL)
	}
	return dedupeStrings(routes, 5000), probes, findings, fileLeakTaskID
}

func siteFileLeakScanModes(checks siteBreakthroughChecks) []string {
	modes := []string{}
	if checks.any("浏览器渲染") {
		modes = append(modes, "headless")
	}
	if checks.any("历史快照") {
		modes = append(modes, "wayback")
	}
	if checks.any("页面爬取", "接口发现", "JS爬取", "接口探测") {
		modes = append(modes, "crawler")
	}
	if checks.any("智能字典") {
		modes = append(modes, "smart_dict")
	}
	if checks.any("备份文件") {
		modes = append(modes, "backup")
	}
	return dedupeStrings(modes, 8)
}

func buildSiteBreakthroughHTTPClientMust(timeout int, req SiteBreakthroughRequest) *http.Client {
	client, _ := buildSiteBreakthroughHTTPClient(timeout, req)
	return client
}

func headerLines(headers map[string]string) string {
	lines := make([]string, 0, len(headers))
	for k, v := range headers {
		lines = append(lines, k+": "+v)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func severityFromFileLeak(values ...string) string {
	for _, value := range values {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "critical", "high", "medium", "low", "info":
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return "high"
}

func buildSiteBreakthroughHTTPClient(timeout int, req SiteBreakthroughRequest) (*http.Client, *SiteBreakthroughFinding) {
	jar, _ := cookiejar.New(nil)
	baseTransport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	managedTransport, managedErr := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	if managedErr == nil {
		baseTransport = managedTransport
	}
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second, Transport: baseTransport, Jar: jar}
	if managedErr != nil {
		client = utils.NewFailingHTTPClient(time.Duration(timeout)*time.Second, fmt.Errorf("站点突破代理配置无效: %w", managedErr))
		client.Jar = jar
	}
	proxyURL := strings.TrimSpace(req.ProxyURL)
	if !req.ProxyEnabled || proxyURL == "" {
		if managedErr != nil {
			return client, &SiteBreakthroughFinding{ID: "proxy-global-invalid", Module: "代理", Title: "全局代理配置无效，已阻止直连", Severity: "high", Target: proxyURL, Evidence: managedErr.Error(), Advice: "请关闭代理池全局开关，或添加并启用可验证出口IP变化的代理"}
		}
		return client, nil
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		finding := SiteBreakthroughFinding{ID: "proxy-config-invalid", Module: "代理", Title: "代理配置无效，使用全局代理策略", Severity: "low", Target: proxyURL, Evidence: "代理URL格式错误", Advice: "检查代理协议、主机、端口和认证信息；支持 HTTP/HTTPS/SOCKS5"}
		return client, &finding
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	if strings.HasPrefix(strings.ToLower(parsed.Scheme), "socks") {
		var auth *proxy.Auth
		if parsed.User != nil {
			auth = &proxy.Auth{User: parsed.User.Username()}
			if password, ok := parsed.User.Password(); ok {
				auth.Password = password
			}
		}
		dialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, proxy.Direct)
		if err != nil {
			finding := SiteBreakthroughFinding{ID: "proxy-socks-invalid", Module: "代理", Title: "SOCKS代理创建失败，使用全局代理策略", Severity: "low", Target: proxyURL, Evidence: err.Error(), Advice: "确认 SOCKS5 代理服务可用且认证信息正确"}
			return client, &finding
		}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) { return dialer.Dial(network, addr) }
	} else {
		transport.Proxy = http.ProxyURL(parsed)
	}
	return &http.Client{Timeout: time.Duration(timeout) * time.Second, Transport: transport, Jar: jar}, nil
}

func normalizeSiteTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", fmt.Errorf("请输入目标站点")
	}
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("目标格式无效")
	}
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func clampInt(value, min, max, fallback int) int {
	if value <= 0 {
		return fallback
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

func parseHeaderLines(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	return out
}

func fetchSite(ctx context.Context, client *http.Client, target string, headers map[string]string) (string, int, http.Header, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", 0, http.Header{}, ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 Yokan-SiteBreakthrough/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, http.Header{}, ""
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	return string(buf), resp.StatusCode, resp.Header, resp.Request.URL.String()
}

type adaptiveLoginForm struct {
	Action       string
	Method       string
	UsernameName string
	PasswordName string
	SubmitName   string
	SubmitValue  string
	Hidden       map[string]string
}

func tryAdaptiveAutoLogin(ctx context.Context, client *http.Client, currentURL, body string, headers map[string]string) (string, []SiteBreakthroughFinding, []string) {
	form, ok := detectAdaptiveLoginForm(currentURL, body)
	if !ok {
		return "", nil, nil
	}
	loginURL := resolveActionURL(currentURL, form.Action)
	if loginURL == "" {
		loginURL = currentURL
	}
	loginResp := doSiteRequest(ctx, client, http.MethodGet, loginURL, headers, nil, "")
	if refreshed, refreshedOK := detectAdaptiveLoginForm(loginURL, loginResp.Body); refreshedOK {
		form = refreshed
	}
	creds := adaptiveCredentialPairs()
	for _, cred := range creds {
		values := url.Values{}
		for k, v := range form.Hidden {
			values.Set(k, v)
		}
		values.Set(form.UsernameName, cred[0])
		values.Set(form.PasswordName, cred[1])
		if form.SubmitName != "" {
			values.Set(form.SubmitName, firstNonEmpty(form.SubmitValue, "Login"))
		}
		method := strings.ToUpper(firstNonEmpty(form.Method, http.MethodPost))
		if method == http.MethodGet {
			u, err := url.Parse(loginURL)
			if err != nil {
				continue
			}
			u.RawQuery = values.Encode()
			resp := doSiteRequest(ctx, client, http.MethodGet, u.String(), headers, nil, "")
			if isAdaptiveLoginSuccess(loginURL, resp, form) {
				return finishAdaptiveLogin(ctx, client, loginURL, resp, headers, cred)
			}
		} else {
			resp := doSiteRequest(ctx, client, http.MethodPost, loginURL, headers, []byte(values.Encode()), "application/x-www-form-urlencoded")
			if isAdaptiveLoginSuccess(loginURL, resp, form) {
				return finishAdaptiveLogin(ctx, client, loginURL, resp, headers, cred)
			}
		}
		if isLikelyCSRFTokenName(form.Hidden) {
			// Some login forms rotate one-time tokens after failed attempts. Refresh when a CSRF-like token exists,
			// but keep the same session for the next credential.
			loginResp = doSiteRequest(ctx, client, http.MethodGet, loginURL, headers, nil, "")
			if refreshed, refreshedOK := detectAdaptiveLoginForm(loginURL, loginResp.Body); refreshedOK {
				form = refreshed
			}
		}
	}
	finding := SiteBreakthroughFinding{ID: "adaptive-login-detected", Module: "登录识别", Title: "识别到登录表单但内置小字典未成功", Severity: "info", Target: loginURL, Evidence: fmt.Sprintf("username_field=%s password_field=%s hidden=%d", form.UsernameName, form.PasswordName, len(form.Hidden)), Advice: "在请求头中填入有效 Cookie，或在后续版本提供账号配置后重新扫描；扫描器会继承认证态继续挖掘"}
	return "", []SiteBreakthroughFinding{finding}, nil
}

func finishAdaptiveLogin(ctx context.Context, client *http.Client, loginURL string, resp siteHTTPResponse, headers map[string]string, cred [2]string) (string, []SiteBreakthroughFinding, []string) {
	base := baseFromLoginURL(loginURL)
	postLoginRoutes := extractRoutesFromHTML(base, resp.Body)
	postLoginRoutes = append(postLoginRoutes, discoverAuthenticatedControlRoutes(ctx, client, base, headers)...)
	postLoginRoutes = dedupeStrings(postLoginRoutes, 2000)
	finding := SiteBreakthroughFinding{ID: "adaptive-auto-login", Module: "弱口令检测", Title: "登录表单弱口令尝试成功", Severity: "high", Target: loginURL, Evidence: fmt.Sprintf("username=%s password=%s post_login_routes=%d", cred[0], cred[1], len(postLoginRoutes)), Advice: "修改默认/弱口令；站点渗透已继承登录态并使用登录后页面继续漏洞挖掘"}
	return base, []SiteBreakthroughFinding{finding}, postLoginRoutes
}

func detectAdaptiveLoginForm(currentURL, body string) (adaptiveLoginForm, bool) {
	forms := regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`).FindAllString(body, 12)
	for _, formHTML := range forms {
		passwordInputs := extractInputsByType(formHTML, "password")
		if len(passwordInputs) == 0 {
			continue
		}
		textInputs := append(extractInputsByType(formHTML, "text"), extractInputsByType(formHTML, "email")...)
		textInputs = append(textInputs, extractInputsByType(formHTML, "")...)
		usernameName := bestUsernameField(textInputs)
		passwordName := firstInputName(passwordInputs)
		if usernameName == "" || passwordName == "" {
			continue
		}
		submitName, submitValue := firstSubmitInput(formHTML)
		return adaptiveLoginForm{Action: attrValue(formHTML, "action"), Method: firstNonEmpty(strings.ToUpper(attrValue(formHTML, "method")), http.MethodPost), UsernameName: usernameName, PasswordName: passwordName, SubmitName: submitName, SubmitValue: submitValue, Hidden: hiddenInputs(formHTML)}, true
	}
	_ = currentURL
	return adaptiveLoginForm{}, false
}

func extractInputsByType(formHTML, typ string) []map[string]string {
	inputs := regexp.MustCompile(`(?is)<input\b[^>]*>`).FindAllString(formHTML, -1)
	out := []map[string]string{}
	for _, input := range inputs {
		inputType := strings.ToLower(attrValue(input, "type"))
		if typ == "" {
			if inputType == "" {
				out = append(out, inputAttrs(input))
			}
			continue
		}
		if inputType == typ {
			out = append(out, inputAttrs(input))
		}
	}
	return out
}

func inputAttrs(input string) map[string]string {
	return map[string]string{"name": attrValue(input, "name"), "value": attrValue(input, "value"), "type": strings.ToLower(attrValue(input, "type")), "id": attrValue(input, "id"), "placeholder": attrValue(input, "placeholder")}
}

func attrValue(tag, name string) string {
	quoted := regexp.MustCompile(`(?is)\b` + regexp.QuoteMeta(name) + `\s*=\s*["']([^"']*)["']`)
	if match := quoted.FindStringSubmatch(tag); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	unquoted := regexp.MustCompile(`(?is)\b` + regexp.QuoteMeta(name) + `\s*=\s*([^\s>]+)`)
	if match := unquoted.FindStringSubmatch(tag); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	return ""
}

func bestUsernameField(inputs []map[string]string) string {
	if len(inputs) == 0 {
		return ""
	}
	best := inputs[0]["name"]
	for _, input := range inputs {
		name := input["name"]
		if name == "" {
			continue
		}
		meta := strings.ToLower(strings.Join([]string{name, input["id"], input["placeholder"]}, " "))
		if regexp.MustCompile(`(user|login|email|account|name|admin)`).MatchString(meta) {
			return name
		}
		if best == "" {
			best = name
		}
	}
	return best
}

func firstInputName(inputs []map[string]string) string {
	for _, input := range inputs {
		if input["name"] != "" {
			return input["name"]
		}
	}
	return ""
}

func firstSubmitInput(formHTML string) (string, string) {
	for _, input := range regexp.MustCompile(`(?is)<input\b[^>]*>`).FindAllString(formHTML, -1) {
		t := strings.ToLower(attrValue(input, "type"))
		if t == "submit" || t == "button" {
			return attrValue(input, "name"), attrValue(input, "value")
		}
	}
	return "", ""
}

func hiddenInputs(formHTML string) map[string]string {
	out := map[string]string{}
	for _, input := range extractInputsByType(formHTML, "hidden") {
		if input["name"] != "" {
			out[input["name"]] = input["value"]
		}
	}
	for _, input := range regexp.MustCompile(`(?is)<input\b[^>]*>`).FindAllString(formHTML, -1) {
		if strings.ToLower(attrValue(input, "type")) == "hidden" {
			name := attrValue(input, "name")
			if name != "" {
				out[name] = attrValue(input, "value")
			}
		}
	}
	return out
}

func isLikelyCSRFTokenName(hidden map[string]string) bool {
	for name := range hidden {
		if regexp.MustCompile(`(?i)(csrf|token|nonce)`).MatchString(name) {
			return true
		}
	}
	return false
}

func adaptiveCredentialPairs() [][2]string {
	// Tiny, generic web-login smoke dictionary. Keep it intentionally small to avoid account lockouts.
	return [][2]string{
		{"admin", "password"}, {"admin", "admin"}, {"admin", "123456"}, {"admin", "yokan123"},
		{"test", "test"}, {"user", "password"}, {"root", "root"},
	}
}

func isAdaptiveLoginSuccess(loginURL string, resp siteHTTPResponse, form adaptiveLoginForm) bool {
	bodyLower := strings.ToLower(resp.Body)
	finalLower := strings.ToLower(firstNonEmpty(resp.FinalURL, resp.URL))
	loginLower := strings.ToLower(loginURL)
	if resp.StatusCode >= 400 || resp.StatusCode == 0 {
		return false
	}
	if finalLower != "" && finalLower != loginLower {
		if loginHostAndDirEqual(loginURL, firstNonEmpty(resp.FinalURL, resp.URL)) && strings.Contains(finalLower, "login") {
			return false
		}
		return true
	}
	if regexp.MustCompile(`(?i)(logout|sign out|log out|退出|注销|dashboard|welcome|profile|security level)`).MatchString(resp.Body) {
		return true
	}
	if strings.Contains(bodyLower, "invalid") || strings.Contains(bodyLower, "incorrect") || strings.Contains(bodyLower, "failed") || strings.Contains(bodyLower, "密码错误") || strings.Contains(bodyLower, "登录失败") {
		return false
	}
	_, stillLogin := detectAdaptiveLoginForm(loginURL, resp.Body)
	return !stillLogin && len(resp.Body) > 0
}

func loginHostAndDirEqual(loginURL, finalURL string) bool {
	loginParsed, err1 := url.Parse(loginURL)
	finalParsed, err2 := url.Parse(finalURL)
	if err1 != nil || err2 != nil {
		return false
	}
	return loginParsed.Host == finalParsed.Host && pathDir(loginParsed.Path) == pathDir(finalParsed.Path)
}

func resolveActionURL(currentURL, action string) string {
	base, err := url.Parse(currentURL)
	if err != nil {
		return action
	}
	if strings.TrimSpace(action) == "" {
		return currentURL
	}
	parsed, err := url.Parse(strings.TrimSpace(action))
	if err != nil {
		return currentURL
	}
	return base.ResolveReference(parsed).String()
}

func baseFromLoginURL(loginURL string) string {
	u, err := url.Parse(loginURL)
	if err != nil {
		return strings.TrimSuffix(loginURL, "/login.php")
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimRight(pathDir(u.Path), "/")
	return strings.TrimRight(u.String(), "/")
}

func pathDir(pathValue string) string {
	if pathValue == "" || pathValue == "/" {
		return ""
	}
	idx := strings.LastIndex(pathValue, "/")
	if idx <= 0 {
		return ""
	}
	return pathValue[:idx]
}

func extractRoutesFromHTML(base string, body string) []string {
	out := []string{}
	baseURL, err := url.Parse(base)
	if err != nil {
		return out
	}
	for _, attr := range []string{"href", "src", "action"} {
		pattern := regexp.MustCompile(`(?is)\b` + attr + `\s*=\s*["']([^"']*)["']`)
		for _, match := range pattern.FindAllStringSubmatch(body, -1) {
			if len(match) <= 1 {
				continue
			}
			raw := strings.TrimSpace(match[1])
			if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "javascript:") || strings.HasPrefix(strings.ToLower(raw), "mailto:") {
				continue
			}
			resolved := resolveSiteURL(baseURL, raw)
			if resolved == nil || resolved.Host != baseURL.Host {
				continue
			}
			out = append(out, resolved.RequestURI(), resolved.String())
		}
	}
	return dedupeStrings(out, 2000)
}

func discoverAuthenticatedControlRoutes(ctx context.Context, client *http.Client, base string, headers map[string]string) []string {
	out := []string{}
	base = strings.TrimRight(base, "/")
	for _, pathValue := range []string{"/", "/index.php", "/home", "/dashboard", "/admin", "/security.php", "/settings", "/profile"} {
		resp := doSiteRequest(ctx, client, http.MethodGet, base+pathValue, headers, nil, "")
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			out = append(out, pathValue, base+pathValue)
			out = append(out, extractRoutesFromHTML(base, resp.Body)...)
			trySetLowSecurityLikeOptions(ctx, client, base, base+pathValue, resp.Body, headers)
		}
	}
	return dedupeStrings(out, 3000)
}

func trySetLowSecurityLikeOptions(ctx context.Context, client *http.Client, base, pageURL, body string, headers map[string]string) {
	forms := regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`).FindAllString(body, 8)
	for _, formHTML := range forms {
		if !regexp.MustCompile(`(?i)(security|level|difficulty|mode)`).MatchString(formHTML) || !regexp.MustCompile(`(?i)(low|easy|弱|低)`).MatchString(formHTML) {
			continue
		}
		values := url.Values{}
		for k, v := range hiddenInputs(formHTML) {
			values.Set(k, v)
		}
		selectName := firstSelectName(formHTML)
		if selectName != "" {
			values.Set(selectName, "low")
		}
		name, value := firstSubmitInput(formHTML)
		if name != "" {
			values.Set(name, firstNonEmpty(value, "Submit"))
		}
		if len(values) == 0 {
			continue
		}
		actionURL := resolveActionURL(pageURL, attrValue(formHTML, "action"))
		method := strings.ToUpper(firstNonEmpty(attrValue(formHTML, "method"), http.MethodPost))
		if method == http.MethodGet {
			u, err := url.Parse(actionURL)
			if err != nil {
				continue
			}
			u.RawQuery = values.Encode()
			_ = doSiteRequest(ctx, client, http.MethodGet, u.String(), headers, nil, "")
		} else {
			_ = doSiteRequest(ctx, client, http.MethodPost, actionURL, headers, []byte(values.Encode()), "application/x-www-form-urlencoded")
		}
	}
	_ = base
}

func firstSelectName(formHTML string) string {
	for _, selectTag := range regexp.MustCompile(`(?is)<select\b[^>]*>`).FindAllString(formHTML, -1) {
		name := attrValue(selectTag, "name")
		if name != "" {
			return name
		}
	}
	return ""
}

func analyzeSecurityHeaders(target string, headers http.Header) []SiteBreakthroughFinding {
	var out []SiteBreakthroughFinding
	missing := []struct{ key, title, advice string }{
		{"Content-Security-Policy", "缺少 CSP", "增加 Content-Security-Policy 限制脚本来源"},
		{"X-Frame-Options", "缺少 X-Frame-Options", "设置 DENY 或 SAMEORIGIN 防护点击劫持"},
		{"X-Content-Type-Options", "缺少 X-Content-Type-Options", "设置 nosniff 降低 MIME 混淆风险"},
		{"Referrer-Policy", "缺少 Referrer-Policy", "设置 strict-origin-when-cross-origin 或更严格策略"},
	}
	for _, item := range missing {
		if headers.Get(item.key) == "" {
			out = append(out, SiteBreakthroughFinding{ID: "missing-" + strings.ToLower(item.key), Module: "安全头", Title: item.title, Severity: "low", Target: target, Evidence: item.key + " 未设置", Advice: item.advice})
		}
	}
	return out
}

func analyzeClickJacking(target string, headers http.Header) []SiteBreakthroughFinding {
	if headers.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(headers.Get("Content-Security-Policy")), "frame-ancestors") {
		return []SiteBreakthroughFinding{{ID: "clickjacking", Module: "点击劫持", Title: "页面可被外部框架嵌入", Severity: "medium", Target: target, Evidence: "未发现 X-Frame-Options 或 frame-ancestors", Advice: "配置 X-Frame-Options 或 CSP frame-ancestors"}, {ID: "double-clickjacking", Module: "双击劫持", Title: "缺少框架限制可能放大双击劫持风险", Severity: "medium", Target: target, Evidence: "框架策略缺失", Advice: "限制嵌入来源并对关键操作加入二次确认"}}
	}
	return nil
}

func analyzeCors(ctx context.Context, client *http.Client, target string, headers map[string]string) []SiteBreakthroughFinding {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao == "*" || strings.Contains(acao, "evil.example") {
		sev := "medium"
		if strings.EqualFold(acac, "true") {
			sev = "high"
		}
		return []SiteBreakthroughFinding{{ID: "cors-permissive", Module: "CORS", Title: "跨域策略过宽", Severity: sev, Target: target, Evidence: fmt.Sprintf("ACAO=%s ACAC=%s", acao, acac), Advice: "按白名单校验 Origin，避免凭证跨域开放"}}
	}
	return nil
}

func analyzeHtmlLeaks(target, body string) []SiteBreakthroughFinding {
	lower := strings.ToLower(body)
	checks := []struct{ id, module, title, pattern, severity string }{
		{"jsonp", "JSONP", "页面包含 JSONP 回调线索", `callback=|jsonp|jsoncallback`, "medium"},
		{"postmessage", "postMessage", "页面包含 postMessage 通信", `postmessage|messageevent|addeventlistener\(["']message`, "medium"},
		{"secret", "信息泄漏", "页面疑似泄漏密钥或令牌", `access[_-]?key|secret[_-]?key|api[_-]?key|token|authorization`, "high"},
		{"sourcemap", "信息泄漏", "页面暴露 SourceMap 线索", `sourceMappingURL=|\.map`, "medium"},
	}
	var out []SiteBreakthroughFinding
	for _, item := range checks {
		if regexp.MustCompile(item.pattern).MatchString(lower) {
			out = append(out, SiteBreakthroughFinding{ID: item.id, Module: item.module, Title: item.title, Severity: item.severity, Target: target, Evidence: item.pattern, Advice: "复核源码与前端构建产物，移除敏感信息并限制跨域通信来源"})
		}
	}
	return out
}

func scanCommonPorts(ctx context.Context, host string, timeout int) []int {
	dialTimeout := time.Duration(timeout/2+1) * time.Second
	tcpDialer, proxyDecision, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "站点突破端口扫描",
		Timeout:      dialTimeout,
	})
	if err != nil {
		return nil
	}
	if proxyDecision.UseProxy {
		fmt.Printf("🌐 站点突破端口扫描使用代理 TCP CONNECT: %s\n", utils.RedactProxyURL(proxyDecision.ProxyURL))
	}
	ports := []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017}
	open := make([]int, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)
	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
			conn, err := tcpDialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(p)))
			cancel()
			if err == nil {
				conn.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

func weakServiceFindings(host string, ports []int) []SiteBreakthroughFinding {
	weakPorts := map[int]string{21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
	var out []SiteBreakthroughFinding
	for _, port := range ports {
		if service, ok := weakPorts[port]; ok {
			out = append(out, SiteBreakthroughFinding{ID: fmt.Sprintf("weak-%d", port), Module: "弱口令检测", Title: service + " 服务暴露", Severity: "medium", Target: fmt.Sprintf("%s:%d", host, port), Evidence: "端口开放", Advice: "确认是否允许公网访问，必要时进行授权弱口令验证"})
		}
	}
	return out
}

func (h *SiteBreakthroughHandler) runInheritedInfoGathering(ctx context.Context, host, baseURL string, timeout, concurrency int, checks siteBreakthroughChecks) (*infogathering.GatheringResult, []SiteBreakthroughFinding) {
	inputType := "domain"
	inputValue := host
	if net.ParseIP(host) != nil {
		inputType = "ip"
	}

	service, err := infogathering.NewService(infogathering.GatheringOptions{
		Threads:           concurrency,
		Timeout:           timeout,
		InputType:         inputType,
		EnableSubdomain:   false,
		SubdomainOpts:     subdomain.ScanOptions{Timeout: timeout, Threads: concurrency},
		EnablePortScan:    checks.any("端口扫描", "弱口令检测"),
		PortScanOpts:      port.ScanOptions{Type: port.ScanTypeCustom, CustomPorts: inheritedBreakthroughPorts(), Timeout: clampInt(timeout/3, 1, 8, 3), Threads: concurrency, BannerGrab: true},
		EnableAliveCheck:  checks.any("指纹识别", "端口扫描", "弱口令检测"),
		AliveCheckOpts:    active.CheckOptions{Timeout: timeout, Threads: concurrency, FollowRedirects: true, SkipSSLVerification: true},
		EnableFingerprint: checks.any("指纹识别"),
	})
	if err != nil {
		return nil, []SiteBreakthroughFinding{{ID: "inherited-infogathering-init", Module: "继承能力", Title: "信息收集服务初始化失败", Severity: "low", Target: baseURL, Evidence: err.Error(), Advice: "检查指纹库和信息收集配置"}}
	}

	result, err := service.Gather(ctx, inputValue)
	if err != nil {
		return result, []SiteBreakthroughFinding{{ID: "inherited-infogathering-run", Module: "继承能力", Title: "信息收集服务执行异常", Severity: "low", Target: baseURL, Evidence: err.Error(), Advice: "检查目标连通性或缩短扫描范围"}}
	}
	return result, nil
}

func inheritedBreakthroughPorts() []int {
	return []int{21, 22, 23, 25, 53, 80, 81, 110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 7001, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 27017}
}

func mergeInheritedInfoGathering(result *SiteBreakthroughResult, gathered *infogathering.GatheringResult, checks siteBreakthroughChecks) {
	if gathered == nil {
		return
	}
	ips := append([]string{}, result.IPAddresses...)
	ips = append(ips, gathered.IPs...)
	for _, domain := range gathered.Domains {
		ips = append(ips, domain.IP...)
	}
	result.IPAddresses = dedupeStrings(ips, 24)

	ports := append([]int{}, result.OpenPorts...)
	for _, items := range gathered.Ports {
		for _, item := range items {
			if item.Status == "open" {
				ports = append(ports, item.Port)
			}
		}
	}
	result.OpenPorts = dedupeInts(ports, 64)

	for _, alive := range gathered.AliveURLs {
		probe := SiteBreakthroughProbe{URL: alive.URL, Method: "GET", StatusCode: alive.StatusCode, Length: alive.ContentLength, DurationMS: alive.ResponseTime, Risk: riskFromStatus(alive.StatusCode), Note: strings.TrimSpace(alive.Title + " " + alive.ContentSnippet)}
		result.Probes = append(result.Probes, probe)
	}

	for urlValue, fingerprints := range gathered.Fingerprints {
		for _, fp := range fingerprints {
			result.Fingerprints = append(result.Fingerprints, map[string]interface{}{"name": fp.Name, "version": fp.Version, "category": fp.Category, "confidence": fp.Confidence, "tags": fp.Tags, "source_url": urlValue})
		}
	}

	if checks.any("弱口令检测") {
		result.Findings = append(result.Findings, weakServiceFindings(result.Host, result.OpenPorts)...)
	}
}

func dedupeInts(values []int, limit int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, value := range values {
		if value <= 0 || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	sort.Ints(out)
	return out
}

func buildFuzzPaths(routes []string) []string {
	return buildTestedAIFuzzPaths(routes)
}

func buildFallbackFuzzPaths(routes []string) []string {
	base := []string{"/.env", "/.git/config", "/config.json", "/swagger.json", "/api/swagger.json", "/openapi.json", "/api-docs", "/actuator/env", "/actuator/heapdump", "/debug/vars", "/metrics", "/server-status", "/backup.zip", "/db.sql", "/admin", "/api", "/api/v1", "/graphql"}
	seen := map[string]bool{}
	out := []string{}
	for _, p := range append(routes, base...) {
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			if u, err := url.Parse(p); err == nil && u.Path != "" {
				p = u.Path
			} else {
				p = "/" + p
			}
		}
		for _, candidate := range []string{p, strings.TrimRight(p, "/") + ".json", strings.TrimRight(p, "/") + "/swagger.json"} {
			if candidate != "" && !seen[candidate] && len(out) < 160 {
				seen[candidate] = true
				out = append(out, candidate)
			}
		}
	}
	return out
}

func buildTestedAIFuzzPaths(routes []string) []string {
	cleanedMap := map[string]bool{}
	for _, route := range routes {
		path := route
		if parsed, err := url.Parse(route); err == nil && parsed.Path != "" {
			path = parsed.Path
		}
		if path == "" {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		cleanedMap[path] = true
	}
	highValue, normal := services.FilterPaths(cleanedMap)
	cleaned := append(highValue, normal...)
	if len(cleaned) == 0 {
		return buildFallbackFuzzPaths(routes)
	}

	aiConfig := services.LoadAIConfigPublic()
	generator := services.NewAIFuzzGenerator(aiConfig.DeepSeekAPIKey, aiConfig.ZhipuAPIKey, aiConfig.ZhipuBaseURL)
	fuzzResults, err := generator.GenerateFuzzPaths(cleaned)
	if err != nil {
		fmt.Printf("⚠️ [站点渗透] AI Fuzz生成失败，使用回退规则: %v\n", err)
		return buildFallbackFuzzPaths(cleaned)
	}
	generated := services.GetAllFuzzPaths(fuzzResults)
	combinedMap := map[string]bool{}
	for _, path := range append(generated, buildFallbackFuzzPaths(cleaned)...) {
		if path == "" {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		combinedMap[path] = true
	}
	fuzzHigh, fuzzNormal := services.FilterPaths(combinedMap)
	combined := dedupeStrings(append(fuzzHigh, fuzzNormal...), 220)
	if len(combined) == 0 {
		return buildFallbackFuzzPaths(cleaned)
	}
	return combined
}

func probePaths(ctx context.Context, client *http.Client, base string, paths []string, headers map[string]string, concurrency int) ([]SiteBreakthroughProbe, []SiteBreakthroughFinding) {
	baseURL, _ := url.Parse(base)
	paths = dedupeStrings(paths, 180)
	probes := make([]SiteBreakthroughProbe, 0, len(paths))
	findings := []SiteBreakthroughFinding{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, p := range paths {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			u := *baseURL
			if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
				if parsed, err := url.Parse(path); err == nil {
					u = *parsed
				}
			} else {
				u.Path = "/" + strings.TrimLeft(path, "/")
				u.RawQuery = ""
			}
			start := time.Now()
			body, code, respHeaders, _ := fetchSite(ctx, client, u.String(), headers)
			if code == 0 {
				return
			}
			probe := SiteBreakthroughProbe{URL: u.String(), Method: "GET", StatusCode: code, Length: int64(len(body)), DurationMS: time.Since(start).Milliseconds(), Risk: riskFromStatus(code), Note: contentNote(respHeaders, body)}
			local := []SiteBreakthroughFinding{}
			if code >= 200 && code < 300 && looksSensitivePath(u.Path, body, respHeaders) {
				local = append(local, SiteBreakthroughFinding{ID: "sensitive-" + u.Path, Module: "API未授权/文件泄漏", Title: "敏感路径可访问", Severity: "high", Target: u.String(), Evidence: fmt.Sprintf("HTTP %d 长度 %d", code, len(body)), Advice: "确认是否需要鉴权，禁止暴露配置、备份、调试和接口文档"})
			}
			mu.Lock()
			probes = append(probes, probe)
			findings = append(findings, local...)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	return probes, findings
}

type adaptiveProbeCandidate struct {
	Method string
	URL    string
	Param  string
	Kind   string
}

type siteHTTPResponse struct {
	URL        string
	StatusCode int
	Headers    http.Header
	Body       string
	DurationMS int64
	FinalURL   string
	Error      string
}

func runAdaptivePentest(ctx context.Context, client *http.Client, base string, rawPaths []string, headers, secondaryHeaders map[string]string, checks siteBreakthroughChecks, concurrency, maxRequests int, riskLevel, ssrfCanaryURL string) ([]SiteBreakthroughProbe, []SiteBreakthroughFinding) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil, nil
	}
	candidates := buildAdaptiveCandidates(baseURL, rawPaths, maxRequests)
	probes := []SiteBreakthroughProbe{}
	findings := []SiteBreakthroughFinding{}
	seenFindings := map[string]bool{}
	seenProbes := map[string]bool{}
	budget := maxRequests
	if budget <= 0 {
		budget = 260
	}
	if budget > 1200 {
		budget = 1200
	}
	sem := make(chan struct{}, clampInt(concurrency, 2, 24, 8))
	var wg sync.WaitGroup
	var mu sync.Mutex
	addFinding := func(items ...SiteBreakthroughFinding) {
		mu.Lock()
		defer mu.Unlock()
		for _, item := range items {
			key := item.ID + item.Target + item.Evidence
			if item.ID == "" || seenFindings[key] {
				continue
			}
			seenFindings[key] = true
			findings = append(findings, item)
		}
	}
	addProbe := func(resp siteHTTPResponse, method, note string) {
		if resp.StatusCode == 0 {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		key := method + " " + resp.URL + " " + note
		if seenProbes[key] || len(probes) >= budget {
			return
		}
		seenProbes[key] = true
		probes = append(probes, SiteBreakthroughProbe{URL: resp.URL, Method: method, StatusCode: resp.StatusCode, Length: int64(len(resp.Body)), DurationMS: resp.DurationMS, Risk: riskFromStatus(resp.StatusCode), Note: note})
	}

	for _, cand := range candidates {
		if len(probes) >= budget || ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(candidate adaptiveProbeCandidate) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			baseline := doSiteRequest(ctx, client, candidate.Method, candidate.URL, headers, nil, "")
			addProbe(baseline, candidate.Method, "自适应基线")
			if baseline.StatusCode == 0 {
				return
			}
			if checks.any("开放重定向") {
				redirectResp, redirectFinding := testOpenRedirect(ctx, candidate, headers)
				addProbe(redirectResp, candidate.Method, "开放重定向探测")
				if redirectFinding != nil {
					addFinding(*redirectFinding)
				}
			}
			if checks.any("XSS") {
				xssResp, xssFinding := testReflectedXSS(ctx, client, candidate, headers, baseline)
				addProbe(xssResp, candidate.Method, "XSS反射探测")
				if xssFinding != nil {
					addFinding(*xssFinding)
				}
			}
			if checks.any("SQL注入") {
				sqliProbes, sqliFindings := testSQLi(ctx, client, candidate, headers, baseline)
				for _, p := range sqliProbes {
					addProbe(p, candidate.Method, "SQL注入差分探测")
				}
				addFinding(sqliFindings...)
			}
			if checks.any("任意文件读取") {
				lfiProbes, lfiFindings := testFileRead(ctx, client, candidate, headers)
				for _, p := range lfiProbes {
					addProbe(p, candidate.Method, "任意文件读取探测")
				}
				addFinding(lfiFindings...)
			}
			if checks.any("SSRF") {
				ssrfProbes, ssrfFindings := testSSRF(ctx, client, candidate, headers, ssrfCanaryURL, riskLevel)
				for _, p := range ssrfProbes {
					addProbe(p, candidate.Method, "SSRF参数探测")
				}
				addFinding(ssrfFindings...)
			}
			if checks.any("越权检测") {
				authzResp, authzFinding := testAuthz(ctx, client, candidate, headers, secondaryHeaders, baseline)
				addProbe(authzResp, candidate.Method, "越权/匿名重放探测")
				if authzFinding != nil {
					addFinding(*authzFinding)
				}
			}
		}(cand)
	}
	wg.Wait()

	if checks.any("文件上传") {
		uploadProbes, uploadFindings := testUploadEndpoints(ctx, client, baseURL, rawPaths, headers, riskLevel, maxRequests/12)
		probes = append(probes, uploadProbes...)
		findings = append(findings, uploadFindings...)
	}
	return probes, findings
}

func buildAdaptiveCandidates(baseURL *url.URL, rawPaths []string, limit int) []adaptiveProbeCandidate {
	seen := map[string]bool{}
	out := []adaptiveProbeCandidate{}
	addURL := func(raw string) {
		if len(out) >= limit || strings.TrimSpace(raw) == "" {
			return
		}
		u := resolveSiteURL(baseURL, raw)
		if u == nil || u.Host != baseURL.Host {
			return
		}
		if u.RawQuery == "" {
			seedLikelyParams(u)
		}
		q := u.Query()
		if len(q) == 0 {
			key := u.String() + "#"
			if !seen[key] {
				seen[key] = true
				out = append(out, adaptiveProbeCandidate{Method: http.MethodGet, URL: u.String(), Kind: "path"})
			}
			return
		}
		for name := range q {
			key := u.String() + "#" + name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, adaptiveProbeCandidate{Method: http.MethodGet, URL: u.String(), Param: name, Kind: classifyPentestParam(name, q.Get(name))})
		}
	}
	addURL(baseURL.String())
	for _, p := range rawPaths {
		addURL(p)
	}
	return out
}

func seedLikelyParams(u *url.URL) {
	pathLower := strings.ToLower(u.Path)
	q := u.Query()
	if strings.Contains(pathLower, "redirect") || strings.Contains(pathLower, "login") || strings.Contains(pathLower, "oauth") {
		q.Set("redirect", "/")
	}
	if strings.Contains(pathLower, "download") || strings.Contains(pathLower, "file") || strings.Contains(pathLower, "template") {
		q.Set("file", "index.html")
	}
	if strings.Contains(pathLower, "search") || strings.Contains(pathLower, "query") {
		q.Set("q", "test")
	}
	if strings.Contains(pathLower, "api") || strings.Contains(pathLower, "user") || strings.Contains(pathLower, "order") || strings.Contains(pathLower, "project") || strings.Contains(pathLower, "detail") {
		q.Set("id", "1")
	}
	u.RawQuery = q.Encode()
}

func classifyPentestParam(name, value string) string {
	n := strings.ToLower(name)
	switch {
	case regexp.MustCompile(`(?i)(redirect|return|returnurl|next|continue|goto|callback)`).MatchString(n):
		return "redirect"
	case regexp.MustCompile(`(?i)(url|uri|link|target|webhook|endpoint|avatar|image|proxy|fetch)`).MatchString(n):
		return "url"
	case regexp.MustCompile(`(?i)(file|path|filename|download|template|page|view|doc)`).MatchString(n):
		return "file"
	case regexp.MustCompile(`(?i)(id|uid|user|order|project|tenant|org|account)`).MatchString(n) || isNumericLike(value):
		return "object"
	case regexp.MustCompile(`(?i)(q|query|search|keyword|name|comment|content|title)`).MatchString(n):
		return "text"
	default:
		return "generic"
	}
}

func resolveSiteURL(baseURL *url.URL, raw string) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	if parsed.IsAbs() {
		return parsed
	}
	return baseURL.ResolveReference(parsed)
}

func mutateParam(rawURL, param, payload string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if param == "" {
		return rawURL
	}
	q := u.Query()
	q.Set(param, payload)
	u.RawQuery = q.Encode()
	return u.String()
}

func doSiteRequest(ctx context.Context, client *http.Client, method, target string, headers map[string]string, body []byte, contentType string) siteHTTPResponse {
	start := time.Now()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return siteHTTPResponse{URL: target, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 Yokan-AdaptivePentest/1.0")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return siteHTTPResponse{URL: target, DurationMS: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	return siteHTTPResponse{URL: target, StatusCode: resp.StatusCode, Headers: resp.Header, Body: string(buf), DurationMS: time.Since(start).Milliseconds(), FinalURL: resp.Request.URL.String()}
}

func doNoRedirectRequest(ctx context.Context, method, target string, headers map[string]string) siteHTTPResponse {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	managedTransport, err := utils.CreateManagedHTTPTransport(transport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	if err == nil {
		transport = managedTransport
	} else {
		return siteHTTPResponse{URL: target, Error: fmt.Sprintf("代理配置无效，已阻止直连: %v", err)}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	return doSiteRequest(ctx, client, method, target, headers, nil, "")
}

func testOpenRedirect(ctx context.Context, cand adaptiveProbeCandidate, headers map[string]string) (siteHTTPResponse, *SiteBreakthroughFinding) {
	if cand.Param == "" || cand.Kind != "redirect" && cand.Kind != "url" {
		return siteHTTPResponse{}, nil
	}
	payload := "https://evil.example/yokan-redirect-check"
	target := mutateParam(cand.URL, cand.Param, payload)
	resp := doNoRedirectRequest(ctx, cand.Method, target, headers)
	loc := resp.Headers.Get("Location")
	if loc == "" && resp.FinalURL != "" && strings.Contains(resp.FinalURL, "evil.example") {
		loc = resp.FinalURL
	}
	if strings.Contains(strings.ToLower(loc), "evil.example") || regexp.MustCompile(`(?i)(location\.href|window\.location|meta http-equiv=["']refresh)`).MatchString(resp.Body) && strings.Contains(resp.Body, "evil.example") {
		finding := SiteBreakthroughFinding{ID: "open-redirect-" + cand.Param, Module: "开放重定向", Title: "重定向参数可跳转到外部域名", Severity: "medium", Target: target, Evidence: fmt.Sprintf("param=%s Location=%s status=%d", cand.Param, loc, resp.StatusCode), Advice: "对跳转目标做同源或白名单校验，禁止 //、编码绕过和 userinfo 绕过"}
		return resp, &finding
	}
	return resp, nil
}

func testReflectedXSS(ctx context.Context, client *http.Client, cand adaptiveProbeCandidate, headers map[string]string, baseline siteHTTPResponse) (siteHTTPResponse, *SiteBreakthroughFinding) {
	if cand.Param == "" || cand.Kind != "text" && cand.Kind != "generic" && cand.Kind != "object" {
		return siteHTTPResponse{}, nil
	}
	marker := "yokanxss" + strconv.FormatInt(time.Now().UnixNano()%1000000, 10)
	payload := `"><svg data-yokan="` + marker + `">`
	resp := doSiteRequest(ctx, client, cand.Method, mutateParam(cand.URL, cand.Param, payload), headers, nil, "")
	if strings.Contains(resp.Body, marker) || strings.Contains(resp.Body, payload) {
		ctxName := reflectionContext(resp.Body, marker)
		severity := "medium"
		if strings.Contains(ctxName, "raw-html") || strings.Contains(ctxName, "attribute") {
			severity = "high"
		}
		finding := SiteBreakthroughFinding{ID: "xss-reflect-" + cand.Param, Module: "XSS", Title: "参数反射到响应内容", Severity: severity, Target: resp.URL, Evidence: fmt.Sprintf("param=%s marker=%s context=%s baseline_hash=%s", cand.Param, marker, ctxName, shortHash(baseline.Body)), Advice: "按输出上下文进行 HTML/属性/JS/URL 编码，并避免将用户输入写入危险 DOM sink"}
		return resp, &finding
	}
	return resp, nil
}

func testSQLi(ctx context.Context, client *http.Client, cand adaptiveProbeCandidate, headers map[string]string, baseline siteHTTPResponse) ([]siteHTTPResponse, []SiteBreakthroughFinding) {
	if cand.Param == "" || cand.Kind == "redirect" || cand.Kind == "url" || cand.Kind == "file" {
		return nil, nil
	}
	probes := []siteHTTPResponse{}
	findings := []SiteBreakthroughFinding{}
	quote := doSiteRequest(ctx, client, cand.Method, mutateParam(cand.URL, cand.Param, baselineParamValue(cand.URL, cand.Param)+"'"), headers, nil, "")
	probes = append(probes, quote)
	if looksLikeSQLError(quote.Body) {
		findings = append(findings, SiteBreakthroughFinding{ID: "sqli-error-" + cand.Param, Module: "SQL注入", Title: "参数触发数据库错误特征", Severity: "high", Target: quote.URL, Evidence: firstSQLSignal(quote.Body), Advice: "使用参数化查询/ORM 绑定变量，统一错误处理并关闭详细 SQL 错误输出"})
		return probes, findings
	}
	baseVal := baselineParamValue(cand.URL, cand.Param)
	if isNumericLike(baseVal) || cand.Kind == "object" {
		trueResp := doSiteRequest(ctx, client, cand.Method, mutateParam(cand.URL, cand.Param, baseVal+" and 1=1"), headers, nil, "")
		falseResp := doSiteRequest(ctx, client, cand.Method, mutateParam(cand.URL, cand.Param, baseVal+" and 1=2"), headers, nil, "")
		probes = append(probes, trueResp, falseResp)
		if similarResponse(baseline, trueResp) && !similarResponse(trueResp, falseResp) && significantDiff(trueResp, falseResp) {
			findings = append(findings, SiteBreakthroughFinding{ID: "sqli-boolean-" + cand.Param, Module: "SQL注入", Title: "布尔条件响应差异疑似 SQL 注入", Severity: "high", Target: cand.URL, Evidence: fmt.Sprintf("param=%s base=%d/%d true=%d/%d false=%d/%d", cand.Param, baseline.StatusCode, len(baseline.Body), trueResp.StatusCode, len(trueResp.Body), falseResp.StatusCode, len(falseResp.Body)), Advice: "参数化查询并对数字/枚举参数做服务端白名单校验"})
		}
	}
	return probes, findings
}

func testFileRead(ctx context.Context, client *http.Client, cand adaptiveProbeCandidate, headers map[string]string) ([]siteHTTPResponse, []SiteBreakthroughFinding) {
	if cand.Param == "" || cand.Kind != "file" {
		return nil, nil
	}
	payloads := []string{"../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd", "C:/Windows/win.ini", "WEB-INF/web.xml"}
	probes := []siteHTTPResponse{}
	findings := []SiteBreakthroughFinding{}
	for _, payload := range payloads {
		resp := doSiteRequest(ctx, client, cand.Method, mutateParam(cand.URL, cand.Param, payload), headers, nil, "")
		probes = append(probes, resp)
		if signal := fileReadSignal(resp.Body); signal != "" {
			findings = append(findings, SiteBreakthroughFinding{ID: "file-read-" + cand.Param, Module: "任意文件读取", Title: "文件路径参数可读取敏感文件", Severity: "high", Target: resp.URL, Evidence: signal, Advice: "限制文件读取根目录，规范化路径后做前缀校验，禁止绝对路径和协议 wrapper"})
			break
		}
	}
	return probes, findings
}

func testSSRF(ctx context.Context, client *http.Client, cand adaptiveProbeCandidate, headers map[string]string, canaryURL, riskLevel string) ([]siteHTTPResponse, []SiteBreakthroughFinding) {
	if cand.Param == "" || cand.Kind != "url" && cand.Kind != "redirect" {
		return nil, nil
	}
	payloads := []string{}
	if canaryURL != "" {
		payloads = append(payloads, strings.TrimRight(canaryURL, "/")+"/yokan-ssrf-"+strconv.FormatInt(time.Now().UnixNano()%1000000, 10))
	}
	if strings.EqualFold(riskLevel, "aggressive") || strings.EqualFold(riskLevel, "激进") {
		payloads = append(payloads, "http://127.0.0.1:80/", "http://localhost:80/", "http://169.254.169.254/latest/meta-data/")
	}
	if len(payloads) == 0 {
		return nil, []SiteBreakthroughFinding{{ID: "ssrf-candidate-" + cand.Param, Module: "SSRF", Title: "发现疑似服务端取 URL 参数", Severity: "info", Target: cand.URL, Evidence: "param=" + cand.Param + " kind=" + cand.Kind + "；配置 SSRF Canary URL 后可做闭环验证", Advice: "为该模块配置回连 canary；服务端应限制 URL scheme、解析后 IP 范围和重定向链"}}
	}
	probes := []siteHTTPResponse{}
	findings := []SiteBreakthroughFinding{}
	for _, payload := range payloads {
		resp := doSiteRequest(ctx, client, cand.Method, mutateParam(cand.URL, cand.Param, payload), headers, nil, "")
		probes = append(probes, resp)
		if canaryURL != "" && (strings.Contains(resp.Body, "yokan-ssrf") || strings.Contains(strings.ToLower(resp.Body), strings.ToLower(canaryURL))) {
			findings = append(findings, SiteBreakthroughFinding{ID: "ssrf-inline-" + cand.Param, Module: "SSRF", Title: "URL 参数疑似触发服务端请求", Severity: "high", Target: resp.URL, Evidence: "响应中出现 canary URL/token；仍需核对 canary 访问日志", Advice: "只允许业务白名单域名，解析最终 IP 后拦截内网/本机/云元数据地址，并限制重定向"})
		}
	}
	return probes, findings
}

func testAuthz(ctx context.Context, client *http.Client, cand adaptiveProbeCandidate, headers, secondaryHeaders map[string]string, baseline siteHTTPResponse) (siteHTTPResponse, *SiteBreakthroughFinding) {
	if len(headers) == 0 || cand.Kind != "object" && cand.Kind != "generic" && cand.Kind != "path" {
		return siteHTTPResponse{}, nil
	}
	anonymous := doSiteRequest(ctx, client, cand.Method, cand.URL, map[string]string{}, nil, "")
	if baseline.StatusCode >= 200 && baseline.StatusCode < 300 && anonymous.StatusCode >= 200 && anonymous.StatusCode < 300 && similarSensitiveBody(baseline.Body, anonymous.Body) {
		finding := SiteBreakthroughFinding{ID: "authz-anonymous-" + cand.Param, Module: "越权检测", Title: "认证请求可被匿名重放", Severity: "high", Target: cand.URL, Evidence: fmt.Sprintf("auth=%d/%d anon=%d/%d shared_sensitive=%t", baseline.StatusCode, len(baseline.Body), anonymous.StatusCode, len(anonymous.Body), hasSensitiveJSONField(anonymous.Body)), Advice: "接口必须在服务端校验登录态和资源权限，避免仅依赖前端隐藏入口"}
		return anonymous, &finding
	}
	if len(secondaryHeaders) > 0 {
		secondary := doSiteRequest(ctx, client, cand.Method, cand.URL, secondaryHeaders, nil, "")
		if baseline.StatusCode >= 200 && baseline.StatusCode < 300 && secondary.StatusCode >= 200 && secondary.StatusCode < 300 && similarSensitiveBody(baseline.Body, secondary.Body) {
			finding := SiteBreakthroughFinding{ID: "authz-secondary-" + cand.Param, Module: "越权检测", Title: "第二身份可重放访问同一资源", Severity: "high", Target: cand.URL, Evidence: fmt.Sprintf("primary_hash=%s secondary_hash=%s sensitive_field=%t", shortHash(baseline.Body), shortHash(secondary.Body), hasSensitiveJSONField(secondary.Body)), Advice: "对 user_id/project_id/tenant_id 等对象做资源归属校验，禁止跨账号重放访问"}
			return secondary, &finding
		}
		return secondary, nil
	}
	return anonymous, nil
}

func testUploadEndpoints(ctx context.Context, client *http.Client, baseURL *url.URL, rawPaths []string, headers map[string]string, riskLevel string, limit int) ([]SiteBreakthroughProbe, []SiteBreakthroughFinding) {
	if limit <= 0 {
		limit = 20
	}
	paths := []string{"/upload", "/api/upload", "/file/upload", "/api/file/upload", "/avatar/upload", "/api/import"}
	paths = append(paths, rawPaths...)
	seen := map[string]bool{}
	probes := []SiteBreakthroughProbe{}
	findings := []SiteBreakthroughFinding{}
	for _, raw := range paths {
		if len(probes) >= limit {
			break
		}
		lower := strings.ToLower(raw)
		if !strings.Contains(lower, "upload") && !strings.Contains(lower, "import") && !strings.Contains(lower, "avatar") && !strings.Contains(lower, "file") {
			continue
		}
		u := resolveSiteURL(baseURL, raw)
		if u == nil || u.Host != baseURL.Host || seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		var body bytes.Buffer
		boundary := "----YokanUploadBoundary"
		body.WriteString("--" + boundary + "\r\n")
		body.WriteString(`Content-Disposition: form-data; name="file"; filename="yokan-upload-check.txt"` + "\r\n")
		body.WriteString("Content-Type: text/plain\r\n\r\nYOKAN_UPLOAD_MARKER\r\n")
		body.WriteString("--" + boundary + "--\r\n")
		resp := doSiteRequest(ctx, client, http.MethodPost, u.String(), headers, body.Bytes(), "multipart/form-data; boundary="+boundary)
		probes = append(probes, SiteBreakthroughProbe{URL: resp.URL, Method: http.MethodPost, StatusCode: resp.StatusCode, Length: int64(len(resp.Body)), DurationMS: resp.DurationMS, Risk: riskFromStatus(resp.StatusCode), Note: "文件上传入口探测"})
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && regexp.MustCompile(`(?i)(url|path|filename|success|uploaded|YOKAN_UPLOAD_MARKER)`).MatchString(resp.Body) {
			sev := "medium"
			if strings.EqualFold(riskLevel, "aggressive") || strings.EqualFold(riskLevel, "激进") {
				sev = "high"
			}
			findings = append(findings, SiteBreakthroughFinding{ID: "upload-accepted", Module: "文件上传", Title: "发现可访问的文件上传入口", Severity: sev, Target: u.String(), Evidence: fmt.Sprintf("HTTP %d len=%d body=%s", resp.StatusCode, len(resp.Body), truncateOneLine(resp.Body, 160)), Advice: "校验扩展名、MIME、魔术头和文件内容，上传目录禁止脚本执行，并为返回路径做鉴权"})
		}
	}
	return probes, findings
}

func baselineParamValue(rawURL, param string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "1"
	}
	value := u.Query().Get(param)
	if value == "" {
		return "1"
	}
	return value
}

func isNumericLike(v string) bool {
	_, err := strconv.Atoi(strings.TrimSpace(v))
	return err == nil
}

func shortHash(body string) string {
	sum := sha1.Sum([]byte(body))
	return hex.EncodeToString(sum[:])[:12]
}

func similarResponse(a, b siteHTTPResponse) bool {
	if a.StatusCode != b.StatusCode {
		return false
	}
	la, lb := len(a.Body), len(b.Body)
	if la == 0 && lb == 0 {
		return true
	}
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	return diff < 80 || float64(diff)/float64(maxInt(la, lb)) < 0.12
}

func significantDiff(a, b siteHTTPResponse) bool {
	if a.StatusCode != b.StatusCode {
		return true
	}
	diff := len(a.Body) - len(b.Body)
	if diff < 0 {
		diff = -diff
	}
	return diff > 120 && float64(diff)/float64(maxInt(len(a.Body), len(b.Body))) > 0.18 || shortHash(a.Body) != shortHash(b.Body) && diff > 40
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func looksLikeSQLError(body string) bool {
	return firstSQLSignal(body) != ""
}

func firstSQLSignal(body string) string {
	patterns := []string{`SQL syntax`, `mysql_fetch`, `You have an error in your SQL syntax`, `PostgreSQL.*ERROR`, `ORA-\d+`, `Microsoft OLE DB`, `ODBC SQL Server`, `sqlite3?\.`, `unterminated quoted string`, `syntax error at or near`, `Warning.*mysql_`, `MariaDB server version`}
	for _, pattern := range patterns {
		re := regexp.MustCompile("(?is)" + pattern)
		if match := re.FindString(body); match != "" {
			return truncateOneLine(match, 180)
		}
	}
	return ""
}

func fileReadSignal(body string) string {
	checks := []string{`root:x:0:0`, `\[fonts\]`, `\[extensions\]`, `<web-app`, `<servlet`, `boot loader`, `daemon:x:`}
	for _, pattern := range checks {
		if regexp.MustCompile("(?is)" + pattern).MatchString(body) {
			return "命中文件特征: " + pattern
		}
	}
	return ""
}

func reflectionContext(body, marker string) string {
	idx := strings.Index(body, marker)
	if idx < 0 {
		return "unknown"
	}
	start := idx - 80
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + 80
	if end > len(body) {
		end = len(body)
	}
	frag := strings.ToLower(body[start:end])
	if strings.Contains(frag, "<script") {
		return "script"
	}
	if strings.Contains(frag, "<svg") || strings.Contains(frag, "<img") {
		return "raw-html"
	}
	if strings.Contains(frag, "=") && (strings.Contains(frag, "\"") || strings.Contains(frag, "'")) {
		return "attribute"
	}
	return "html-text"
}

func similarSensitiveBody(a, b string) bool {
	if len(a) < 20 || len(b) < 20 {
		return false
	}
	if shortHash(a) == shortHash(b) {
		return true
	}
	return hasSensitiveJSONField(a) && hasSensitiveJSONField(b) && strings.Contains(b, commonSensitiveToken(a))
}

func hasSensitiveJSONField(body string) bool {
	return regexp.MustCompile(`(?i)"?(user_id|userid|username|email|phone|mobile|token|address|project_id|tenant_id|org_id|order_id)"?\s*[:=]`).MatchString(body)
}

func commonSensitiveToken(body string) string {
	patterns := []string{`(?i)"email"\s*:\s*"([^"]+)"`, `(?i)"phone"\s*:\s*"([^"]+)"`, `(?i)"user_id"\s*:\s*"?([A-Za-z0-9_-]+)`}
	for _, pattern := range patterns {
		m := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if len(m) > 1 && len(m[1]) >= 3 {
			return m[1]
		}
	}
	return ""
}

func truncateOneLine(value string, limit int) string {
	value = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(value, "\n", " "), "\r", " "))
	if len(value) > limit {
		return value[:limit]
	}
	return value
}

func looksSensitivePath(path, body string, headers http.Header) bool {
	p := strings.ToLower(path)
	ct := strings.ToLower(headers.Get("Content-Type"))
	if strings.Contains(p, ".git") || strings.Contains(p, ".env") || strings.Contains(p, "swagger") || strings.Contains(p, "openapi") || strings.Contains(p, "actuator") || strings.Contains(p, "backup") || strings.Contains(p, ".sql") {
		return true
	}
	if strings.Contains(ct, "json") && regexp.MustCompile(`(?i)(swagger|openapi|token|secret|password|apikey|access_key)`).MatchString(body) {
		return true
	}
	return false
}

func contentNote(headers http.Header, body string) string {
	ct := headers.Get("Content-Type")
	if len(body) > 120 {
		body = body[:120]
	}
	return strings.TrimSpace(ct + " " + strings.ReplaceAll(body, "\n", " "))
}

func riskFromStatus(code int) string {
	if code >= 200 && code < 300 {
		return "open"
	}
	if code == 401 || code == 403 {
		return "guarded"
	}
	if code >= 500 {
		return "error"
	}
	return "info"
}

func dedupeStrings(values []string, limit int) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func dedupeFindings(values []SiteBreakthroughFinding) []SiteBreakthroughFinding {
	seen := map[string]bool{}
	out := []SiteBreakthroughFinding{}
	for _, item := range values {
		key := item.ID + item.Target
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out
}

func summarizeFindings(values []SiteBreakthroughFinding) map[string]int {
	out := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": len(values)}
	for _, item := range values {
		out[item.Severity]++
	}
	return out
}
