package api

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"yokantest2/internal/proxygateway"
	"yokantest2/internal/search_engines"
	"yokantest2/internal/utils"
)

type ProxyPoolHandler struct {
	ConfigPath       string
	mu               sync.Mutex
	taskMu           sync.RWMutex
	recoverOnce      sync.Once
	testTasks        map[string]*proxyPoolTestTask
	activeTestTaskID string
	latestTestTaskID string
}

func NewProxyPoolHandler() *ProxyPoolHandler {
	return &ProxyPoolHandler{
		ConfigPath: filepath.Join("data", "global-config.json"),
		testTasks:  map[string]*proxyPoolTestTask{},
	}
}

type proxyPoolSummary struct {
	Total       int    `json:"total"`
	Enabled     int    `json:"enabled"`
	Alive       int    `json:"alive"`
	Dead        int    `json:"dead"`
	Unknown     int    `json:"unknown"`
	CurrentHint string `json:"current_hint,omitempty"`
}

type proxyPoolTestTask struct {
	TaskID         string                 `json:"task_id"`
	Status         string                 `json:"status"`
	Message        string                 `json:"message"`
	Total          int                    `json:"total"`
	Enabled        int                    `json:"enabled"`
	Processed      int                    `json:"processed"`
	Alive          int                    `json:"alive"`
	Dead           int                    `json:"dead"`
	Unknown        int                    `json:"unknown"`
	TimeoutMS      int                    `json:"timeout_ms"`
	Concurrency    int                    `json:"concurrency"`
	HealthcheckURL string                 `json:"healthcheck_url"`
	StartedAt      string                 `json:"started_at"`
	UpdatedAt      string                 `json:"updated_at"`
	FinishedAt     string                 `json:"finished_at,omitempty"`
	Error          string                 `json:"error,omitempty"`
	Data           *utils.ProxyPoolConfig `json:"data,omitempty"`
	Summary        proxyPoolSummary       `json:"summary"`
	ProcessedIDs   map[string]bool        `json:"processed_ids,omitempty"`

	lastPersistedProcessed int
}

const (
	proxyPoolFOFASocks5NoAuthQuery   = `protocol=="socks5" && country="CN" && banner="Method:No Authentication"`
	proxyPoolQuakeSocks5NoAuthQuery  = `service:socks5 AND country: "CN" AND response:"No authentication"`
	proxyPoolHunterSocks5NoAuthQuery = `protocol="socks5" && country="CN" && banner="No authentication"`
)

const (
	proxyPoolTestTaskConfigKey      = "proxy_pool_test_task"
	proxyPoolTestPersistEveryResult = 10
)

func (h *ProxyPoolHandler) GetConfig(c *gin.Context) {
	h.ensureProxyPoolTestTaskRecovered()

	cfg, err := h.loadProxyPoolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "读取代理池配置失败", "error": err.Error()})
		return
	}
	payload := gin.H{"success": true, "data": cfg, "summary": summarizeProxyPool(cfg)}
	if task := h.activeProxyPoolTestTaskSnapshot(); task != nil {
		payload["test_task"] = task
	}
	c.JSON(http.StatusOK, payload)
}

func (h *ProxyPoolHandler) GetGatewayInfo(c *gin.Context) {
	cfg := proxygateway.ConfigFromEnv()
	publicHost := strings.TrimSpace(os.Getenv("YOKAN_PROXY_GATEWAY_PUBLIC_HOST"))
	if publicHost == "" {
		publicHost = requestHostWithoutPort(c.Request.Host)
	}
	if publicHost == "" {
		publicHost = "127.0.0.1"
	}
	socksPort := listenerPort(cfg.SOCKSAddr, "10808")
	httpPort := listenerPort(cfg.HTTPAddr, "18080")
	healthPort := listenerPort(cfg.HealthAddr, "18081")
	socksURL := fmt.Sprintf("socks5h://%s", net.JoinHostPort(publicHost, socksPort))
	httpURL := fmt.Sprintf("http://%s", net.JoinHostPort(publicHost, httpPort))
	noProxy := "127.0.0.1,localhost,::1,yokan-backend,yokan-worker,postgres,redis,host.docker.internal"
	upstreams, _, upstreamErr := utils.ResolveManagedProxyCandidateURLs(utils.LoadProxyConfig(), utils.ProxyClassTargetProbe)
	payload := gin.H{
		"success": true,
		"data": gin.H{
			"enabled":        cfg.Enabled,
			"socks_addr":     cfg.SOCKSAddr,
			"http_addr":      cfg.HTTPAddr,
			"health_addr":    cfg.HealthAddr,
			"socks_url":      socksURL,
			"http_url":       httpURL,
			"health_url":     fmt.Sprintf("http://%s/healthz", net.JoinHostPort(publicHost, healthPort)),
			"no_proxy":       noProxy,
			"upstream_count": len(upstreams),
			"fail_closed":    true,
			"commands": []string{
				"export ALL_PROXY=" + socksURL,
				"export HTTP_PROXY=" + httpURL,
				"export HTTPS_PROXY=" + httpURL,
				"export NO_PROXY=" + noProxy,
			},
		},
	}
	if upstreamErr != nil {
		payload["warning"] = upstreamErr.Error()
	}
	c.JSON(http.StatusOK, payload)
}

func (h *ProxyPoolHandler) SaveConfig(c *gin.Context) {
	var cfg utils.ProxyPoolConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "代理池配置格式错误", "error": err.Error()})
		return
	}
	normalized := utils.NormalizeProxyPoolConfig(&cfg)
	if err := h.saveProxyPoolConfig(normalized); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "保存代理池配置失败", "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "代理池配置已保存", "data": normalized, "summary": summarizeProxyPool(normalized)})
}

func requestHostWithoutPort(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.Count(hostport, ":") == 0 {
		return hostport
	}
	return strings.Trim(hostport, "[]")
}

func listenerPort(addr, fallback string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fallback
	}
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
		return port
	}
	if idx := strings.LastIndex(addr, ":"); idx >= 0 && idx+1 < len(addr) {
		return addr[idx+1:]
	}
	return fallback
}

func (h *ProxyPoolHandler) AddProxies(c *gin.Context) {
	var req struct {
		URL      string   `json:"url"`
		ProxyURL string   `json:"proxy_url"`
		Proxies  []string `json:"proxies"`
		Source   string   `json:"source"`
		Note     string   `json:"note"`
		Enabled  *bool    `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请求格式错误", "error": err.Error()})
		return
	}

	values := append([]string{}, req.Proxies...)
	if strings.TrimSpace(req.URL) != "" {
		values = append(values, req.URL)
	}
	if strings.TrimSpace(req.ProxyURL) != "" {
		values = append(values, req.ProxyURL)
	}
	values = splitProxyLines(values)
	if len(values) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请提供代理地址"})
		return
	}

	cfg, err := h.loadProxyPoolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "读取代理池配置失败", "error": err.Error()})
		return
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "manual"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	existing := proxyURLSet(cfg.Proxies)
	added := 0
	invalid := make([]string, 0)
	skipped := 0
	for _, value := range values {
		normalized, err := normalizeProxyForPool(value)
		if err != nil {
			invalid = append(invalid, value)
			continue
		}
		if existing[normalized] {
			skipped++
			continue
		}
		cfg.Proxies = append(cfg.Proxies, utils.ProxyPoolProxy{
			ID:      stableProxyID(normalized),
			URL:     normalized,
			Source:  source,
			Note:    strings.TrimSpace(req.Note),
			Enabled: enabled,
			Status:  "unknown",
		})
		existing[normalized] = true
		added++
	}
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)
	cfg = utils.NormalizeProxyPoolConfig(cfg)
	if err := h.saveProxyPoolConfig(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "保存代理池失败", "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("新增 %d 个代理，跳过 %d 个重复，%d 个格式无效", added, skipped, len(invalid)),
		"data":    cfg,
		"summary": summarizeProxyPool(cfg),
		"stats":   gin.H{"added": added, "skipped": skipped, "invalid": invalid},
	})
}

func (h *ProxyPoolHandler) UpdateProxy(c *gin.Context) {
	id := c.Param("id")
	var patch map[string]interface{}
	if err := c.ShouldBindJSON(&patch); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请求格式错误", "error": err.Error()})
		return
	}
	cfg, err := h.loadProxyPoolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "读取代理池配置失败", "error": err.Error()})
		return
	}
	updated := false
	for i := range cfg.Proxies {
		if cfg.Proxies[i].ID != id {
			continue
		}
		if raw, ok := patch["url"].(string); ok {
			normalized, err := normalizeProxyForPool(raw)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": err.Error()})
				return
			}
			cfg.Proxies[i].URL = normalized
			cfg.Proxies[i].ID = stableProxyID(normalized)
		}
		if raw, ok := patch["enabled"].(bool); ok {
			cfg.Proxies[i].Enabled = raw
		}
		if raw, ok := patch["source"].(string); ok {
			cfg.Proxies[i].Source = strings.TrimSpace(raw)
		}
		if raw, ok := patch["note"].(string); ok {
			cfg.Proxies[i].Note = strings.TrimSpace(raw)
		}
		updated = true
		break
	}
	if !updated {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "代理不存在"})
		return
	}
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)
	cfg = utils.NormalizeProxyPoolConfig(cfg)
	if err := h.saveProxyPoolConfig(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "保存代理池失败", "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "代理已更新", "data": cfg, "summary": summarizeProxyPool(cfg)})
}

func (h *ProxyPoolHandler) DeleteProxy(c *gin.Context) {
	id := c.Param("id")
	cfg, err := h.loadProxyPoolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "读取代理池配置失败", "error": err.Error()})
		return
	}
	next := make([]utils.ProxyPoolProxy, 0, len(cfg.Proxies))
	deleted := false
	for _, item := range cfg.Proxies {
		if item.ID == id {
			deleted = true
			continue
		}
		next = append(next, item)
	}
	if !deleted {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "代理不存在"})
		return
	}
	cfg.Proxies = next
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := h.saveProxyPoolConfig(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "保存代理池失败", "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "代理已删除", "data": cfg, "summary": summarizeProxyPool(cfg)})
}

func (h *ProxyPoolHandler) TestProxy(c *gin.Context) {
	var req struct {
		ProxyURL       string `json:"proxy_url"`
		HealthcheckURL string `json:"healthcheck_url"`
		TimeoutMS      int    `json:"timeout_ms"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请求格式错误", "error": err.Error()})
		return
	}
	normalized, err := normalizeProxyForPool(req.ProxyURL)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": err.Error()})
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	result := utils.TestProxyDetailed(normalized, req.HealthcheckURL, timeout)
	c.JSON(http.StatusOK, gin.H{"success": result.Success, "data": result, "message": proxyTestMessage(result)})
}

func (h *ProxyPoolHandler) TestAll(c *gin.Context) {
	h.ensureProxyPoolTestTaskRecovered()

	cfg, err := h.loadProxyPoolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "读取代理池配置失败", "error": err.Error()})
		return
	}
	if task := h.activeProxyPoolTestTaskSnapshot(); task != nil {
		c.JSON(http.StatusAccepted, gin.H{
			"success": true,
			"message": "已有代理批量检测正在运行",
			"task_id": task.TaskID,
			"task":    task,
			"data":    task.Data,
			"summary": task.Summary,
		})
		return
	}

	task := h.startProxyPoolTestTask(cfg)
	status := http.StatusAccepted
	if task.Status != "running" {
		status = http.StatusOK
	}
	c.JSON(status, gin.H{
		"success": true,
		"message": task.Message,
		"task_id": task.TaskID,
		"task":    task,
		"data":    task.Data,
		"summary": task.Summary,
	})
}

func (h *ProxyPoolHandler) GetTestProgress(c *gin.Context) {
	h.ensureProxyPoolTestTaskRecovered()

	taskID := strings.TrimSpace(c.Query("task_id"))
	task := h.proxyPoolTestTaskSnapshot(taskID)
	if task == nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "未找到代理批量检测任务"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"task_id": task.TaskID,
		"task":    task,
		"data":    task.Data,
		"summary": task.Summary,
	})
}

func (h *ProxyPoolHandler) FetchProxies(c *gin.Context) {
	var req struct {
		Sources   []string `json:"sources"`
		Limit     int      `json:"limit"`
		TestAlive bool     `json:"test_alive"`
	}
	_ = c.ShouldBindJSON(&req)
	if len(req.Sources) == 0 {
		req.Sources = []string{"free"}
	}
	if req.Limit <= 0 || req.Limit > 500 {
		req.Limit = 100
	}

	cfg, err := h.loadProxyPoolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "读取代理池配置失败", "error": err.Error()})
		return
	}
	globalConfig, _ := h.loadGlobalConfig()
	fetched, sourceStats := fetchProxyCandidates(req.Sources, req.Limit, globalConfig)
	existing := proxyURLSet(cfg.Proxies)
	added := 0
	perSource := map[string]int{}
	for _, item := range fetched {
		normalized, err := normalizeProxyForPool(item.URL)
		if err != nil || existing[normalized] {
			continue
		}
		item.URL = normalized
		item.ID = stableProxyID(normalized)
		item.Enabled = true
		item.Status = "unknown"
		cfg.Proxies = append(cfg.Proxies, item)
		existing[normalized] = true
		added++
		perSource[item.Source]++
		if added >= req.Limit {
			break
		}
	}
	if req.TestAlive && added > 0 {
		testProxyPool(cfg)
	}
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)
	cfg = utils.NormalizeProxyPoolConfig(cfg)
	if err := h.saveProxyPoolConfig(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "保存代理池失败", "error": err.Error()})
		return
	}
	message := fmt.Sprintf("拉取完成，新增 %d 个代理", added)
	if hint := proxyFetchHint(sourceStats, added); hint != "" {
		message = message + "；" + hint
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": message,
		"data":    cfg,
		"summary": summarizeProxyPool(cfg),
		"stats":   gin.H{"added": added, "sources": perSource, "source_stats": sourceStats},
	})
}

// proxyFetchHint 根据逐源状态给出一句可操作的提示。
// 拉取失败此前只表现为「新增 0 个代理」，用户无法区分是源站不可达、缺少 API Key
// 还是拉到的条目重复，这里把最常见的原因直接写进返回消息。
func proxyFetchHint(stats []proxySourceStat, added int) string {
	if added > 0 || len(stats) == 0 {
		return ""
	}
	var okCount, failedCount int
	skipped := map[string]bool{}
	for _, stat := range stats {
		switch stat.Status {
		case "ok":
			okCount++
		case "failed":
			failedCount++
		case "skipped":
			skipped[stat.Source] = true
		}
	}
	skippedNames := make([]string, 0, len(skipped))
	for name := range skipped {
		skippedNames = append(skippedNames, name)
	}
	sort.Strings(skippedNames)

	switch {
	case okCount == 0 && failedCount == len(stats):
		return "所有来源均请求失败，请检查网络连通性；若代理池已开启，请先关闭全局开关再拉取"
	case okCount == 0 && len(skippedNames) > 0:
		return "来源被跳过（" + strings.Join(skippedNames, "、") + "），请先在全局配置中补齐对应的 API Key"
	case okCount == 0:
		return "来源均未返回可解析的代理条目"
	default:
		return "拉到的代理均已存在于池中"
	}
}

func (h *ProxyPoolHandler) loadGlobalConfig() (map[string]interface{}, error) {
	data, err := os.ReadFile(h.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]interface{}{}, nil
		}
		return nil, err
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (h *ProxyPoolHandler) loadProxyPoolConfig() (*utils.ProxyPoolConfig, error) {
	globalConfig, err := h.loadGlobalConfig()
	if err != nil {
		return nil, err
	}
	if raw, ok := globalConfig["proxy_pool"]; ok {
		data, _ := json.Marshal(raw)
		var cfg utils.ProxyPoolConfig
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
		return utils.NormalizeProxyPoolConfig(&cfg), nil
	}
	return utils.DefaultProxyPoolConfig(), nil
}

func (h *ProxyPoolHandler) saveProxyPoolConfig(pool *utils.ProxyPoolConfig) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(h.ConfigPath), 0755); err != nil {
		return err
	}
	globalConfig, err := h.loadGlobalConfig()
	if err != nil {
		globalConfig = map[string]interface{}{}
	}
	globalConfig["proxy_pool"] = utils.NormalizeProxyPoolConfig(pool)
	data, err := json.MarshalIndent(globalConfig, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(h.ConfigPath, data, 0644); err != nil {
		return err
	}
	utils.ResetProxyCache()
	return nil
}

func (h *ProxyPoolHandler) loadProxyPoolTestTask() (*proxyPoolTestTask, error) {
	globalConfig, err := h.loadGlobalConfig()
	if err != nil {
		return nil, err
	}
	raw, ok := globalConfig[proxyPoolTestTaskConfigKey]
	if !ok {
		return nil, nil
	}
	data, _ := json.Marshal(raw)
	var task proxyPoolTestTask
	if err := json.Unmarshal(data, &task); err != nil {
		return nil, err
	}
	if strings.TrimSpace(task.TaskID) == "" {
		return nil, nil
	}
	task.Data = utils.NormalizeProxyPoolConfig(task.Data)
	task.Summary = summarizeProxyPool(task.Data)
	if task.ProcessedIDs == nil {
		task.ProcessedIDs = map[string]bool{}
	}
	task.lastPersistedProcessed = task.Processed
	if task.Concurrency <= 0 {
		task.Concurrency = proxyPoolTestConcurrency
	}
	return &task, nil
}

func (h *ProxyPoolHandler) saveProxyPoolTestTask(task *proxyPoolTestTask) error {
	if task == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(h.ConfigPath), 0755); err != nil {
		return err
	}
	globalConfig, err := h.loadGlobalConfig()
	if err != nil {
		globalConfig = map[string]interface{}{}
	}
	globalConfig[proxyPoolTestTaskConfigKey] = cloneProxyPoolTestTaskForStorage(task)
	data, err := json.MarshalIndent(globalConfig, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(h.ConfigPath, data, 0644)
}

func (h *ProxyPoolHandler) ensureProxyPoolTestTaskRecovered() {
	h.recoverOnce.Do(func() {
		h.recoverProxyPoolTestTask()
	})
}

func (h *ProxyPoolHandler) recoverProxyPoolTestTask() {
	task, err := h.loadProxyPoolTestTask()
	if err != nil || task == nil {
		return
	}
	if task.Status == "running" {
		task.Message = fmt.Sprintf("代理批量检测已恢复（%d/%d）", task.Processed, task.Enabled)
		task.UpdatedAt = time.Now().Format(time.RFC3339)
	}

	h.taskMu.Lock()
	if h.testTasks == nil {
		h.testTasks = map[string]*proxyPoolTestTask{}
	}
	h.testTasks[task.TaskID] = task
	h.latestTestTaskID = task.TaskID
	if task.Status == "running" {
		h.activeTestTaskID = task.TaskID
	}
	h.taskMu.Unlock()

	if task.Status == "running" {
		_ = h.saveProxyPoolTestTask(task)
		go h.runProxyPoolTestTask(task.TaskID)
	}
}

func (h *ProxyPoolHandler) startProxyPoolTestTask(cfg *utils.ProxyPoolConfig) *proxyPoolTestTask {
	taskCfg := cloneProxyPoolConfig(utils.NormalizeProxyPoolConfig(cfg))
	now := time.Now().Format(time.RFC3339)
	summary := summarizeProxyPool(taskCfg)
	task := &proxyPoolTestTask{
		TaskID:         fmt.Sprintf("proxy-test-%d", time.Now().UnixNano()),
		Status:         "running",
		Message:        "代理批量检测运行中",
		Total:          summary.Total,
		Enabled:        summary.Enabled,
		Alive:          summary.Alive,
		Dead:           summary.Dead,
		Unknown:        summary.Unknown,
		TimeoutMS:      taskCfg.TimeoutMS,
		Concurrency:    proxyPoolTestConcurrency,
		HealthcheckURL: taskCfg.HealthcheckURL,
		StartedAt:      now,
		UpdatedAt:      now,
		Data:           taskCfg,
		Summary:        summary,
		ProcessedIDs:   map[string]bool{},
	}
	if task.Enabled == 0 {
		task.Status = "completed"
		task.Message = "没有启用代理需要检测"
		task.FinishedAt = now
	}

	h.taskMu.Lock()
	if h.testTasks == nil {
		h.testTasks = map[string]*proxyPoolTestTask{}
	}
	h.testTasks[task.TaskID] = task
	h.latestTestTaskID = task.TaskID
	if task.Status == "running" {
		h.activeTestTaskID = task.TaskID
	}
	h.trimProxyPoolTestTasksLocked(20)
	snapshot := cloneProxyPoolTestTask(task)
	persisted := cloneProxyPoolTestTaskForStorage(task)
	h.taskMu.Unlock()

	_ = h.saveProxyPoolTestTask(persisted)
	if task.Status == "running" {
		go h.runProxyPoolTestTask(task.TaskID)
	}
	return snapshot
}

const proxyPoolTestConcurrency = 16

func (h *ProxyPoolHandler) runProxyPoolTestTask(taskID string) {
	h.taskMu.RLock()
	task := h.testTasks[taskID]
	if task == nil || task.Data == nil {
		h.taskMu.RUnlock()
		return
	}
	cfg := cloneProxyPoolConfig(task.Data)
	timeout := time.Duration(task.TimeoutMS) * time.Millisecond
	testURL := task.HealthcheckURL
	enabled := task.Enabled
	processedIDs := make(map[string]bool, len(task.ProcessedIDs))
	for id, ok := range task.ProcessedIDs {
		processedIDs[id] = ok
	}
	h.taskMu.RUnlock()

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	type proxyTestJob struct {
		index int
		url   string
	}
	jobs := make(chan proxyTestJob)
	var wg sync.WaitGroup
	workerCount := proxyPoolTestConcurrency
	if enabled > 0 && enabled < workerCount {
		workerCount = enabled
	}
	for worker := 0; worker < workerCount; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				result := utils.TestProxyDetailed(job.url, testURL, timeout)
				h.recordProxyPoolTestResult(taskID, job.index, result)
			}
		}()
	}
	for i := range cfg.Proxies {
		if !cfg.Proxies[i].Enabled {
			continue
		}
		if processedIDs[cfg.Proxies[i].ID] {
			continue
		}
		jobs <- proxyTestJob{index: i, url: cfg.Proxies[i].URL}
	}
	close(jobs)
	wg.Wait()
	h.finishProxyPoolTestTask(taskID)
}

func (h *ProxyPoolHandler) recordProxyPoolTestResult(taskID string, index int, result utils.ProxyTestResult) {
	h.taskMu.Lock()

	task := h.testTasks[taskID]
	if task == nil || task.Data == nil || index < 0 || index >= len(task.Data.Proxies) {
		h.taskMu.Unlock()
		return
	}
	item := &task.Data.Proxies[index]
	oldStatus := item.Status
	applyProxyPoolTestResult(item, result)
	adjustProxyPoolTaskStatusCount(task, oldStatus, item.Status)
	task.Processed++
	if task.ProcessedIDs == nil {
		task.ProcessedIDs = map[string]bool{}
	}
	if item.ID != "" {
		task.ProcessedIDs[item.ID] = true
	}
	task.UpdatedAt = time.Now().Format(time.RFC3339)
	task.Summary = summarizeProxyPool(task.Data)
	task.Message = fmt.Sprintf("代理批量检测运行中（%d/%d）", task.Processed, task.Enabled)
	var persisted *proxyPoolTestTask
	if task.Processed-task.lastPersistedProcessed >= proxyPoolTestPersistEveryResult || task.Processed >= task.Enabled {
		task.lastPersistedProcessed = task.Processed
		persisted = cloneProxyPoolTestTaskForStorage(task)
	}
	h.taskMu.Unlock()

	if persisted != nil {
		_ = h.saveProxyPoolTestTask(persisted)
	}
}

func (h *ProxyPoolHandler) finishProxyPoolTestTask(taskID string) {
	h.taskMu.RLock()
	task := h.testTasks[taskID]
	if task == nil || task.Data == nil {
		h.taskMu.RUnlock()
		return
	}
	results := cloneProxyPoolConfig(task.Data)
	processedIDs := make(map[string]bool, len(task.ProcessedIDs))
	for id, ok := range task.ProcessedIDs {
		processedIDs[id] = ok
	}
	h.taskMu.RUnlock()

	merged, err := h.mergeProxyPoolTestResults(results, processedIDs)
	now := time.Now().Format(time.RFC3339)

	h.taskMu.Lock()

	task = h.testTasks[taskID]
	if task == nil {
		h.taskMu.Unlock()
		return
	}
	task.UpdatedAt = now
	task.FinishedAt = now
	if err != nil {
		task.Status = "failed"
		task.Message = "代理测活完成，但保存结果失败"
		task.Error = err.Error()
	} else {
		task.Status = "completed"
		task.Message = "代理测活完成"
		task.Data = merged
		task.Summary = summarizeProxyPool(merged)
		task.Total = task.Summary.Total
		task.Enabled = task.Summary.Enabled
		task.Alive = task.Summary.Alive
		task.Dead = task.Summary.Dead
		task.Unknown = task.Summary.Unknown
	}
	if h.activeTestTaskID == taskID {
		h.activeTestTaskID = ""
	}
	h.latestTestTaskID = taskID
	task.lastPersistedProcessed = task.Processed
	persisted := cloneProxyPoolTestTaskForStorage(task)
	h.taskMu.Unlock()

	_ = h.saveProxyPoolTestTask(persisted)
}

func (h *ProxyPoolHandler) mergeProxyPoolTestResults(results *utils.ProxyPoolConfig, processedIDs map[string]bool) (*utils.ProxyPoolConfig, error) {
	latest, err := h.loadProxyPoolConfig()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]utils.ProxyPoolProxy, len(results.Proxies))
	byURL := make(map[string]utils.ProxyPoolProxy, len(results.Proxies))
	for _, item := range results.Proxies {
		if !processedIDs[item.ID] {
			continue
		}
		byID[item.ID] = item
		if normalized, err := normalizeProxyForPool(item.URL); err == nil {
			byURL[normalized] = item
		}
	}
	for i := range latest.Proxies {
		result, ok := byID[latest.Proxies[i].ID]
		if !ok {
			if normalized, err := normalizeProxyForPool(latest.Proxies[i].URL); err == nil {
				result, ok = byURL[normalized]
			}
		}
		if !ok {
			continue
		}
		latest.Proxies[i].Status = result.Status
		latest.Proxies[i].LatencyMS = result.LatencyMS
		latest.Proxies[i].LastCheckedAt = result.LastCheckedAt
		latest.Proxies[i].LastError = result.LastError
		latest.Proxies[i].LastEgressIP = result.LastEgressIP
		latest.Proxies[i].LastDirectIP = result.LastDirectIP
		latest.Proxies[i].FailCount = result.FailCount
		latest.Proxies[i].SuccessCount = result.SuccessCount
	}
	latest.UpdatedAt = time.Now().Format(time.RFC3339)
	latest = utils.NormalizeProxyPoolConfig(latest)
	if err := h.saveProxyPoolConfig(latest); err != nil {
		return nil, err
	}
	return latest, nil
}

func (h *ProxyPoolHandler) activeProxyPoolTestTaskSnapshot() *proxyPoolTestTask {
	h.taskMu.RLock()
	defer h.taskMu.RUnlock()
	task := h.testTasks[h.activeTestTaskID]
	if task == nil || task.Status != "running" {
		return nil
	}
	return cloneProxyPoolTestTask(task)
}

func (h *ProxyPoolHandler) latestProxyPoolTestTaskSnapshot() *proxyPoolTestTask {
	return h.proxyPoolTestTaskSnapshot("")
}

func (h *ProxyPoolHandler) proxyPoolTestTaskSnapshot(taskID string) *proxyPoolTestTask {
	h.taskMu.RLock()
	defer h.taskMu.RUnlock()
	if strings.TrimSpace(taskID) == "" {
		if h.activeTestTaskID != "" {
			taskID = h.activeTestTaskID
		} else {
			taskID = h.latestTestTaskID
		}
	}
	task := h.testTasks[taskID]
	if task == nil {
		return nil
	}
	return cloneProxyPoolTestTask(task)
}

func (h *ProxyPoolHandler) trimProxyPoolTestTasksLocked(maxTasks int) {
	if maxTasks <= 0 || len(h.testTasks) <= maxTasks {
		return
	}
	type taskAge struct {
		id        string
		updatedAt string
	}
	items := make([]taskAge, 0, len(h.testTasks))
	for id, task := range h.testTasks {
		if id == h.activeTestTaskID || id == h.latestTestTaskID {
			continue
		}
		items = append(items, taskAge{id: id, updatedAt: task.UpdatedAt})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].updatedAt < items[j].updatedAt })
	for len(h.testTasks) > maxTasks && len(items) > 0 {
		delete(h.testTasks, items[0].id)
		items = items[1:]
	}
}

func applyProxyPoolTestResult(item *utils.ProxyPoolProxy, result utils.ProxyTestResult) {
	item.LastCheckedAt = result.CheckedAt
	item.LatencyMS = result.LatencyMS
	item.LastError = result.Error
	item.LastEgressIP = result.ObservedIP
	item.LastDirectIP = result.DirectIP
	if result.Success {
		item.Status = "alive"
		item.SuccessCount++
		return
	}
	item.Status = "dead"
	item.FailCount++
}

func adjustProxyPoolTaskStatusCount(task *proxyPoolTestTask, oldStatus, newStatus string) {
	switch strings.ToLower(oldStatus) {
	case "alive":
		if task.Alive > 0 {
			task.Alive--
		}
	case "dead":
		if task.Dead > 0 {
			task.Dead--
		}
	default:
		if task.Unknown > 0 {
			task.Unknown--
		}
	}
	switch strings.ToLower(newStatus) {
	case "alive":
		task.Alive++
	case "dead":
		task.Dead++
	default:
		task.Unknown++
	}
}

func cloneProxyPoolTestTask(task *proxyPoolTestTask) *proxyPoolTestTask {
	if task == nil {
		return nil
	}
	next := *task
	next.Data = cloneProxyPoolConfig(task.Data)
	next.ProcessedIDs = nil
	next.lastPersistedProcessed = 0
	return &next
}

func cloneProxyPoolTestTaskForStorage(task *proxyPoolTestTask) *proxyPoolTestTask {
	if task == nil {
		return nil
	}
	next := *task
	next.Data = cloneProxyPoolConfig(task.Data)
	if task.ProcessedIDs != nil {
		next.ProcessedIDs = make(map[string]bool, len(task.ProcessedIDs))
		for id, ok := range task.ProcessedIDs {
			next.ProcessedIDs[id] = ok
		}
	}
	next.lastPersistedProcessed = 0
	return &next
}

func cloneProxyPoolConfig(cfg *utils.ProxyPoolConfig) *utils.ProxyPoolConfig {
	if cfg == nil {
		return nil
	}
	next := *cfg
	if cfg.ApplyTo != nil {
		next.ApplyTo = make(map[string]bool, len(cfg.ApplyTo))
		for key, value := range cfg.ApplyTo {
			next.ApplyTo[key] = value
		}
	}
	if cfg.Proxies != nil {
		next.Proxies = append([]utils.ProxyPoolProxy(nil), cfg.Proxies...)
	}
	return &next
}

func summarizeProxyPool(cfg *utils.ProxyPoolConfig) proxyPoolSummary {
	summary := proxyPoolSummary{}
	if cfg == nil {
		return summary
	}
	for _, item := range cfg.Proxies {
		summary.Total++
		if item.Enabled {
			summary.Enabled++
		}
		switch strings.ToLower(item.Status) {
		case "alive":
			summary.Alive++
		case "dead":
			summary.Dead++
		default:
			summary.Unknown++
		}
	}
	if cfg.Enabled {
		summary.CurrentHint = fmt.Sprintf("%s / %ds", cfg.Strategy, cfg.RotationIntervalSeconds)
	}
	return summary
}

func splitProxyLines(values []string) []string {
	var out []string
	for _, value := range values {
		scanner := bufio.NewScanner(strings.NewReader(value))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, part := range strings.FieldsFunc(line, func(r rune) bool {
				return r == ',' || r == '，' || r == ';' || r == '；'
			}) {
				if p := strings.TrimSpace(part); p != "" {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func normalizeProxyForPool(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("代理地址不能为空")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	return utils.NormalizeProxyURL(raw)
}

func proxyURLSet(items []utils.ProxyPoolProxy) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, item := range items {
		normalized, err := normalizeProxyForPool(item.URL)
		if err == nil && normalized != "" {
			set[normalized] = true
		}
	}
	return set
}

func stableProxyID(proxyURL string) string {
	sum := sha1.Sum([]byte(proxyURL))
	return "px-" + hex.EncodeToString(sum[:8])
}

func proxyTestMessage(result utils.ProxyTestResult) string {
	if result.Success {
		if result.ObservedIP != "" {
			return fmt.Sprintf("代理可用，出口IP %s，延迟 %dms", result.ObservedIP, result.LatencyMS)
		}
		return fmt.Sprintf("代理可用，延迟 %dms", result.LatencyMS)
	}
	if result.Error != "" {
		return result.Error
	}
	return "代理不可用"
}

func testProxyPool(cfg *utils.ProxyPoolConfig) {
	if cfg == nil || len(cfg.Proxies) == 0 {
		return
	}
	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	testURL := cfg.HealthcheckURL
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range cfg.Proxies {
		if !cfg.Proxies[i].Enabled {
			continue
		}
		wg.Add(1)
		i := i
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			result := utils.TestProxyDetailed(cfg.Proxies[i].URL, testURL, timeout)
			applyProxyPoolTestResult(&cfg.Proxies[i], result)
		}()
	}
	wg.Wait()
}

type fetchedProxyCandidate struct {
	URL    string
	Source string
}

// proxySourceStat 记录单个代理来源的拉取结果。
// 此前失败是静默 continue，界面上只能看到「新增 0 个代理」，无从判断是源站不可达、
// 缺少 API Key，还是拉到的条目全部重复。这些状态会随响应透出到前端。
type proxySourceStat struct {
	Source  string `json:"source"`
	URL     string `json:"url,omitempty"`
	Status  string `json:"status"` // ok / empty / failed / skipped
	Count   int    `json:"count"`
	Message string `json:"message,omitempty"`
}

const (
	// 单个公开代理列表源的请求超时。
	publicProxySourceTimeout = 8 * time.Second
	// 整轮公开源拉取的总预算。9 个源若全部卡到超时，串行等待会超过前端请求超时，
	// 界面只会报错，看不到「哪些源失败」。
	publicProxyFetchBudget = 30 * time.Second
	// 公开源的并发度。并发后整轮耗时约等于最慢的单个源，预算才够用。
	publicProxyFetchConcurrency = 5
)

func fetchProxyCandidates(sources []string, limit int, globalConfig map[string]interface{}) ([]utils.ProxyPoolProxy, []proxySourceStat) {
	seen := map[string]bool{}
	var out []utils.ProxyPoolProxy
	var stats []proxySourceStat
	add := func(candidate utils.ProxyPoolProxy) {
		if len(out) >= limit {
			return
		}
		normalized, err := normalizeProxyForPool(candidate.URL)
		if err != nil || seen[normalized] {
			return
		}
		seen[normalized] = true
		candidate.URL = normalized
		candidate.Enabled = true
		candidate.Status = "unknown"
		candidate.Source = strings.TrimSpace(candidate.Source)
		if candidate.Source == "" {
			candidate.Source = "free"
		}
		out = append(out, candidate)
	}

	for _, source := range sources {
		source = strings.ToLower(strings.TrimSpace(source))
		switch source {
		case "", "free", "public":
			raw, sourceStats := fetchPublicProxyLists(limit - len(out))
			stats = append(stats, sourceStats...)
			for _, item := range raw {
				add(utils.ProxyPoolProxy{URL: item, Source: "free"})
			}
		case "fofa":
			candidates, stat := fetchFOFAProxyCandidates(globalConfig, limit-len(out))
			stats = append(stats, stat)
			for _, candidate := range candidates {
				add(candidate)
			}
		case "hunter":
			candidates, stat := fetchHunterProxyCandidates(globalConfig, limit-len(out))
			stats = append(stats, stat)
			for _, candidate := range candidates {
				add(candidate)
			}
		case "quake", "quark":
			candidates, stat := fetchQuakeProxyCandidates(globalConfig, limit-len(out))
			stats = append(stats, stat)
			for _, candidate := range candidates {
				add(candidate)
			}
		default:
			stats = append(stats, proxySourceStat{
				Source:  source,
				Status:  "skipped",
				Message: "未知的代理来源",
			})
		}
		if len(out) >= limit {
			break
		}
	}
	return out, stats
}

// publicProxySource 是一个公开代理列表源。
type publicProxySource struct {
	URL           string
	DefaultScheme string
}

// publicProxySources 是内置的公开代理列表源。
var publicProxySources = []publicProxySource{
	{URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", DefaultScheme: "http"},
	{URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt", DefaultScheme: "socks4"},
	{URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", DefaultScheme: "socks5"},
	{URL: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", DefaultScheme: "http"},
	{URL: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt", DefaultScheme: "socks4"},
	{URL: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", DefaultScheme: "socks5"},
	{URL: "https://www.proxy-list.download/api/v1/get?type=http", DefaultScheme: "http"},
	{URL: "https://www.proxy-list.download/api/v1/get?type=socks4", DefaultScheme: "socks4"},
	{URL: "https://www.proxy-list.download/api/v1/get?type=socks5", DefaultScheme: "socks5"},
}

func fetchPublicProxyLists(limit int) ([]string, []proxySourceStat) {
	if limit <= 0 {
		return nil, nil
	}
	sources := publicProxySources
	deadline := time.Now().Add(publicProxyFetchBudget)
	buckets := make([][]string, len(sources))
	stats := make([]proxySourceStat, len(sources))

	// 并发拉取。串行时 9 个源在单源 8s 超时下最坏要 72s，会直接吃光 30s 总预算，
	// 排在后面的源全被标记成 skipped（实测 5/9 被跳过，其中包含本来能用的源）。
	// 并发后整轮耗时约等于最慢的单个源。
	sem := make(chan struct{}, publicProxyFetchConcurrency)
	var wg sync.WaitGroup
	for i, source := range sources {
		stats[i] = proxySourceStat{Source: "free", URL: source.URL}
		wg.Add(1)
		go func(i int, source publicProxySource) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			remaining := time.Until(deadline)
			if remaining <= 0 {
				stats[i].Status = "skipped"
				stats[i].Message = "本轮拉取总预算已耗尽"
				return
			}
			perSource := publicProxySourceTimeout
			if perSource > remaining {
				perSource = remaining
			}

			body, err := httpGetBody(source.URL, perSource)
			if err != nil {
				stats[i].Status = "failed"
				stats[i].Message = err.Error()
				return
			}
			proxies := extractProxyURLsWithDefaultScheme(string(body), source.DefaultScheme)
			stats[i].Count = len(proxies)
			if len(proxies) == 0 {
				stats[i].Status = "empty"
				stats[i].Message = "响应中未解析出有效 ip:port"
				return
			}
			stats[i].Status = "ok"
			buckets[i] = proxies
		}(i, source)
	}
	wg.Wait()

	total := 0
	for _, bucket := range buckets {
		total += len(bucket)
	}
	return sampleProxies(mergeProxyBuckets(total, buckets), limit), stats
}

// sampleProxies 从全量候选中随机抽取 limit 条。
// extractProxyURLsWithDefaultScheme 会对结果排序，若直接按顺序截断，拿到的是字典序最小的
// 那一批（实测 limit=100 时清一色是 0.x / 1.x / 101.x 段）。相邻 IP 段往往同源同质、
// 可用率高度相关，取前缀等于把抽样偏差放大，会明显低估真实可用率。
func sampleProxies(all []string, limit int) []string {
	if limit <= 0 {
		return nil
	}
	if len(all) <= limit {
		return all
	}
	shuffled := make([]string, len(all))
	copy(shuffled, all)
	rand.Shuffle(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	})
	return shuffled[:limit]
}

func mergeProxyBuckets(limit int, buckets [][]string) []string {
	if limit <= 0 {
		return nil
	}
	out := make([]string, 0, limit)
	seen := map[string]bool{}
	for {
		progressed := false
		for i := range buckets {
			if len(buckets[i]) == 0 {
				continue
			}
			proxyLine := buckets[i][0]
			buckets[i] = buckets[i][1:]
			progressed = true
			if seen[proxyLine] {
				continue
			}
			seen[proxyLine] = true
			out = append(out, proxyLine)
			if len(out) >= limit {
				return out
			}
		}
		if !progressed {
			return out
		}
	}
}

func fetchFOFAProxyCandidates(globalConfig map[string]interface{}, limit int) ([]utils.ProxyPoolProxy, proxySourceStat) {
	stat := proxySourceStat{Source: "fofa"}
	if limit <= 0 {
		stat.Status = "skipped"
		stat.Message = "已达数量上限"
		return nil, stat
	}
	fofa := globalConfigSection(globalConfig, "fofa")
	email, _ := fofa["email"].(string)
	apiKey, _ := fofa["api_key"].(string)
	if strings.TrimSpace(email) == "" || strings.TrimSpace(apiKey) == "" {
		stat.Status = "skipped"
		stat.Message = "未配置 fofa 的 email / api_key"
		return nil, stat
	}
	results, _, err := search_engines.FofaSearch(search_engines.FofaParams{
		Query:      proxyPoolFOFASocks5NoAuthQuery,
		APIKey:     apiKey,
		APIEmail:   email,
		Size:       minProxyFetchInt(limit, 100),
		Page:       1,
		Fields:     "host,ip,port,protocol,country,city",
		FullSearch: true,
	})
	if err != nil {
		stat.Status = "failed"
		stat.Message = err.Error()
		return nil, stat
	}
	out := make([]utils.ProxyPoolProxy, 0, len(results))
	for _, item := range results {
		proxyURL := proxyURLFromParts(item.Protocol, item.Host, item.IP, item.Port, "socks5")
		if proxyURL == "" {
			continue
		}
		out = append(out, utils.ProxyPoolProxy{
			URL:     proxyURL,
			Source:  "fofa",
			Country: item.Country,
			City:    item.City,
		})
	}
	stat.Count = len(out)
	if len(out) == 0 {
		stat.Status = "empty"
		stat.Message = "查询成功但未返回可用条目"
	} else {
		stat.Status = "ok"
	}
	return out, stat
}

func fetchHunterProxyCandidates(globalConfig map[string]interface{}, limit int) ([]utils.ProxyPoolProxy, proxySourceStat) {
	stat := proxySourceStat{Source: "hunter"}
	if limit <= 0 {
		stat.Status = "skipped"
		stat.Message = "已达数量上限"
		return nil, stat
	}
	hunter := globalConfigSection(globalConfig, "hunter")
	apiKey, _ := hunter["api_key"].(string)
	if strings.TrimSpace(apiKey) == "" {
		stat.Status = "skipped"
		stat.Message = "未配置 hunter 的 api_key"
		return nil, stat
	}
	results, _, err := search_engines.HunterSearch(search_engines.HunterParams{
		Query:    proxyPoolHunterSocks5NoAuthQuery,
		APIKey:   apiKey,
		Page:     1,
		PageSize: minProxyFetchInt(limit, 100),
	})
	if err != nil {
		stat.Status = "failed"
		stat.Message = err.Error()
		return nil, stat
	}
	out := make([]utils.ProxyPoolProxy, 0, len(results))
	for _, item := range results {
		proxyURL := proxyURLFromParts(item.Protocol, item.URL, item.IP, item.Port, "socks5")
		if proxyURL == "" {
			continue
		}
		out = append(out, utils.ProxyPoolProxy{
			URL:     proxyURL,
			Source:  "hunter",
			Country: item.Country,
			Region:  item.Province,
			City:    item.City,
		})
	}
	stat.Count = len(out)
	if len(out) == 0 {
		stat.Status = "empty"
		stat.Message = "查询成功但未返回可用条目"
	} else {
		stat.Status = "ok"
	}
	return out, stat
}

func fetchQuakeProxyCandidates(globalConfig map[string]interface{}, limit int) ([]utils.ProxyPoolProxy, proxySourceStat) {
	stat := proxySourceStat{Source: "quake"}
	if limit <= 0 {
		stat.Status = "skipped"
		stat.Message = "已达数量上限"
		return nil, stat
	}
	quake := globalConfigSectionAny(globalConfig, "quark", "quake")
	apiKey, _ := quake["api_key"].(string)
	if strings.TrimSpace(apiKey) == "" {
		stat.Status = "skipped"
		stat.Message = "未配置 quake / quark 的 api_key"
		return nil, stat
	}
	results, _, err := search_engines.QuarkSearch(search_engines.QuarkParams{
		Query:  proxyPoolQuakeSocks5NoAuthQuery,
		APIKey: apiKey,
		Page:   1,
		Size:   minProxyFetchInt(limit, 100),
	})
	if err != nil {
		stat.Status = "failed"
		stat.Message = err.Error()
		return nil, stat
	}
	out := make([]utils.ProxyPoolProxy, 0, len(results))
	for _, item := range results {
		proxyURL := proxyURLFromParts(item.Protocol, item.Domain, item.IP, item.Port, "socks5")
		if proxyURL == "" {
			continue
		}
		out = append(out, utils.ProxyPoolProxy{
			URL:     proxyURL,
			Source:  "quake",
			Country: item.Country,
			Region:  item.Region,
			City:    item.City,
		})
	}
	stat.Count = len(out)
	if len(out) == 0 {
		stat.Status = "empty"
		stat.Message = "查询成功但未返回可用条目"
	} else {
		stat.Status = "ok"
	}
	return out, stat
}

func proxyURLFromParts(protocol, hostOrURL, ip string, port int, defaultScheme string) string {
	scheme := strings.ToLower(strings.TrimSpace(protocol))
	switch scheme {
	case "socks5", "socks5h", "socks4", "http", "https":
	default:
		scheme = strings.ToLower(strings.TrimSpace(defaultScheme))
	}
	if scheme == "" {
		scheme = "socks5"
	}

	target := strings.TrimSpace(hostOrURL)
	if target == "" {
		target = strings.TrimSpace(ip)
	}
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		return target
	}
	if strings.Contains(target, ":") {
		return scheme + "://" + target
	}
	if port > 0 {
		return fmt.Sprintf("%s://%s:%d", scheme, target, port)
	}
	return ""
}

func globalConfigSection(globalConfig map[string]interface{}, name string) map[string]interface{} {
	section := map[string]interface{}{}
	if root, ok := globalConfig[name].(map[string]interface{}); ok {
		for k, v := range root {
			section[k] = v
		}
	}
	if infoGathering, ok := globalConfig["info_gathering"].(map[string]interface{}); ok {
		if nested, ok := infoGathering[name].(map[string]interface{}); ok {
			for k, v := range nested {
				section[k] = v
			}
		}
	}
	return section
}

func globalConfigSectionAny(globalConfig map[string]interface{}, names ...string) map[string]interface{} {
	out := map[string]interface{}{}
	for _, name := range names {
		for k, v := range globalConfigSection(globalConfig, name) {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

// httpGetBody 拉取代理列表。
//
// 代理池自举要求「拿不到代理也必须能出网」：若这里依赖代理池且失败即终止，就会
// 形成「池里没有可用代理 → 拉取请求被拦 → 永远拿不到代理」的死锁。因此策略是
// 先尝试走代理池（池里有可用代理时优先复用、不暴露真实 IP），失败再回退显式直连。
func httpGetBody(rawURL string, timeout time.Duration) ([]byte, error) {
	// 关键：未配置代理时，托管客户端与直连是等价的（Proxy 为 nil）。
	// 这种情况下再跑一遍托管尝试纯属重复请求，会把一次 8s 超时放大成 16s
	// （实测 monosans 的 http.txt 正好耗了 16.002s，直接吃光整轮 30s 预算）。
	if !proxyWouldBeUsed(utils.ProxyClassThirdPartyAPI) {
		return httpGetBodyWithClient(utils.CreateDirectHTTPClient(timeout), rawURL, timeout)
	}

	client, managedErr := utils.CreateManagedHTTPClient(timeout, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if managedErr == nil {
		body, err := httpGetBodyWithClient(client, rawURL, timeout)
		if err == nil {
			return body, nil
		}
		managedErr = err
	}

	body, directErr := httpGetBodyWithClient(utils.CreateDirectHTTPClient(timeout), rawURL, timeout)
	if directErr != nil {
		if managedErr != nil {
			return nil, fmt.Errorf("代理请求失败(%v)，直连回退也失败(%w)", managedErr, directErr)
		}
		return nil, directErr
	}
	return body, nil
}

// proxyWouldBeUsed 预测指定 traffic class 是否真的会走代理。
// 判定参数与 CreateManagedHTTPClient 完全一致（cfg=nil 走全局配置、不启用环境变量回退），
// 否则预测结果会和实际建出来的客户端不一致。
// 返回 true 的两种情形都要按「先代理后直连」处理：
//  1. 确实选中了代理（代理可能是死的，需要回退）；
//  2. 池已启用但没有可用代理——此时 ResolveManagedProxyDecision 返回 error，
//     托管客户端会立刻失败，同样需要回退。
func proxyWouldBeUsed(class utils.ProxyTrafficClass) bool {
	decision, err := utils.ResolveManagedProxyDecision(utils.LoadProxyConfig(), class, false)
	if err != nil {
		return true
	}
	return decision.UseProxy
}

func httpGetBodyWithClient(client *http.Client, rawURL string, timeout time.Duration) ([]byte, error) {
	if client == nil {
		return nil, fmt.Errorf("HTTP客户端为空")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
}

var proxyExtractPattern = regexp.MustCompile(`(?i)(?:(?:https?|socks5h?|socks4)://)?(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}`)

func extractProxyURLs(text string) []string {
	return extractProxyURLsWithDefaultScheme(text, "http")
}

func extractProxyURLsWithDefaultScheme(text string, defaultScheme string) []string {
	defaultScheme = strings.ToLower(strings.TrimSpace(defaultScheme))
	switch defaultScheme {
	case "http", "https", "socks4", "socks5", "socks5h":
	default:
		defaultScheme = "http"
	}
	matches := proxyExtractPattern.FindAllString(text, -1)
	sort.Strings(matches)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, match := range matches {
		if !strings.Contains(match, "://") {
			match = defaultScheme + "://" + match
		}
		if seen[match] {
			continue
		}
		if !proxyAddressIsUsable(match) {
			continue
		}
		seen[match] = true
		out = append(out, match)
	}
	return out
}

// proxyAddressIsUsable 过滤掉永远不可能连通的地址。
// 公开列表里确实混着占位条目（实测 TheSpeedX 的 http.txt 第 2813 行就是 0.0.0.0:80），
// 而提取正则用的是 \d{1,3}，也会放过 999.999.999.999 这种非法 IP。
// 这类条目留着只会白占候选名额、还要在后续测活里各等一轮超时。
func proxyAddressIsUsable(proxyURL string) bool {
	host := proxyURL
	if idx := strings.Index(host, "://"); idx >= 0 {
		host = host[idx+3:]
	}
	hostPart, portPart, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portPart)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	ip := net.ParseIP(hostPart)
	if ip == nil || ip.To4() == nil {
		return false
	}
	v4 := ip.To4()
	// 0.0.0.0/8 是「本网络」，255.255.255.255 是广播地址，都不是可用代理。
	if v4[0] == 0 || (v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255) {
		return false
	}
	return true
}

func minProxyFetchInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
