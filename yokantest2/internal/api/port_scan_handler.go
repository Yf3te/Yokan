package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// PortScanHandler 端口扫描处理器（与工具管理共用核心逻辑）
type PortScanHandler struct {
	tasks      map[string]*PortScanTask
	tasksMutex sync.RWMutex
	TaskClient *taskqueue.TaskClient // 🔥 asynq 任务客户端
	DB         *gorm.DB              // 🔥 数据库（用于创建 AsyncTask 记录）
}

// PortScanTask 端口扫描任务
type PortScanTask struct {
	ID           string                 `json:"id"`
	Status       string                 `json:"status"` // pending, running, completed, stopped
	Progress     float64                `json:"progress"`
	Results      []PortScanResult       `json:"results"`
	Stats        map[string]interface{} `json:"stats"`
	StartTime    time.Time              `json:"start_time"`
	EndTime      *time.Time             `json:"end_time,omitempty"`
	Error        string                 `json:"error,omitempty"`
	TotalPorts   int                    `json:"total_ports"`
	ScannedPorts int                    `json:"scanned_ports"`
	mutex        sync.RWMutex
	cancel       context.CancelFunc
}

// NewPortScanHandler 创建端口扫描处理器
func NewPortScanHandler() *PortScanHandler {
	return &PortScanHandler{
		tasks: make(map[string]*PortScanTask),
	}
}

// PortScanRequest 端口扫描请求
type PortScanRequest struct {
	Targets     []string `json:"targets"`      // 目标列表（IP或域名）
	Ports       string   `json:"ports"`        // 端口范围或模式
	Threads     int      `json:"threads"`      // 并发数
	Timeout     int      `json:"timeout"`      // 超时时间(毫秒)
	ServiceScan bool     `json:"service_scan"` // 是否进行服务识别
	Fingerprint bool     `json:"fingerprint"`  // 是否进行指纹识别（Banner抓取）
	PreCheck    bool     `json:"pre_check"`    // 是否先测活再扫描
}

// PortScanResult 端口扫描结果
type PortScanResult struct {
	IP              string `json:"ip"`
	Port            int    `json:"port"`
	Status          string `json:"status"`
	Service         string `json:"service"`
	Version         string `json:"version,omitempty"`
	Banner          string `json:"banner,omitempty"`
	DetectionSource string `json:"detection_source,omitempty"`
	Protocol        string `json:"protocol"`
	Latency         int64  `json:"latency"`
}

// Scan 执行端口扫描（异步模式，通过 asynq + Redis 队列）
func (h *PortScanHandler) Scan(c *gin.Context) {
	var req PortScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}

	if len(req.Targets) == 0 {
		c.JSON(400, gin.H{"success": false, "message": "请提供扫描目标"})
		return
	}

	if req.Ports == "" {
		req.Ports = "top100"
	}

	asyncTaskID := uuid.New().String()

	if h.DB != nil {
		h.DB.Create(&models.AsyncTask{
			ID: asyncTaskID, Type: taskqueue.TypePortScanSync, Status: "pending",
		})
	}

	payload, _ := json.Marshal(taskqueue.PortScanSyncPayload{
		TaskID:      asyncTaskID,
		Targets:     req.Targets,
		Ports:       req.Ports,
		Threads:     req.Threads,
		Timeout:     req.Timeout,
		ServiceScan: req.ServiceScan,
		Fingerprint: req.Fingerprint,
		PreCheck:    req.PreCheck,
	})

	if h.TaskClient != nil {
		_, err := h.TaskClient.EnqueueTask(taskqueue.TypePortScanSync, payload,
			asynq.MaxRetry(0), asynq.Timeout(30*time.Minute), asynq.Queue("critical"),
		)
		if err != nil {
			c.JSON(500, gin.H{"success": false, "message": "任务入队失败", "error": err.Error()})
			return
		}
	}

	taskqueue.SetTaskStatus(asyncTaskID, taskqueue.TypePortScanSync, "pending", 0, "等待执行")

	c.JSON(200, gin.H{
		"success": true,
		"message": "端口扫描任务已提交",
		"task_id": asyncTaskID,
	})
}

// StartAsyncScan 启动异步端口扫描任务
func (h *PortScanHandler) StartAsyncScan(c *gin.Context) {
	var req PortScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}

	if len(req.Targets) == 0 {
		c.JSON(400, gin.H{"success": false, "message": "请提供扫描目标"})
		return
	}

	if req.Ports == "" {
		req.Ports = "top100"
	}

	portList := parsePortRange(req.Ports)
	if len(portList) == 0 {
		c.JSON(400, gin.H{"success": false, "message": "无效的端口配置"})
		return
	}

	// 创建任务
	taskID := uuid.New().String()
	ctx, cancel := context.WithCancel(context.Background())
	taskqueue.SetTaskStatus(taskID, "port_scan:local_async", "running", 0, "端口扫描初始化")
	taskqueue.AppendTaskEvent(taskID, "log", "info", "queue", fmt.Sprintf("端口扫描任务已创建：目标 %d 个，端口配置 %s", len(req.Targets), req.Ports), map[string]interface{}{
		"task_type": "port_scan:local_async",
		"targets":   len(req.Targets),
		"ports":     req.Ports,
	})

	task := &PortScanTask{
		ID:         taskID,
		Status:     "running",
		Progress:   0,
		Results:    []PortScanResult{},
		StartTime:  time.Now(),
		TotalPorts: len(portList) * len(req.Targets),
		cancel:     cancel,
	}

	h.tasksMutex.Lock()
	h.tasks[taskID] = task
	h.tasksMutex.Unlock()

	// 启动异步扫描
	go h.runAsyncScan(ctx, task, req, portList)

	c.JSON(200, gin.H{
		"success": true,
		"message": "扫描任务已启动",
		"task_id": taskID,
	})
}

// runAsyncScan 执行异步扫描
func (h *PortScanHandler) runAsyncScan(ctx context.Context, task *PortScanTask, req PortScanRequest, portList []int) {
	defer func() {
		if r := recover(); r != nil {
			task.mutex.Lock()
			task.Status = "failed"
			task.Error = fmt.Sprintf("扫描异常: %v", r)
			task.mutex.Unlock()
			taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "failed", task.Progress, task.Error)
			taskqueue.AppendTaskEvent(task.ID, "log", "error", "worker", task.Error, map[string]interface{}{"task_type": "port_scan:local_async"})
		}
	}()

	isFullScan := req.Ports == "all" || req.Ports == "1-65535" || len(portList) > 10000
	threads, timeout := h.getOptimalConfig(len(portList), req.Threads, req.Timeout, isFullScan)

	if threads > 500 {
		threads = 500
	}
	if timeout < 2000 {
		timeout = 2000
	}
	tcpDialer, proxyDecision, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      time.Duration(timeout) * time.Millisecond,
	})
	if err != nil {
		task.mutex.Lock()
		task.Status = "failed"
		task.Error = err.Error()
		task.mutex.Unlock()
		taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "failed", task.Progress, err.Error())
		taskqueue.AppendTaskEvent(task.ID, "log", "error", "proxy", err.Error(), map[string]interface{}{"task_type": "port_scan:local_async"})
		return
	}
	if proxyDecision.UseProxy {
		taskqueue.AppendTaskEvent(task.ID, "log", "info", "proxy", "端口扫描已切换为代理 TCP CONNECT 模式；跳过 ICMP/UDP 直连探测", map[string]interface{}{
			"task_type": "port_scan:local_async",
			"proxy":     utils.RedactProxyURL(proxyDecision.ProxyURL),
		})
	}

	if isFullScan {
		portList = sortPortsByPriority(portList)
	}

	// 先测活过滤
	var aliveTargets []string
	if req.PreCheck {
		taskqueue.AppendTaskEvent(task.ID, "log", "info", "precheck", "开始目标存活预检测", map[string]interface{}{"task_type": "port_scan:local_async", "targets": len(req.Targets)})
		aliveTargets = h.checkTargetsAlive(ctx, req.Targets, timeout, tcpDialer, proxyDecision.UseProxy)
		if ctx.Err() != nil {
			h.markPortScanStopped(task, "用户停止端口扫描")
			return
		}
		if len(aliveTargets) == 0 {
			task.mutex.Lock()
			task.Status = "completed"
			endTime := time.Now()
			task.EndTime = &endTime
			task.mutex.Unlock()
			taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "completed", 100, "目标预检测完成：未发现存活目标")
			taskqueue.AppendTaskEvent(task.ID, "log", "info", "completed", "端口扫描完成：未发现存活目标", map[string]interface{}{"task_type": "port_scan:local_async"})
			return
		}
	} else {
		aliveTargets = h.normalizeTargetsForScan(req.Targets, proxyDecision.UseProxy)
	}

	totalPorts := len(portList) * len(aliveTargets)
	scannedPorts := 0
	taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "running", 0, fmt.Sprintf("开始扫描 %d 个目标 / %d 个端口", len(aliveTargets), len(portList)))
	taskqueue.SetTaskMetrics(task.ID, map[string]interface{}{
		"status":        "running",
		"total_targets": len(aliveTargets),
		"total_ports":   totalPorts,
	})
	taskqueue.AppendTaskEvent(task.ID, "log", "info", "scan", fmt.Sprintf("端口扫描启动：目标 %d 个，总端口 %d", len(aliveTargets), totalPorts), map[string]interface{}{
		"task_type": "port_scan:local_async",
		"targets":   len(aliveTargets),
		"ports":     totalPorts,
	})

	// 🔥 实时扫描：每发现一个开放端口就立即添加到结果
	for _, target := range aliveTargets {
		select {
		case <-ctx.Done():
			h.markPortScanStopped(task, "用户停止端口扫描")
			return
		default:
		}

		ip := h.resolveTarget(target, proxyDecision.UseProxy)
		if ip == "" {
			scannedPorts += len(portList)
			taskqueue.AppendTaskEvent(task.ID, "log", "warn", "resolve", fmt.Sprintf("目标解析失败：%s", target), map[string]interface{}{"task_type": "port_scan:local_async", "target": target})
			continue
		}

		taskqueue.AppendTaskEvent(task.ID, "log", "info", "target", fmt.Sprintf("开始扫描目标：%s", ip), map[string]interface{}{"task_type": "port_scan:local_async", "target": ip})
		// 🔥 使用回调函数实时更新结果
		h.scanWithCallback(ctx, task, ip, portList, threads, timeout, &scannedPorts, totalPorts, tcpDialer)
		if ctx.Err() != nil {
			h.markPortScanStopped(task, "用户停止端口扫描")
			return
		}
	}

	if ctx.Err() != nil {
		h.markPortScanStopped(task, "用户停止端口扫描")
		return
	}

	// 扫描完成
	task.mutex.Lock()
	task.Status = "completed"
	endTime := time.Now()
	task.EndTime = &endTime
	task.Progress = 100
	task.Stats = h.generateStats(task.Results, req.Targets, len(portList), endTime.Sub(task.StartTime))
	task.mutex.Unlock()
	taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "completed", 100, fmt.Sprintf("端口扫描完成，发现 %d 个开放端口", len(task.Results)))
	taskqueue.SetTaskMetrics(task.ID, map[string]interface{}{
		"status":        "completed",
		"progress":      100,
		"total_results": len(task.Results),
		"duration_ms":   endTime.Sub(task.StartTime).Milliseconds(),
	})
	taskqueue.AppendTaskEvent(task.ID, "log", "info", "completed", fmt.Sprintf("端口扫描完成，发现 %d 个开放端口", len(task.Results)), map[string]interface{}{
		"task_type":     "port_scan:local_async",
		"total_results": len(task.Results),
		"duration_ms":   endTime.Sub(task.StartTime).Milliseconds(),
	})
}

// scanWithCallback 带回调的扫描，每发现一个端口立即更新
func (h *PortScanHandler) scanWithCallback(ctx context.Context, task *PortScanTask, ip string, ports []int, threads, timeout int, scannedPorts *int, totalPorts int, tcpDialer *utils.ManagedTCPDialer) {
	if threads <= 0 {
		threads = 1
	}
	if threads > len(ports) {
		threads = len(ports)
	}
	if threads <= 0 {
		return
	}

	portCh := make(chan int, threads)
	var wg sync.WaitGroup

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range portCh {
				select {
				case <-ctx.Done():
					return
				default:
				}

				// 使用带指纹识别的扫描（支持非标准端口服务识别）
				fp := scanPortWithFingerprintWithDialer(ctx, ip, p, time.Duration(timeout)*time.Millisecond, true, tcpDialer)
				if ctx.Err() != nil {
					return
				}

				task.mutex.Lock()
				(*scannedPorts)++
				task.ScannedPorts = *scannedPorts
				task.Progress = float64(*scannedPorts) / float64(totalPorts) * 100
				scannedNow := *scannedPorts
				progress := task.Progress
				openCount := len(task.Results)
				var result *PortScanResult
				if fp != nil {
					item := PortScanResult{
						IP:              fp.IP,
						Port:            fp.Port,
						Status:          fp.Status,
						Service:         fp.Service,
						Version:         fp.Version,
						Banner:          fp.Banner,
						DetectionSource: fp.DetectionSource,
						Protocol:        fp.Protocol,
						Latency:         fp.Latency,
					}
					task.Results = append(task.Results, item)
					openCount = len(task.Results)
					result = &item
				}
				task.mutex.Unlock()

				if scannedNow%100 == 0 || scannedNow == totalPorts {
					taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "running", progress, fmt.Sprintf("端口扫描进度 %d/%d", scannedNow, totalPorts))
					taskqueue.SetTaskMetrics(task.ID, map[string]interface{}{
						"status":        "running",
						"progress":      progress,
						"scanned_ports": scannedNow,
						"total_ports":   totalPorts,
						"open_ports":    openCount,
					})
					taskqueue.AppendTaskEvent(task.ID, "heartbeat", "debug", "scan", fmt.Sprintf("端口扫描进度 %d/%d，开放 %d", scannedNow, totalPorts, openCount), map[string]interface{}{
						"task_type":     "port_scan:local_async",
						"scanned_ports": scannedNow,
						"total_ports":   totalPorts,
						"open_ports":    openCount,
					})
				}

				if result != nil {
					fmt.Printf("✅ 发现开放端口: %s:%d (%s)\n", ip, p, result.Service)
					taskqueue.AppendTaskEvent(task.ID, "log", "info", "found", fmt.Sprintf("发现开放端口：%s:%d (%s)", ip, p, result.Service), map[string]interface{}{
						"task_type":  "port_scan:local_async",
						"target":     ip,
						"port":       p,
						"service":    result.Service,
						"open_ports": openCount,
					})
				}
			}
		}()
	}

	for _, port := range ports {
		select {
		case <-ctx.Done():
			close(portCh)
			wg.Wait()
			return
		case portCh <- port:
		}
	}
	close(portCh)
	wg.Wait()
}

// GetTaskResults 获取任务结果（支持增量获取）
func (h *PortScanHandler) GetTaskResults(c *gin.Context) {
	taskID := c.Param("task_id")
	sinceStr := c.DefaultQuery("since", "0")
	since := 0
	fmt.Sscanf(sinceStr, "%d", &since)

	h.tasksMutex.RLock()
	task, exists := h.tasks[taskID]
	h.tasksMutex.RUnlock()

	if !exists {
		c.JSON(404, gin.H{"success": false, "message": "任务不存在"})
		return
	}

	task.mutex.RLock()
	defer task.mutex.RUnlock()

	// 增量返回结果
	var results []PortScanResult
	if since < len(task.Results) {
		results = task.Results[since:]
	} else {
		results = []PortScanResult{}
	}

	c.JSON(200, gin.H{
		"success":       true,
		"task_id":       task.ID,
		"status":        task.Status,
		"progress":      task.Progress,
		"results":       results,
		"total_results": len(task.Results),
		"next_since":    len(task.Results),
		"scanned_ports": task.ScannedPorts,
		"total_ports":   task.TotalPorts,
		"stats":         task.Stats,
	})
}

// StopTask 停止扫描任务
func (h *PortScanHandler) StopTask(c *gin.Context) {
	taskID := c.Param("task_id")

	h.tasksMutex.RLock()
	task, exists := h.tasks[taskID]
	h.tasksMutex.RUnlock()

	if !exists {
		c.JSON(404, gin.H{"success": false, "message": "任务不存在"})
		return
	}

	if task.cancel != nil {
		task.cancel()
	}
	h.markPortScanStopped(task, "用户停止端口扫描")

	c.JSON(200, gin.H{"success": true, "message": "任务已停止"})
}

func (h *PortScanHandler) markPortScanStopped(task *PortScanTask, message string) {
	if task == nil {
		return
	}

	task.mutex.Lock()
	if task.Status == "completed" || task.Status == "failed" {
		task.mutex.Unlock()
		return
	}
	task.Status = "stopped"
	endTime := time.Now()
	task.EndTime = &endTime
	progress := task.Progress
	task.mutex.Unlock()

	taskqueue.SetTaskStatus(task.ID, "port_scan:local_async", "stopped", progress, message)
	taskqueue.SetTaskMetrics(task.ID, map[string]interface{}{
		"status":   "stopped",
		"progress": progress,
	})
	taskqueue.AppendTaskEvent(task.ID, "log", "warn", "stopped", "端口扫描已停止", map[string]interface{}{"task_type": "port_scan:local_async"})
}

// GetPresets 获取预设端口模式
func (h *PortScanHandler) GetPresets(c *gin.Context) {
	// 动态计算每个模式的实际端口数量（从port.txt配置文件读取）
	quickCount := len(parsePortRange("quick"))
	webCount := len(parsePortRange("web"))
	top100Count := len(parsePortRange("top100"))
	top1000Count := len(parsePortRange("top1000"))
	rceCount := len(parsePortRange("rce"))
	commonCount := len(parsePortRange("common"))
	databaseCount := len(parsePortRange("database"))

	presets := []map[string]interface{}{
		{"key": "quick", "name": "精简端口", "port_count": quickCount},
		{"key": "web", "name": "Web端口", "port_count": webCount},
		{"key": "top100", "name": "Top100端口", "port_count": top100Count},
		{"key": "top1000", "name": "Top1000端口", "port_count": top1000Count},
		{"key": "rce", "name": "RCE端口", "port_count": rceCount},
		{"key": "common", "name": "常用端口", "port_count": commonCount},
		{"key": "database", "name": "数据库端口", "port_count": databaseCount},
		{"key": "all", "name": "全端口", "port_count": 65535},
	}

	c.JSON(200, gin.H{"success": true, "presets": presets})
}

// GetServiceMap 获取端口服务映射
func (h *PortScanHandler) GetServiceMap(c *gin.Context) {
	c.JSON(200, gin.H{"success": true, "services": portDefaultServices})
}

// resolveTarget 解析目标
func (h *PortScanHandler) resolveTarget(target string, proxyMode bool) string {
	target = strings.TrimSpace(target)
	if net.ParseIP(target) != nil {
		return target
	}
	if proxyMode {
		return target
	}
	if ips, err := net.LookupHost(target); err == nil && len(ips) > 0 {
		return ips[0]
	}
	return ""
}

func (h *PortScanHandler) normalizeTargetsForScan(targets []string, proxyMode bool) []string {
	normalized := make([]string, 0, len(targets))
	for _, target := range targets {
		if resolved := h.resolveTarget(target, proxyMode); resolved != "" {
			normalized = append(normalized, resolved)
		}
	}
	return normalized
}

// getOptimalConfig 获取最优配置（内存优化版）
func (h *PortScanHandler) getOptimalConfig(portCount, reqThreads, reqTimeout int, isFullScan bool) (int, int) {
	// 🔥 内存优化：大幅降低默认并发数
	threads, timeout := 100, 2000

	if isFullScan || portCount > 10000 {
		// 全端口扫描：固定 worker 池 + 较低并发，避免一次性创建数万 goroutine
		threads, timeout = 240, 1500
	} else if portCount > 1000 {
		threads, timeout = 180, 1800
	} else if portCount > 100 {
		threads, timeout = 120, 2000
	}

	// 用户自定义值，但限制最大并发
	if reqThreads > 0 {
		threads = reqThreads
		maxThreads := 300
		if isFullScan || portCount > 10000 {
			maxThreads = 240
		}
		if threads > maxThreads {
			threads = maxThreads
			fmt.Printf("⚠️ 并发数限制为%d（请求值: %d）\n", maxThreads, reqThreads)
		}
	}
	if reqTimeout > 0 {
		timeout = reqTimeout
	}
	if timeout < 500 {
		timeout = 500
	}
	if timeout > 10000 {
		timeout = 10000
	}
	return threads, timeout
}

// identifyService 识别服务
func (h *PortScanHandler) identifyService(port int) string {
	if s, ok := portDefaultServices[port]; ok {
		return s
	}
	return "Unknown"
}

// generateStats 生成统计
func (h *PortScanHandler) generateStats(results []PortScanResult, targets []string, portCount int, elapsed time.Duration) map[string]interface{} {
	ipStats := make(map[string]int)
	serviceStats := make(map[string]int)
	portStats := make(map[int]int)

	for _, r := range results {
		ipStats[r.IP]++
		if r.Service != "" && r.Service != "Unknown" {
			serviceStats[r.Service]++
		}
		portStats[r.Port]++
	}

	type pc struct{ Port, Count int }
	var topPorts []pc
	for p, c := range portStats {
		topPorts = append(topPorts, pc{p, c})
	}
	sort.Slice(topPorts, func(i, j int) bool { return topPorts[i].Count > topPorts[j].Count })
	if len(topPorts) > 10 {
		topPorts = topPorts[:10]
	}

	return map[string]interface{}{
		"total_targets":  len(targets),
		"total_ports":    portCount,
		"open_ports":     len(results),
		"scan_rate":      fmt.Sprintf("%.0f ports/sec", float64(portCount*len(targets))/elapsed.Seconds()),
		"elapsed":        elapsed.String(),
		"ip_stats":       ipStats,
		"service_stats":  serviceStats,
		"top_open_ports": topPorts,
	}
}

// checkTargetsAlive 检测目标是否存活（ICMP Ping + TCP 双重检测）
func (h *PortScanHandler) checkTargetsAlive(ctx context.Context, targets []string, timeout int, tcpDialer *utils.ManagedTCPDialer, proxyMode bool) []string {
	// TCP探测端口：80(HTTP), 443(HTTPS), 22(SSH), 3389(RDP)
	probePorts := []int{80, 443, 22, 3389}

	var aliveTargets []string
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// 并发检测，限制并发数
	sem := make(chan struct{}, 50)

	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()

			ip := h.resolveTarget(t, proxyMode)
			if ip == "" {
				return
			}

			// 🔥 方法1：ICMP Ping 检测（最快）
			if !proxyMode && h.pingCheckWithContext(ctx, ip, timeout) {
				mutex.Lock()
				aliveTargets = append(aliveTargets, t)
				mutex.Unlock()
				fmt.Printf("✅ 存活(Ping): %s\n", t)
				return
			}

			// 🔥 方法2：TCP 端口探测（Ping不通时尝试）
			for _, port := range probePorts {
				if ctx.Err() != nil {
					return
				}
				dialCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
				conn, err := tcpDialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
				cancel()
				if err == nil {
					conn.Close()
					mutex.Lock()
					aliveTargets = append(aliveTargets, t)
					mutex.Unlock()
					fmt.Printf("✅ 存活(TCP:%d): %s\n", port, t)
					return
				}
			}
			fmt.Printf("❌ 不存活: %s\n", t)
		}(target)
	}

	wg.Wait()
	return aliveTargets
}

// pingCheck 使用系统ping命令检测主机存活
func (h *PortScanHandler) pingCheck(ip string, timeout int) bool {
	return h.pingCheckWithContext(context.Background(), ip, timeout)
}

func (h *PortScanHandler) pingCheckWithContext(ctx context.Context, ip string, timeout int) bool {
	timeoutSec := timeout / 1000
	if timeoutSec < 1 {
		timeoutSec = 1
	}

	var cmd *exec.Cmd
	if isWindows() {
		cmd = exec.Command("ping", "-n", "1", "-w", fmt.Sprintf("%d", timeout), ip)
	} else {
		cmd = exec.Command("ping", "-c", "1", "-W", fmt.Sprintf("%d", timeoutSec), ip)
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout+500)*time.Millisecond)
	defer cancel()
	cmd = exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)

	// 获取输出内容，检查是否真正收到目标主机的回复
	output, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}

	outputStr := string(output)
	// 检查是否包含错误信息
	failurePatterns := []string{
		"无法访问", "请求超时", "Destination host unreachable",
		"Request timed out", "100% packet loss", "100% loss",
		"Unreachable", "unreachable",
	}
	for _, pattern := range failurePatterns {
		if strings.Contains(outputStr, pattern) {
			return false
		}
	}

	// 检查是否有成功的回复（TTL表示收到了真正的回复）
	successPatterns := []string{"TTL=", "ttl=", "时间=", "time="}
	for _, pattern := range successPatterns {
		if strings.Contains(outputStr, pattern) {
			return true
		}
	}

	return false
}

// isWindows 检测是否为Windows系统
func isWindows() bool {
	return strings.Contains(strings.ToLower(os.Getenv("OS")), "windows") ||
		strings.Contains(strings.ToLower(os.Getenv("GOOS")), "windows")
}
