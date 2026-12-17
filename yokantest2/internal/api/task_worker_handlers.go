package api

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

type subsidiaryQueryTaskHandler struct {
	DB *gorm.DB
}

type portScanTaskHandler struct {
	DB *gorm.DB
}

type hostCollisionTaskHandler struct {
	DB *gorm.DB
}

type hostCollisionPartialItem struct {
	Index   int    `json:"index"`
	IP      string `json:"ip"`
	Host    string `json:"host"`
	Status  int    `json:"status"`
	Length  int    `json:"length"`
	Title   string `json:"title"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type subsidiaryResultItem struct {
	Name            string   `json:"name"`
	LegalPerson     string   `json:"legal_person"`
	RegisterCapital string   `json:"register_capital"`
	EstablishDate   string   `json:"establish_date"`
	Status          string   `json:"status"`
	HoldingRatio    float64  `json:"holding_ratio"`
	Investment      string   `json:"investment"`
	UnifiedCode     string   `json:"unified_code"`
	Sources         []string `json:"sources"`
	Level           int      `json:"level"`
	Parent          string   `json:"parent"`
	Path            []string `json:"path"`
	Domains         []string `json:"domains,omitempty"`
}

type subsidiarySourceStatistic struct {
	Source          string `json:"source"`
	Label           string `json:"label"`
	SubsidiaryCount int    `json:"subsidiary_count"`
	ControlledCount int    `json:"controlled_count"`
	DurationMS      int64  `json:"duration_ms"`
}

func NewSubsidiaryQueryTaskHandler(db *gorm.DB) asynq.Handler {
	return &subsidiaryQueryTaskHandler{DB: db}
}

func NewPortScanTaskHandler(db *gorm.DB) asynq.Handler {
	return &portScanTaskHandler{DB: db}
}

func NewHostCollisionTaskHandler(db *gorm.DB) asynq.Handler {
	return &hostCollisionTaskHandler{DB: db}
}

func (h *subsidiaryQueryTaskHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var payload taskqueue.SubsidiaryQueryPayload
	if err := json.Unmarshal(t.Payload(), &payload); err != nil {
		return fmt.Errorf("解析子公司查询载荷失败: %w", err)
	}

	var req SubsidiaryQueryRequest
	if err := json.Unmarshal(payload.RawRequest, &req); err != nil {
		err = fmt.Errorf("解析子公司查询请求失败: %w", err)
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeSubsidiaryQuery, err)
		return err
	}

	names := normalizeSubsidiaryNames(req)
	if len(names) == 0 {
		err := fmt.Errorf("company_name 或 company_names 不能为空")
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeSubsidiaryQuery, err)
		return err
	}

	sources := normalizeSubsidiarySources(req.Sources)
	minRatio := req.MinHoldingRatio
	if minRatio <= 0 {
		minRatio = 50
	}

	startedAt := time.Now()
	markAsyncTaskRunning(h.DB, payload.TaskID, taskqueue.TypeSubsidiaryQuery, "查询中...")

	handler := NewSubsidiaryHandler()
	type job struct {
		Company string
		Source  string
	}
	type queryResult struct {
		job      job
		list     []SubsidiaryInfo
		err      error
		duration time.Duration
	}

	jobs := make([]job, 0, len(names)*len(sources))
	for _, name := range names {
		for _, source := range sources {
			jobs = append(jobs, job{Company: name, Source: source})
		}
	}

	if len(jobs) == 0 {
		err := fmt.Errorf("没有可执行的数据源查询任务")
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeSubsidiaryQuery, err)
		return err
	}

	resultsCh := make(chan queryResult, len(jobs))
	sem := make(chan struct{}, minTaskWorkerInt(len(jobs), 6))
	var wg sync.WaitGroup

	for _, current := range jobs {
		wg.Add(1)
		go func(job job) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				resultsCh <- queryResult{job: job, err: ctx.Err()}
				return
			}
			defer func() { <-sem }()

			queryStarted := time.Now()
			queryCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()

			list, err := runSubsidiarySourceQuery(handler, queryCtx, job.Source, job.Company, minRatio)
			resultsCh <- queryResult{
				job:      job,
				list:     list,
				err:      err,
				duration: time.Since(queryStarted),
			}
		}(current)
	}

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	statsMap := make(map[string]*subsidiarySourceStatistic, len(sources))
	merged := make(map[string]subsidiaryResultItem)
	errorsList := make([]string, 0)
	completedJobs := 0
	totalFound := 0
	holdingThreshold := minRatio
	if holdingThreshold < 50 {
		holdingThreshold = 50
	}

	for result := range resultsCh {
		completedJobs++
		stat := ensureSubsidiarySourceStat(statsMap, result.job.Source)
		stat.DurationMS += result.duration.Milliseconds()

		if result.err != nil {
			if ctx.Err() == nil {
				errorsList = append(errorsList, fmt.Sprintf("%s@%s: %v", result.job.Company, result.job.Source, result.err))
			}
		} else {
			totalFound += len(result.list)
			stat.SubsidiaryCount += len(result.list)
			for _, sub := range result.list {
				if sub.HoldingRatio >= holdingThreshold {
					stat.ControlledCount++
				}
				key := buildSubsidiaryMergeKey(result.job.Company, sub)
				item := subsidiaryInfoToResultItem(result.job.Company, sub)
				if existing, ok := merged[key]; ok {
					merged[key] = mergeSubsidiaryResultItem(existing, item)
				} else {
					merged[key] = item
				}
			}
		}

		progress := float64(completedJobs) / float64(len(jobs)) * 100
		setAsyncTaskProgress(payload.TaskID, taskqueue.TypeSubsidiaryQuery, progress,
			fmt.Sprintf("%d/%d 数据源查询完成，累计返回 %d 条记录", completedJobs, len(jobs), totalFound))
	}

	if err := ctx.Err(); err != nil {
		markAsyncTaskCancelled(h.DB, payload.TaskID, taskqueue.TypeSubsidiaryQuery, err.Error())
		return err
	}

	subsidiaries := make([]subsidiaryResultItem, 0, len(merged))
	for _, item := range merged {
		subsidiaries = append(subsidiaries, item)
	}
	sort.Slice(subsidiaries, func(i, j int) bool {
		if subsidiaries[i].Parent != subsidiaries[j].Parent {
			return subsidiaries[i].Parent < subsidiaries[j].Parent
		}
		if subsidiaries[i].HoldingRatio != subsidiaries[j].HoldingRatio {
			return subsidiaries[i].HoldingRatio > subsidiaries[j].HoldingRatio
		}
		return subsidiaries[i].Name < subsidiaries[j].Name
	})

	controlled := make([]subsidiaryResultItem, 0)
	for _, item := range subsidiaries {
		if item.HoldingRatio >= holdingThreshold {
			controlled = append(controlled, item)
		}
	}

	sourceStatistics := make([]subsidiarySourceStatistic, 0, len(sources))
	for _, source := range sources {
		if stat, ok := statsMap[source]; ok {
			sourceStatistics = append(sourceStatistics, *stat)
		}
	}

	completedAt := time.Now()
	message := "查询完成"
	if len(subsidiaries) == 0 {
		message = "查询完成，未获取到子公司结果"
	}

	resultData := map[string]interface{}{
		"success":                 true,
		"message":                 message,
		"company_name":            strings.Join(names, " | "),
		"total_subsidiaries":      len(subsidiaries),
		"total_holdings":          len(controlled),
		"subsidiaries":            subsidiaries,
		"controlled_subsidiaries": controlled,
		"domain_records":          []interface{}{},
		"source_statistics":       sourceStatistics,
		"errors":                  errorsList,
		"query_time":              completedAt.Format("2006-01-02 15:04:05"),
		"meta": map[string]interface{}{
			"started_at":   startedAt.Format(time.RFC3339),
			"completed_at": completedAt.Format(time.RFC3339),
			"took_ms":      completedAt.Sub(startedAt).Milliseconds(),
		},
	}

	markAsyncTaskCompleted(h.DB, payload.TaskID, taskqueue.TypeSubsidiaryQuery, resultData, message)
	return nil
}

func (h *portScanTaskHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var payload taskqueue.PortScanSyncPayload
	if err := json.Unmarshal(t.Payload(), &payload); err != nil {
		return fmt.Errorf("解析端口扫描载荷失败: %w", err)
	}

	if len(payload.Targets) == 0 {
		err := fmt.Errorf("请提供扫描目标")
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypePortScanSync, err)
		return err
	}

	if payload.Ports == "" {
		payload.Ports = "top100"
	}

	portList := parsePortRange(payload.Ports)
	if len(portList) == 0 {
		err := fmt.Errorf("无效的端口配置: %s", payload.Ports)
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypePortScanSync, err)
		return err
	}

	startedAt := time.Now()
	markAsyncTaskRunning(h.DB, payload.TaskID, taskqueue.TypePortScanSync, "扫描中...")

	handler := NewPortScanHandler()
	task := &PortScanTask{
		ID:         payload.TaskID,
		Status:     "running",
		Progress:   0,
		Results:    []PortScanResult{},
		StartTime:  startedAt,
		TotalPorts: len(portList) * len(payload.Targets),
	}
	req := PortScanRequest{
		Targets:     payload.Targets,
		Ports:       payload.Ports,
		Threads:     payload.Threads,
		Timeout:     payload.Timeout,
		ServiceScan: payload.ServiceScan,
		Fingerprint: payload.Fingerprint,
		PreCheck:    payload.PreCheck,
	}

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(800 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				task.mutex.RLock()
				progress := task.Progress
				scannedPorts := task.ScannedPorts
				totalPorts := task.TotalPorts
				resultCount := len(task.Results)
				task.mutex.RUnlock()

				message := fmt.Sprintf("扫描中 %d/%d，发现 %d 个开放端口", scannedPorts, totalPorts, resultCount)
				setAsyncTaskProgress(payload.TaskID, taskqueue.TypePortScanSync, progress, message)
			case <-done:
				return
			}
		}
	}()

	handler.runAsyncScan(ctx, task, req, portList)
	close(done)

	task.mutex.Lock()
	if task.Status == "completed" && task.Progress < 100 {
		task.Progress = 100
	}
	if task.EndTime == nil {
		end := time.Now()
		task.EndTime = &end
	}
	if task.Stats == nil {
		task.Stats = handler.generateStats(task.Results, req.Targets, len(portList), task.EndTime.Sub(task.StartTime))
	}
	status := task.Status
	progress := task.Progress
	results := append([]PortScanResult(nil), task.Results...)
	stats := task.Stats
	scannedPorts := task.ScannedPorts
	totalPorts := task.TotalPorts
	errText := task.Error
	task.mutex.Unlock()

	if err := ctx.Err(); err != nil {
		markAsyncTaskCancelled(h.DB, payload.TaskID, taskqueue.TypePortScanSync, err.Error())
		return err
	}
	if status == "failed" {
		err := fmt.Errorf("%s", errText)
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypePortScanSync, err)
		return err
	}
	if status == "stopped" {
		err := fmt.Errorf("扫描已停止")
		markAsyncTaskCancelled(h.DB, payload.TaskID, taskqueue.TypePortScanSync, err.Error())
		return err
	}

	message := fmt.Sprintf("扫描完成，发现 %d 个开放端口", len(results))
	if len(results) == 0 {
		message = "扫描完成，未发现开放端口"
	}
	resultData := map[string]interface{}{
		"task_id":       payload.TaskID,
		"status":        status,
		"progress":      progress,
		"targets":       req.Targets,
		"ports":         req.Ports,
		"total_results": len(results),
		"scanned_ports": scannedPorts,
		"total_ports":   totalPorts,
		"stats":         stats,
	}
	markAsyncTaskCompleted(h.DB, payload.TaskID, taskqueue.TypePortScanSync, resultData, message)
	return nil
}

func (h *hostCollisionTaskHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var payload taskqueue.HostCollisionPayload
	if err := json.Unmarshal(t.Payload(), &payload); err != nil {
		return fmt.Errorf("解析 Host 碰撞载荷失败: %w", err)
	}

	var req HostCollisionRequest
	if err := json.Unmarshal(payload.RawRequest, &req); err != nil {
		err = fmt.Errorf("解析 Host 碰撞请求失败: %w", err)
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeHostCollision, err)
		return err
	}

	if len(req.IPs) == 0 {
		err := fmt.Errorf("IPs required")
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeHostCollision, err)
		return err
	}
	if len(req.Hosts) == 0 {
		err := fmt.Errorf("Hosts required")
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeHostCollision, err)
		return err
	}

	protocols, err := normalizeHostCollisionProtocols(req.Protocol)
	if err != nil {
		markAsyncTaskFailed(h.DB, payload.TaskID, taskqueue.TypeHostCollision, err)
		return err
	}

	timeout := time.Duration(req.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	threads := req.ThreadCount
	if threads <= 0 {
		threads = 20
	}
	if threads > 100 {
		threads = 100
	}

	startedAt := time.Now()
	taskqueue.ResetTaskRuntime(payload.TaskID)
	markAsyncTaskRunning(h.DB, payload.TaskID, taskqueue.TypeHostCollision, "检测中...")

	type job struct {
		Index int
		IP    string
		Host  string
		Proto string
	}
	type resultItem struct {
		Index  int
		Result HostCollisionResult
	}

	jobs := make([]job, 0, len(req.IPs)*len(req.Hosts)*len(protocols))
	index := 0
	for _, ip := range req.IPs {
		for _, host := range req.Hosts {
			for _, proto := range protocols {
				jobs = append(jobs, job{
					Index: index,
					IP:    strings.TrimSpace(ip),
					Host:  strings.TrimSpace(host),
					Proto: proto,
				})
				index++
			}
		}
	}

	handler := NewHostCollisionHandler()
	resultsCh := make(chan resultItem, len(jobs))
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for _, current := range jobs {
		wg.Add(1)
		go func(job job) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			result := handler.checkCollision(job.Proto, job.IP, job.Host, timeout)
			resultsCh <- resultItem{Index: job.Index, Result: result}
		}(current)
	}

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	completed := 0
	successCount := 0
	for item := range resultsCh {
		completed++
		if item.Result.Success {
			successCount++
		}
		taskqueue.AppendPartialResult(payload.TaskID, hostCollisionPartialItem{
			Index:   item.Index,
			IP:      item.Result.IP,
			Host:    item.Result.Host,
			Status:  item.Result.Status,
			Length:  item.Result.Length,
			Title:   item.Result.Title,
			Success: item.Result.Success,
			Error:   item.Result.Error,
		})
		setAsyncTaskProgress(payload.TaskID, taskqueue.TypeHostCollision,
			float64(completed)/float64(len(jobs))*100,
			fmt.Sprintf("%d/%d 检测完成，命中 %d 个 Host", completed, len(jobs), successCount))
	}

	if err := ctx.Err(); err != nil {
		markAsyncTaskCancelled(h.DB, payload.TaskID, taskqueue.TypeHostCollision, err.Error())
		return err
	}

	resultData := HostCollisionResponse{
		Results:      []HostCollisionResult{},
		Total:        len(jobs),
		SuccessCount: successCount,
		FailCount:    len(jobs) - successCount,
	}
	message := fmt.Sprintf("检测完成，成功 %d/%d", successCount, len(jobs))
	if len(jobs) == 0 {
		message = "检测完成，没有可执行的目标组合"
	}
	_ = startedAt
	markAsyncTaskCompleted(h.DB, payload.TaskID, taskqueue.TypeHostCollision, resultData, message)
	return nil
}

func markAsyncTaskRunning(db *gorm.DB, taskID, taskType, message string) {
	now := time.Now()
	taskqueue.SetTaskStatus(taskID, taskType, "running", 0, message)
	if db != nil {
		db.Model(&models.AsyncTask{}).Where("id = ?", taskID).
			Updates(map[string]interface{}{
				"status":     "running",
				"message":    message,
				"started_at": now,
			})
	}
}

func setAsyncTaskProgress(taskID, taskType string, progress float64, message string) {
	taskqueue.SetTaskStatus(taskID, taskType, "running", progress, message)
}

func markAsyncTaskCompleted(db *gorm.DB, taskID, taskType string, result interface{}, message string) {
	resultJSON, _ := json.Marshal(result)
	completedAt := time.Now()
	taskqueue.SetTaskStatus(taskID, taskType, "completed", 100, message)
	taskqueue.SetTaskResult(taskID, result)
	if db != nil {
		db.Model(&models.AsyncTask{}).Where("id = ?", taskID).
			Updates(map[string]interface{}{
				"status":       "completed",
				"progress":     100,
				"message":      message,
				"result":       string(resultJSON),
				"completed_at": completedAt,
			})
	}
}

func markAsyncTaskFailed(db *gorm.DB, taskID, taskType string, err error) {
	message := err.Error()
	taskqueue.SetTaskStatus(taskID, taskType, "failed", 0, message)
	if db != nil {
		db.Model(&models.AsyncTask{}).Where("id = ?", taskID).
			Updates(map[string]interface{}{
				"status":  "failed",
				"message": message,
				"error":   message,
			})
	}
}

func markAsyncTaskCancelled(db *gorm.DB, taskID, taskType, message string) {
	taskqueue.SetTaskStatus(taskID, taskType, "cancelled", 0, message)
	if db != nil {
		db.Model(&models.AsyncTask{}).Where("id = ?", taskID).
			Updates(map[string]interface{}{
				"status":  "cancelled",
				"message": message,
				"error":   message,
			})
	}
}

func normalizeSubsidiaryNames(req SubsidiaryQueryRequest) []string {
	names := make([]string, 0, len(req.CompanyNames)+1)
	seen := make(map[string]struct{})
	for _, name := range req.CompanyNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	if len(names) == 0 {
		name := strings.TrimSpace(req.CompanyName)
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func normalizeSubsidiarySources(sources []string) []string {
	if len(sources) == 0 {
		return []string{"tianyancha", "aiqicha", "riskbird"}
	}

	normalized := make([]string, 0, len(sources))
	seen := make(map[string]struct{})
	for _, source := range sources {
		key := strings.ToLower(strings.TrimSpace(source))
		switch key {
		case "fengbird":
			key = "riskbird"
		case "tianyancha", "qichacha", "aiqicha", "riskbird":
		default:
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, key)
	}
	if len(normalized) == 0 {
		return []string{"tianyancha", "aiqicha", "riskbird"}
	}
	return normalized
}

func runSubsidiarySourceQuery(handler *SubsidiaryHandler, ctx context.Context, source, company string, minRatio float64) ([]SubsidiaryInfo, error) {
	switch source {
	case "tianyancha":
		return handler.queryFromTianYanCha(ctx, company, minRatio)
	case "qichacha":
		return handler.queryFromQiChaCha(ctx, company, minRatio)
	case "aiqicha":
		return handler.queryFromAiQiCha(ctx, company, minRatio)
	case "riskbird":
		return handler.queryFromFengBird(ctx, company, minRatio)
	default:
		return nil, fmt.Errorf("unsupported source: %s", source)
	}
}

func ensureSubsidiarySourceStat(statsMap map[string]*subsidiarySourceStatistic, source string) *subsidiarySourceStatistic {
	if stat, ok := statsMap[source]; ok {
		return stat
	}
	label := map[string]string{
		"tianyancha": "天眼查",
		"qichacha":   "企查查",
		"aiqicha":    "爱企查",
		"riskbird":   "风鸟",
	}[source]
	if label == "" {
		label = source
	}
	stat := &subsidiarySourceStatistic{
		Source: source,
		Label:  label,
	}
	statsMap[source] = stat
	return stat
}

func buildSubsidiaryMergeKey(parent string, sub SubsidiaryInfo) string {
	key := strings.TrimSpace(sub.UnifiedCode)
	if key == "" {
		key = strings.TrimSpace(sub.Name)
	}
	return parent + "::" + key
}

func subsidiaryInfoToResultItem(parent string, sub SubsidiaryInfo) subsidiaryResultItem {
	return subsidiaryResultItem{
		Name:            sub.Name,
		LegalPerson:     sub.LegalPerson,
		RegisterCapital: sub.RegisterCapital,
		EstablishDate:   sub.EstablishDate,
		Status:          sub.Status,
		HoldingRatio:    sub.HoldingRatio,
		Investment:      sub.Investment,
		UnifiedCode:     sub.UnifiedCode,
		Sources:         normalizeStringSlice([]string{sub.Source}),
		Level:           1,
		Parent:          parent,
		Path:            []string{parent, sub.Name},
	}
}

func mergeSubsidiaryResultItem(existing, incoming subsidiaryResultItem) subsidiaryResultItem {
	if existing.Name == "" {
		existing.Name = incoming.Name
	}
	if existing.LegalPerson == "" {
		existing.LegalPerson = incoming.LegalPerson
	}
	if existing.RegisterCapital == "" {
		existing.RegisterCapital = incoming.RegisterCapital
	}
	if existing.EstablishDate == "" {
		existing.EstablishDate = incoming.EstablishDate
	}
	if existing.Status == "" {
		existing.Status = incoming.Status
	}
	if incoming.HoldingRatio > existing.HoldingRatio {
		existing.HoldingRatio = incoming.HoldingRatio
	}
	if existing.Investment == "" {
		existing.Investment = incoming.Investment
	}
	if existing.UnifiedCode == "" {
		existing.UnifiedCode = incoming.UnifiedCode
	}
	existing.Sources = normalizeStringSlice(append(existing.Sources, incoming.Sources...))
	if existing.Level == 0 {
		existing.Level = incoming.Level
	}
	if existing.Parent == "" {
		existing.Parent = incoming.Parent
	}
	if len(existing.Path) == 0 {
		existing.Path = incoming.Path
	}
	if len(existing.Domains) == 0 {
		existing.Domains = incoming.Domains
	}
	return existing
}

func normalizeStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	result := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		result = append(result, item)
	}
	sort.Strings(result)
	return result
}

func normalizeHostCollisionProtocols(protocol string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "both":
		return []string{"http", "https"}, nil
	case "http":
		return []string{"http"}, nil
	case "https":
		return []string{"https"}, nil
	default:
		return nil, fmt.Errorf("protocol must be one of http, https, both")
	}
}

func minTaskWorkerInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
