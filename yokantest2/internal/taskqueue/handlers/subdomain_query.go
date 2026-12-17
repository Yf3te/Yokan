package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"yokantest2/internal/assets"
	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SubdomainQueryHandler 子域名查询 Worker
type SubdomainQueryHandler struct {
	DB *gorm.DB
}

func NewSubdomainQueryHandler(db *gorm.DB) *SubdomainQueryHandler {
	return &SubdomainQueryHandler{DB: db}
}

// SubdomainPartialItem 增量结果条目
type SubdomainPartialItem struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
	Count      int      `json:"count"`
}

func (h *SubdomainQueryHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p taskqueue.SubdomainQueryPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("解析载荷失败: %w", err)
	}

	fmt.Printf("🔍 [Worker] 子域名查询开始: task=%s domains=%d\n", p.TaskID, len(p.Domains))

	collectorCtx, cancelCollector := context.WithCancel(ctx)
	defer cancelCollector()

	now := time.Now()
	taskqueue.ResetTaskRuntime(p.TaskID)
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeSubdomainQuery, "running", 0, "查询中...")
	taskqueue.SetTaskMetrics(p.TaskID, map[string]interface{}{
		"status":            "running",
		"progress":          0,
		"total_domains":     len(p.Domains),
		"completed_domains": 0,
		"total_found":       0,
	})
	h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
		Updates(map[string]interface{}{"status": "running", "started_at": now})

	collector := assets.NewSubdomainCollector(h.DB)
	effectiveConfig := collector.ApplyConfig(assets.SubdomainCollectConfig{
		Threads:          p.Threads,
		Timeout:          p.Timeout,
		UseBrute:         p.UseBrute,
		UseJSCrawl:       p.UseJSCrawl,
		UseZoneTransfer:  p.UseZoneTransfer,
		UsePermutation:   p.UsePermutation,
		FilterWildcard:   p.FilterWildcard,
		UseHeaderMining:  p.UseHeaderMining,
		UseSearchDorking: p.UseSearchDorking,
	})
	fmt.Printf("🔍 [Worker] 子域名收集运行配置: domains=%d, threads=%d, timeout=%ds, Brute=%v, JSCrawl=%v, ZoneTransfer=%v, Permutation=%v, FilterWildcard=%v, HeaderMining=%v, SearchDorking=%v\n",
		len(p.Domains), effectiveConfig.Threads, effectiveConfig.Timeout,
		effectiveConfig.UseBrute, effectiveConfig.UseJSCrawl, effectiveConfig.UseZoneTransfer, effectiveConfig.UsePermutation,
		effectiveConfig.FilterWildcard, effectiveConfig.UseHeaderMining, effectiveConfig.UseSearchDorking)

	results := make(map[string][]string)
	total := 0
	completed := 0
	completedDomains := make(map[string]bool)
	var callbackErr error
	var resultMu sync.Mutex

	writeIncremental := func(domain string, subdomains []string, source string, markCompleted bool) {
		resultMu.Lock()
		if callbackErr != nil {
			resultMu.Unlock()
			return
		}
		resultMu.Unlock()

		if len(subdomains) == 0 && !markCompleted {
			return
		}

		uniqueSubdomains := []string{}
		if len(subdomains) > 0 {
			var dedupeErr error
			uniqueSubdomains, dedupeErr = taskqueue.AddUniqueTaskSetMembers(p.TaskID, "subdomains", subdomains)
			if dedupeErr != nil {
				fmt.Printf("⚠️ Redis 去重失败，回退为原始结果: task=%s domain=%s err=%v\n", p.TaskID, domain, dedupeErr)
				uniqueSubdomains = subdomains
			}
		}

		if len(uniqueSubdomains) > 0 {
			rows := make([]models.SubdomainQueryResult, 0, len(uniqueSubdomains))
			for _, subdomain := range uniqueSubdomains {
				rows = append(rows, models.SubdomainQueryResult{
					TaskID:     p.TaskID,
					RootDomain: domain,
					Subdomain:  subdomain,
				})
			}

			if err := h.DB.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(rows, 1000).Error; err != nil {
				resultMu.Lock()
				callbackErr = fmt.Errorf("写入 PG 子域名结果失败: %w", err)
				resultMu.Unlock()
				cancelCollector()
				return
			}
			taskqueue.AppendPartialResult(p.TaskID, SubdomainPartialItem{
				Domain:     domain,
				Subdomains: uniqueSubdomains,
				Count:      len(uniqueSubdomains),
			})
		}

		resultMu.Lock()
		if len(uniqueSubdomains) > 0 {
			merged := make(map[string]bool, len(results[domain])+len(uniqueSubdomains))
			for _, existing := range results[domain] {
				merged[existing] = true
			}
			for _, subdomain := range uniqueSubdomains {
				if !merged[subdomain] {
					results[domain] = append(results[domain], subdomain)
					total++
					merged[subdomain] = true
				}
			}
		}
		if markCompleted && !completedDomains[domain] {
			completedDomains[domain] = true
			completed++
		}
		progress := float64(completed) / float64(len(p.Domains)) * 100
		currentCompleted := completed
		currentTotal := total
		message := fmt.Sprintf("%d/%d 域名完成，已发现 %d 个子域名", currentCompleted, len(p.Domains), currentTotal)
		if source != "" && !markCompleted {
			message = fmt.Sprintf("%s/%s 已返回，累计发现 %d 个子域名", domain, source, currentTotal)
		}
		lastBatchNew := len(uniqueSubdomains)
		resultMu.Unlock()

		taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeSubdomainQuery, "running", progress, message)
		taskqueue.SetTaskMetrics(p.TaskID, map[string]interface{}{
			"status":            "running",
			"progress":          progress,
			"total_domains":     len(p.Domains),
			"completed_domains": currentCompleted,
			"total_found":       currentTotal,
			"last_domain":       domain,
			"last_source":       source,
			"last_batch_new":    lastBatchNew,
		})
	}

	callback := func(domain string, subdomains []string) {
		writeIncremental(domain, subdomains, "final", true)
	}
	sourceCallback := func(item assets.SubdomainSourceResult) {
		writeIncremental(item.Domain, item.Subdomains, item.Source, false)
	}

	_, err := collector.CollectSubdomainsMultiContext(collectorCtx, p.Domains, 0, callback, sourceCallback)
	resultMu.Lock()
	currentCallbackErr := callbackErr
	resultMu.Unlock()
	if ctx.Err() != nil {
		taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeSubdomainQuery, "cancelled", 0, "任务已取消")
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{"status": "cancelled"})
		return ctx.Err()
	}
	if currentCallbackErr != nil {
		return currentCallbackErr
	}
	if err != nil {
		return fmt.Errorf("统一子域名收集失败: %w", err)
	}

	for _, domain := range p.Domains {
		if _, exists := results[domain]; !exists {
			results[domain] = []string{}
		}
	}

	duration := time.Since(now).Round(time.Millisecond).String()
	resultData := map[string]interface{}{
		"domains":  p.Domains,
		"results":  results,
		"total":    total,
		"duration": duration,
	}
	resultJSON, _ := json.Marshal(resultData)
	completedAt := time.Now()

	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeSubdomainQuery, "completed", 100,
		fmt.Sprintf("查询完成，共发现 %d 个子域名", total))
	taskqueue.SetTaskMetrics(p.TaskID, map[string]interface{}{
		"status":            "completed",
		"progress":          100,
		"total_domains":     len(p.Domains),
		"completed_domains": completed,
		"total_found":       total,
		"duration":          duration,
	})
	taskqueue.SetTaskResult(p.TaskID, resultData)
	h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
		Updates(map[string]interface{}{
			"status": "completed", "progress": 100,
			"result": string(resultJSON), "completed_at": completedAt,
		})

	fmt.Printf("✅ [Worker] 子域名查询完成: task=%s total=%d\n", p.TaskID, total)
	return nil
}
