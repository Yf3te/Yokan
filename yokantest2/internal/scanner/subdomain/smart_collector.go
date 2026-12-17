package subdomain

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/search_engines"
)

// SmartCollector 智能收集器 - 突破API限制，收集全部数据
type SmartCollector struct {
	config SmartCollectConfig
}

// SmartCollectConfig 智能收集配置
type SmartCollectConfig struct {
	// FOFA配置
	FOFAKey       string `json:"fofa_key"`
	FOFAEmail     string `json:"fofa_email"`
	FOFAUnlimited bool   `json:"fofa_unlimited"` // 是否突破10000限制

	// Hunter配置
	HunterKey   string `json:"hunter_key"`
	HunterQuota int    `json:"hunter_quota"` // 每日配额（默认500）

	// Quark配置
	QuarkKey   string `json:"quark_key"`
	QuarkQuota int    `json:"quark_quota"` // 每日配额

	// 通用配置
	PriorityRecent bool `json:"priority_recent"` // 优先收集最新数据
	Concurrency    int  `json:"concurrency"`     // 并发数
	Timeout        int  `json:"timeout"`         // 超时时间
}

// TimeRange 时间范围
type TimeRange struct {
	Start time.Time
	End   time.Time
	Label string
}

// NewSmartCollector 创建智能收集器
func NewSmartCollector(config SmartCollectConfig) *SmartCollector {
	// 设置默认值
	if config.HunterQuota <= 0 {
		config.HunterQuota = 500
	}
	if config.QuarkQuota <= 0 {
		config.QuarkQuota = 500
	}
	if config.Concurrency <= 0 {
		config.Concurrency = 10
	}
	if config.Timeout <= 0 {
		config.Timeout = 30
	}

	return &SmartCollector{
		config: config,
	}
}

// CollectFromFOFA FOFA智能收集 - 突破10000限制
func (sc *SmartCollector) CollectFromFOFA(ctx context.Context, domain string) ([]SubdomainResult, error) {
	fmt.Printf("🚀 开始FOFA智能收集: %s\n", domain)

	// 第一步：获取总数
	totalCount, err := sc.getFOFATotalCount(domain)
	if err != nil {
		return nil, fmt.Errorf("获取FOFA总数失败: %v", err)
	}

	fmt.Printf("📊 FOFA总数据量: %d 条\n", totalCount)

	// 如果数据量 <= 10000，直接查询
	if totalCount <= 10000 {
		fmt.Printf("✅ 数据量 <= 10000，直接查询\n")
		return sc.collectFOFADirect(ctx, domain, totalCount)
	}

	// 如果不启用无限制模式，只返回前10000条
	if !sc.config.FOFAUnlimited {
		fmt.Printf("⚠️ 数据量 > 10000，但未启用无限制模式，只返回前10000条\n")
		return sc.collectFOFADirect(ctx, domain, 10000)
	}

	// 数据量 > 10000，使用时间分段策略
	fmt.Printf("🔄 数据量 > 10000，启用时间分段收集策略\n")
	return sc.collectFOFAByTimeSegments(ctx, domain, totalCount)
}

// getFOFATotalCount 获取FOFA总数据量
func (sc *SmartCollector) getFOFATotalCount(domain string) (int, error) {
	query := fmt.Sprintf("domain=\"%s\"", domain)

	params := search_engines.FofaParams{
		Query:    query,
		APIKey:   sc.config.FOFAKey,
		APIEmail: sc.config.FOFAEmail,
		Size:     1, // 只查询1条获取总数
		Fields:   "host",
	}

	_, total, err := search_engines.FofaSearch(params)
	return total, err
}

// collectFOFADirect 直接收集（数据量 <= 10000）
func (sc *SmartCollector) collectFOFADirect(ctx context.Context, domain string, size int) ([]SubdomainResult, error) {
	query := fmt.Sprintf("domain=\"%s\"", domain)

	// 如果优先最新数据，添加排序
	if sc.config.PriorityRecent {
		query += " && after=\"2020-01-01\"" // 只要2020年后的数据
	}

	params := search_engines.FofaParams{
		Query:    query,
		APIKey:   sc.config.FOFAKey,
		APIEmail: sc.config.FOFAEmail,
		Size:     size,
		Fields:   "host,ip,port,domain,protocol,title,lastupdatetime",
	}

	results, _, err := search_engines.FofaSearch(params)
	if err != nil {
		return nil, err
	}

	return sc.convertFOFAResults(results), nil
}

// collectFOFAByTimeSegments 通过时间分段收集全部数据
func (sc *SmartCollector) collectFOFAByTimeSegments(ctx context.Context, domain string, totalCount int) ([]SubdomainResult, error) {
	// 生成时间分段
	timeRanges := sc.generateTimeRanges(totalCount)

	fmt.Printf("📅 生成 %d 个时间分段:\n", len(timeRanges))
	for i, tr := range timeRanges {
		fmt.Printf("  [%d] %s: %s ~ %s\n", i+1, tr.Label,
			tr.Start.Format("2006-01-02"), tr.End.Format("2006-01-02"))
	}

	// 并发收集各时间段数据
	var wg sync.WaitGroup
	resultsChan := make(chan []SubdomainResult, len(timeRanges))
	errorsChan := make(chan error, len(timeRanges))

	// 限制并发数
	semaphore := make(chan struct{}, sc.config.Concurrency)

	for _, tr := range timeRanges {
		wg.Add(1)
		go func(timeRange TimeRange) {
			defer wg.Done()

			// 获取信号量
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			// 收集该时间段数据
			results, err := sc.collectFOFATimeRange(ctx, domain, timeRange)
			if err != nil {
				errorsChan <- fmt.Errorf("%s: %v", timeRange.Label, err)
				return
			}

			resultsChan <- results
			fmt.Printf("✅ %s 完成，收集 %d 条\n", timeRange.Label, len(results))

		}(tr)

		// 避免触发频率限制，每个请求间隔1秒
		time.Sleep(1 * time.Second)
	}

	// 等待所有协程完成
	wg.Wait()
	close(resultsChan)
	close(errorsChan)

	// 收集错误
	var errors []string
	for err := range errorsChan {
		errors = append(errors, err.Error())
	}

	if len(errors) > 0 {
		fmt.Printf("⚠️ 部分时间段收集失败:\n")
		for _, e := range errors {
			fmt.Printf("  - %s\n", e)
		}
	}

	// 合并所有结果
	var allResults []SubdomainResult
	for results := range resultsChan {
		allResults = append(allResults, results...)
	}

	// 去重
	allResults = sc.deduplicateResults(allResults)

	fmt.Printf("🎉 FOFA时间分段收集完成，共 %d 条（去重后）\n", len(allResults))
	return allResults, nil
}

// collectFOFATimeRange 收集指定时间范围的数据
func (sc *SmartCollector) collectFOFATimeRange(ctx context.Context, domain string, tr TimeRange) ([]SubdomainResult, error) {
	// 构建带时间范围的查询
	query := fmt.Sprintf("domain=\"%s\" && after=\"%s\" && before=\"%s\"",
		domain,
		tr.Start.Format("2006-01-02"),
		tr.End.Format("2006-01-02"))

	params := search_engines.FofaParams{
		Query:    query,
		APIKey:   sc.config.FOFAKey,
		APIEmail: sc.config.FOFAEmail,
		Size:     10000, // 每个时间段最多10000条
		Fields:   "host,ip,port,domain,protocol,title,lastupdatetime",
	}

	results, count, err := search_engines.FofaSearch(params)
	if err != nil {
		return nil, err
	}

	fmt.Printf("  📦 %s: 查询到 %d 条\n", tr.Label, count)

	return sc.convertFOFAResults(results), nil
}

// generateTimeRanges 生成时间分段
func (sc *SmartCollector) generateTimeRanges(totalCount int) []TimeRange {
	now := time.Now()

	// 如果优先最新数据，使用更细的时间粒度
	if sc.config.PriorityRecent {
		return []TimeRange{
			{Start: now.AddDate(0, -1, 0), End: now, Label: "最近1个月"},
			{Start: now.AddDate(0, -3, 0), End: now.AddDate(0, -1, 0), Label: "1-3个月前"},
			{Start: now.AddDate(0, -6, 0), End: now.AddDate(0, -3, 0), Label: "3-6个月前"},
			{Start: now.AddDate(-1, 0, 0), End: now.AddDate(0, -6, 0), Label: "6-12个月前"},
			{Start: now.AddDate(-2, 0, 0), End: now.AddDate(-1, 0, 0), Label: "1-2年前"},
			{Start: now.AddDate(-5, 0, 0), End: now.AddDate(-2, 0, 0), Label: "2-5年前"},
			{Start: time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC), End: now.AddDate(-5, 0, 0), Label: "5年前-2010"},
		}
	}

	// 根据数据量动态生成时间分段
	// 估算每个时间段应该包含的数据量（不超过10000）
	segmentCount := (totalCount + 9999) / 10000 // 向上取整

	if segmentCount <= 3 {
		// 数据量较少，使用粗粒度分段
		return []TimeRange{
			{Start: now.AddDate(-5, 0, 0), End: now, Label: "最近5年"},
			{Start: now.AddDate(-10, 0, 0), End: now.AddDate(-5, 0, 0), Label: "5-10年前"},
			{Start: time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC), End: now.AddDate(-10, 0, 0), Label: "10年前-2010"},
		}
	}

	// 数据量较多，使用细粒度分段
	return []TimeRange{
		{Start: now.AddDate(0, -6, 0), End: now, Label: "最近6个月"},
		{Start: now.AddDate(-1, 0, 0), End: now.AddDate(0, -6, 0), Label: "6-12个月前"},
		{Start: now.AddDate(-2, 0, 0), End: now.AddDate(-1, 0, 0), Label: "1-2年前"},
		{Start: now.AddDate(-3, 0, 0), End: now.AddDate(-2, 0, 0), Label: "2-3年前"},
		{Start: now.AddDate(-5, 0, 0), End: now.AddDate(-3, 0, 0), Label: "3-5年前"},
		{Start: now.AddDate(-8, 0, 0), End: now.AddDate(-5, 0, 0), Label: "5-8年前"},
		{Start: time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC), End: now.AddDate(-8, 0, 0), Label: "8年前-2010"},
	}
}

// CollectFromHunter Hunter智能收集 - 优先最新数据
func (sc *SmartCollector) CollectFromHunter(ctx context.Context, domain string) ([]SubdomainResult, error) {
	fmt.Printf("🚀 开始Hunter智能收集: %s (配额: %d)\n", domain, sc.config.HunterQuota)

	// Hunter每页最多100条，计算需要查询的页数
	maxPages := (sc.config.HunterQuota + 99) / 100

	var allResults []SubdomainResult
	collected := 0

	for page := 1; page <= maxPages && collected < sc.config.HunterQuota; page++ {
		// 构建查询（优先最新数据）
		query := fmt.Sprintf("domain=\"%s\"", domain)
		if sc.config.PriorityRecent {
			// Hunter支持时间排序，获取最新数据
			query += " && updated_at>=\"2023-01-01\""
		}

		pageSize := 100
		if sc.config.HunterQuota-collected < 100 {
			pageSize = sc.config.HunterQuota - collected
		}

		params := search_engines.HunterParams{
			Query:    query,
			APIKey:   sc.config.HunterKey,
			Page:     page,
			PageSize: pageSize,
		}

		results, _, err := search_engines.HunterSearch(params)
		if err != nil {
			fmt.Printf("⚠️ Hunter第%d页查询失败: %v\n", page, err)
			break
		}

		if len(results) == 0 {
			fmt.Printf("✅ Hunter第%d页无数据，停止查询\n", page)
			break
		}

		allResults = append(allResults, sc.convertHunterResults(results)...)
		collected += len(results)

		fmt.Printf("  📦 Hunter第%d页: 收集 %d 条（累计: %d/%d）\n",
			page, len(results), collected, sc.config.HunterQuota)

		// 避免触发频率限制
		if page < maxPages {
			time.Sleep(1 * time.Second)
		}
	}

	// 按时间排序（最新的在前）
	if sc.config.PriorityRecent {
		sort.Slice(allResults, func(i, j int) bool {
			return allResults[i].Timestamp.After(allResults[j].Timestamp)
		})
	}

	fmt.Printf("🎉 Hunter收集完成，共 %d 条\n", len(allResults))
	return allResults, nil
}

// CollectFromQuark 360 Quark智能收集 - 优先最新数据
func (sc *SmartCollector) CollectFromQuark(ctx context.Context, domain string) ([]SubdomainResult, error) {
	fmt.Printf("🚀 开始Quark智能收集: %s (配额: %d)\n", domain, sc.config.QuarkQuota)

	// TODO: 实现Quark API调用
	// Quark API类似Hunter，也是分页查询

	fmt.Printf("⚠️ Quark API暂未实现\n")
	return []SubdomainResult{}, nil
}

// convertFOFAResults 转换FOFA结果
func (sc *SmartCollector) convertFOFAResults(fofaResults []search_engines.FofaResult) []SubdomainResult {
	var results []SubdomainResult

	for _, fr := range fofaResults {
		subdomain := extractSubdomain(fr.Host, fr.Domain, "")
		if subdomain == "" {
			continue
		}

		var ips []string
		if fr.IP != "" {
			ips = []string{fr.IP}
		}

		results = append(results, SubdomainResult{
			Domain:    subdomain,
			IP:        ips,
			Source:    "FOFA",
			IsActive:  len(ips) > 0,
			Timestamp: time.Now(),
		})
	}

	return results
}

// convertHunterResults 转换Hunter结果
func (sc *SmartCollector) convertHunterResults(hunterResults []search_engines.HunterResult) []SubdomainResult {
	var results []SubdomainResult

	for _, hr := range hunterResults {
		subdomain := extractSubdomain(hr.URL, hr.Domain, "")
		if subdomain == "" {
			continue
		}

		var ips []string
		if hr.IP != "" {
			ips = []string{hr.IP}
		}

		// 解析更新时间
		timestamp := time.Now()
		if hr.UpdatedAt != "" {
			if t, err := time.Parse("2006-01-02 15:04:05", hr.UpdatedAt); err == nil {
				timestamp = t
			}
		}

		results = append(results, SubdomainResult{
			Domain:    subdomain,
			IP:        ips,
			Source:    "Hunter",
			IsActive:  len(ips) > 0,
			Timestamp: timestamp,
		})
	}

	return results
}

// deduplicateResults 去重
func (sc *SmartCollector) deduplicateResults(results []SubdomainResult) []SubdomainResult {
	seen := make(map[string]bool)
	var unique []SubdomainResult

	for _, result := range results {
		key := strings.ToLower(result.Domain)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, result)
		}
	}

	return unique
}
