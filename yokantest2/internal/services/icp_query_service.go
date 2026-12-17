package services

import (
	"context"
	"errors"
	"fmt"
	"net"
	neturl "net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"yokantest2/pkg/icp"
)

const (
	icpQueryTypeAuto      = "auto"
	icpQueryTypeCompany   = "company"
	icpQueryTypeDomain    = "domain"
	icpQueryTypeICPNumber = "icp_number"
)

var icpDomainPattern = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$`)

type icpQueryTask struct {
	Original string
	Query    string
}

type icpExecutableTask struct {
	icpQueryTask
	QueryType string
}

// ICPQueryOptions ICP 查询选项
type ICPQueryOptions struct {
	Query       string
	QueryType   string
	Concurrency int
	Timeout     time.Duration
	SearchMode  string
}

// ICPQueryRecord ICP 查询记录
type ICPQueryRecord struct {
	QueryTarget      string `json:"query_target,omitempty"`
	Domain           string `json:"domain"`
	ServiceName      string `json:"serviceName"`
	UnitName         string `json:"unitName"`
	ServiceLicence   string `json:"serviceLicence"`
	NatureName       string `json:"natureName"`
	UpdateRecordTime string `json:"updateRecordTime"`
	Source           string `json:"source,omitempty"`
	Status           string `json:"status,omitempty"` // found | not_found | failed
	Error            string `json:"error,omitempty"`
}

// ICPQueryResult ICP 查询结果
type ICPQueryResult struct {
	Targets       []string          `json:"targets"`
	TotalDomains  int               `json:"total_domains"`
	Records       []ICPQueryRecord  `json:"records"`
	Domains       []string          `json:"domains"`
	Duration      string            `json:"duration"`
	FailedTargets []string          `json:"failed_targets,omitempty"`
	Errors        map[string]string `json:"errors,omitempty"`
	Partial       bool              `json:"partial,omitempty"`
	Warning       string            `json:"warning,omitempty"`
}

// SplitICPQueryTargets 拆分多目标输入
func SplitICPQueryTargets(query string) []string {
	var targets []string
	for _, part := range strings.FieldsFunc(query, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == '，' || r == ';' || r == '；'
	}) {
		if target := strings.TrimSpace(part); target != "" {
			targets = append(targets, target)
		}
	}
	return targets
}

// RunICPQuery 执行 ICP 查询。
// concurrency 对域名、公司名、备案号目标都生效，统一限制同时在跑的单目标查询数。
// 如果上层上下文达到总时限，返回已经完成的结果和错误，调用方可展示部分结果，
// 而不是将前面已经查询到的数据全部丢弃。
func RunICPQuery(ctx context.Context, opts ICPQueryOptions) (*ICPQueryResult, error) {
	targets := SplitICPQueryTargets(opts.Query)
	if len(targets) == 0 {
		return nil, fmt.Errorf("查询内容不能为空")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}

	queryType := normalizeICPQueryType(opts.QueryType)

	startTime := time.Now()
	result := &ICPQueryResult{
		Targets: targets,
		Records: make([]ICPQueryRecord, 0),
		Domains: make([]string, 0),
		Errors:  make(map[string]string),
	}
	seenDomains := make(map[string]struct{})
	tasks := buildExecutableICPQueryTasks(targets, queryType)
	concurrency := normalizeICPQueryConcurrency(opts.Concurrency)
	var runErr error

	if err := runICPQueryTasks(ctx, tasks, concurrency, timeout, seenDomains, result); err != nil {
		runErr = err
	}
	if runErr != nil {
		markUnresolvedICPTargetsFailed(result, runErr)
		result.Partial = true
		result.Warning = "查询达到总时限或被中断，已返回完成部分：" + runErr.Error()
	}
	appendMissingICPTargetRows(result)

	result.TotalDomains = len(result.Domains)
	result.Duration = time.Since(startTime).Round(time.Millisecond).String()
	if len(result.Errors) == 0 {
		result.Errors = nil
	}

	return result, runErr
}

func normalizeICPQueryConcurrency(concurrency int) int {
	if concurrency <= 0 {
		return 3
	}
	if concurrency > 5 {
		return 5
	}
	return concurrency
}

func buildExecutableICPQueryTasks(targets []string, queryType string) []icpExecutableTask {
	tasks := make([]icpExecutableTask, 0, len(targets))
	for _, target := range targets {
		taskType := queryType
		if taskType == icpQueryTypeAuto {
			taskType = detectICPQueryType(target)
		}
		if taskType != icpQueryTypeDomain && taskType != icpQueryTypeICPNumber {
			taskType = icpQueryTypeCompany
		}
		tasks = append(tasks, icpExecutableTask{
			icpQueryTask: buildICPQueryTask(target, taskType),
			QueryType:    taskType,
		})
	}
	return tasks
}

func normalizeICPQueryType(queryType string) string {
	switch strings.ToLower(strings.TrimSpace(queryType)) {
	case "", "auto", "smart", "mixed":
		return icpQueryTypeAuto
	case "company", "corp", "enterprise", "unit":
		return icpQueryTypeCompany
	case "domain", "website", "host":
		return icpQueryTypeDomain
	case "icp_number", "license", "licence", "record", "record_number", "beian", "备案号":
		return icpQueryTypeICPNumber
	default:
		return icpQueryTypeAuto
	}
}

func buildICPQueryTask(target, queryType string) icpQueryTask {
	task := icpQueryTask{
		Original: strings.TrimSpace(target),
		Query:    strings.TrimSpace(target),
	}

	switch queryType {
	case icpQueryTypeDomain:
		if normalized := normalizeICPDomainTarget(task.Query); normalized != "" {
			task.Query = normalized
		}
	case icpQueryTypeICPNumber:
		task.Query = normalizeICPNumberTarget(task.Query)
	}

	return task
}

func detectICPQueryType(target string) string {
	switch {
	case looksLikeICPNumber(target):
		return icpQueryTypeICPNumber
	case looksLikeDomainTarget(target):
		return icpQueryTypeDomain
	default:
		return icpQueryTypeCompany
	}
}

func looksLikeICPNumber(target string) bool {
	normalized := normalizeICPNumberTarget(target)
	if normalized == "" {
		return false
	}
	if strings.Contains(normalized, "ICP备") || strings.Contains(normalized, "ICP证") || strings.Contains(normalized, "备案号") {
		return true
	}
	return strings.Contains(normalized, "ICP") && (strings.HasSuffix(normalized, "号") || strings.Contains(normalized, "-"))
}

func normalizeICPNumberTarget(target string) string {
	target = strings.TrimSpace(target)
	target = strings.TrimPrefix(target, "备案号：")
	target = strings.TrimPrefix(target, "备案号:")
	target = strings.TrimPrefix(target, "ICP备案号：")
	target = strings.TrimPrefix(target, "ICP备案号:")
	target = strings.Join(strings.Fields(target), "")
	return strings.ToUpper(target)
}

func looksLikeDomainTarget(target string) bool {
	normalized := normalizeICPDomainTarget(target)
	if normalized == "" || strings.ContainsAny(normalized, " \t") {
		return false
	}
	if net.ParseIP(normalized) != nil {
		return false
	}
	return icpDomainPattern.MatchString(normalized)
}

func normalizeICPDomainTarget(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}

	if !strings.Contains(target, "://") && strings.HasPrefix(target, "//") {
		target = "http:" + target
	}
	if strings.Contains(target, "://") {
		if parsed, err := neturl.Parse(target); err == nil && parsed.Host != "" {
			target = parsed.Host
		}
	}

	target = strings.TrimPrefix(target, "http://")
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "//")
	if strings.Contains(target, "/") {
		target = strings.SplitN(target, "/", 2)[0]
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		if port != "" {
			target = host
		}
	}

	return strings.Trim(strings.TrimSpace(target), ".")
}

var (
	queryCompanyWebsiteRecords = func(ctx context.Context, task icpQueryTask) ([]ICPQueryRecord, error) {
		client := icp.NewICPCaptchaClient("")
		records, err := client.QueryWebsiteRecordsByUnitName(ctx, task.Query)
		if err != nil {
			return nil, err
		}
		return convertWebsiteRecordsToICPQueryRecords(records), nil
	}
	queryICPNumberTaskRecords = func(ctx context.Context, task icpQueryTask) ([]ICPQueryRecord, error) {
		client := icp.NewICPCaptchaClient("")
		return queryICPNumberRecords(ctx, client, task.Query)
	}
	queryDomainTaskRecords = func(ctx context.Context, task icpQueryTask) ([]ICPQueryRecord, error) {
		resultCh := make(chan struct {
			records []ICPQueryRecord
			err     error
		}, 1)
		go func() {
			client := icp.NewReliableClient()
			infos, err := client.QueryByDomain(task.Query)
			if err != nil {
				resultCh <- struct {
					records []ICPQueryRecord
					err     error
				}{err: err}
				return
			}
			resultCh <- struct {
				records []ICPQueryRecord
				err     error
			}{records: convertDomainInfoToRecords(infos)}
		}()

		select {
		case item := <-resultCh:
			return item.records, item.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
)

func runICPQueryTasks(ctx context.Context, tasks []icpExecutableTask, concurrency int, timeout time.Duration, seenDomains map[string]struct{}, result *ICPQueryResult) error {
	type queryResult struct {
		target  string
		source  string
		records []ICPQueryRecord
		err     error
	}

	if len(tasks) == 0 {
		return nil
	}
	concurrency = normalizeICPQueryConcurrency(concurrency)
	resultCh := make(chan queryResult, len(tasks))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for _, task := range tasks {
		task := task
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				resultCh <- queryResult{target: task.Original, err: ctx.Err()}
				return
			}
			defer func() { <-sem }()

			taskCtx, cancel := context.WithTimeout(ctx, timeout)
			records, source, err := queryExecutableICPTask(taskCtx, task)
			if taskCtx.Err() != nil && err != nil {
				err = formatICPSingleTargetTimeoutError(taskCtx.Err(), timeout)
			}
			cancel()
			resultCh <- queryResult{target: task.Original, source: source, records: records, err: err}
		}()
	}

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for item := range resultCh {
		if item.err != nil {
			result.FailedTargets = append(result.FailedTargets, item.target)
			result.Errors[item.target] = item.err.Error()
			continue
		}
		appendICPQueryRecords(result, seenDomains, item.records, item.target, item.source)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func queryExecutableICPTask(ctx context.Context, task icpExecutableTask) ([]ICPQueryRecord, string, error) {
	switch task.QueryType {
	case icpQueryTypeDomain:
		records, err := queryDomainTaskRecords(ctx, task.icpQueryTask)
		return records, "第三方域名接口", err
	case icpQueryTypeICPNumber:
		records, err := queryICPNumberTaskRecords(ctx, task.icpQueryTask)
		return records, "工信部ICP备案", err
	default:
		records, err := queryCompanyWebsiteRecords(ctx, task.icpQueryTask)
		return records, "工信部ICP备案", err
	}
}

func formatICPSingleTargetTimeoutError(err error, timeout time.Duration) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("单目标查询超时（已等待 %s）", timeout.Round(time.Second))
	}
	return err
}

func queryICPNumberRecords(ctx context.Context, client *icp.ICPCaptchaClient, target string) ([]ICPQueryRecord, error) {
	records, err := client.QueryWebsiteRecordsByICPNumber(ctx, target)
	if err == nil {
		if len(records) > 0 {
			return convertWebsiteRecordsToICPQueryRecords(records), nil
		}

		fallbackResult, fallbackErr := client.QueryByUnitNameWithCaptcha(ctx, target)
		if fallbackErr == nil {
			return convertCaptchaResultToRecords("", fallbackResult), nil
		}

		return []ICPQueryRecord{}, nil
	}

	fallbackResult, fallbackErr := client.QueryByUnitNameWithCaptcha(ctx, target)
	if fallbackErr == nil {
		return convertCaptchaResultToRecords("", fallbackResult), nil
	}

	return nil, fmt.Errorf("按备案号查询失败: %v; 回退单位名称查询失败: %v", err, fallbackErr)
}

func convertCaptchaResultToRecords(target string, result *icp.IcpSearchResult) []ICPQueryRecord {
	records := make([]ICPQueryRecord, 0, len(result.Domains))
	for _, domain := range result.Domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		records = append(records, ICPQueryRecord{
			Domain:         domain,
			UnitName:       result.UnitName,
			ServiceLicence: result.IcpNumber,
			NatureName:     result.ServiceType,
		})
	}
	if len(records) == 0 && strings.TrimSpace(result.UnitName) != "" {
		records = append(records, ICPQueryRecord{
			Domain:         target,
			UnitName:       result.UnitName,
			ServiceLicence: result.IcpNumber,
			NatureName:     result.ServiceType,
		})
	}
	return records
}

func convertDomainInfoToRecords(infos []icp.ICPInfo) []ICPQueryRecord {
	records := make([]ICPQueryRecord, 0, len(infos))
	for _, info := range infos {
		domain := strings.TrimSpace(info.Domain)
		if domain == "" {
			domain = strings.TrimSpace(info.MainDomain)
		}
		records = append(records, ICPQueryRecord{
			Domain:           domain,
			ServiceName:      "",
			UnitName:         info.CompanyName,
			ServiceLicence:   info.ICPNum,
			NatureName:       info.CompanyType,
			UpdateRecordTime: info.VerifyTime,
		})
	}
	return records
}

func convertWebsiteRecordsToICPQueryRecords(infos []icp.WebsiteRecord) []ICPQueryRecord {
	records := make([]ICPQueryRecord, 0, len(infos))
	for _, info := range infos {
		records = append(records, ICPQueryRecord{
			Domain:           info.Domain,
			ServiceName:      info.ServiceName,
			UnitName:         info.UnitName,
			ServiceLicence:   info.ServiceLicence,
			NatureName:       info.NatureName,
			UpdateRecordTime: info.UpdateRecordTime,
		})
	}
	return records
}

func appendICPQueryRecords(result *ICPQueryResult, seenDomains map[string]struct{}, records []ICPQueryRecord, queryTarget, source string) {
	for _, record := range records {
		if strings.TrimSpace(record.QueryTarget) == "" {
			record.QueryTarget = queryTarget
		}
		if strings.TrimSpace(record.Source) == "" {
			record.Source = source
		}
		if strings.TrimSpace(record.Status) == "" {
			record.Status = "found"
		}
		result.Records = append(result.Records, record)
		domain := strings.TrimSpace(record.Domain)
		if domain == "" {
			continue
		}
		if _, exists := seenDomains[domain]; exists {
			continue
		}
		seenDomains[domain] = struct{}{}
		result.Domains = append(result.Domains, domain)
	}
}

func appendMissingICPTargetRows(result *ICPQueryResult) {
	if result == nil || len(result.Targets) == 0 {
		return
	}

	coveredTargets := make(map[string]struct{}, len(result.Records))
	for _, record := range result.Records {
		target := strings.TrimSpace(record.QueryTarget)
		if target == "" {
			continue
		}
		coveredTargets[target] = struct{}{}
	}

	for _, target := range result.Targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, exists := coveredTargets[target]; exists {
			continue
		}

		status := "not_found"
		errorMessage := ""
		if result.Errors != nil {
			errorMessage = strings.TrimSpace(result.Errors[target])
		}
		if errorMessage != "" {
			status = "failed"
		}

		result.Records = append(result.Records, ICPQueryRecord{
			QueryTarget: target,
			Domain:      "",
			Source:      "ICP备案查询",
			Status:      status,
			Error:       errorMessage,
		})
	}
}

func markUnresolvedICPTargetsFailed(result *ICPQueryResult, err error) {
	if result == nil || err == nil {
		return
	}
	if result.Errors == nil {
		result.Errors = make(map[string]string)
	}

	coveredTargets := make(map[string]struct{}, len(result.Records)+len(result.Errors))
	for _, record := range result.Records {
		if target := strings.TrimSpace(record.QueryTarget); target != "" {
			coveredTargets[target] = struct{}{}
		}
	}
	for target := range result.Errors {
		if target = strings.TrimSpace(target); target != "" {
			coveredTargets[target] = struct{}{}
		}
	}

	failedTargets := make(map[string]struct{}, len(result.FailedTargets))
	for _, target := range result.FailedTargets {
		if target = strings.TrimSpace(target); target != "" {
			failedTargets[target] = struct{}{}
		}
	}

	message := err.Error()
	for _, target := range result.Targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, covered := coveredTargets[target]; covered {
			continue
		}
		result.Errors[target] = message
		if _, exists := failedTargets[target]; !exists {
			result.FailedTargets = append(result.FailedTargets, target)
			failedTargets[target] = struct{}{}
		}
	}
}
