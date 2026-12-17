package services

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestAppendICPQueryRecordsAnnotatesSourceTargetAndStatus(t *testing.T) {
	result := &ICPQueryResult{
		Targets: []string{"example.com"},
		Records: []ICPQueryRecord{},
		Domains: []string{},
	}
	seenDomains := make(map[string]struct{})

	appendICPQueryRecords(
		result,
		seenDomains,
		[]ICPQueryRecord{{Domain: "example.com", UnitName: "示例公司"}},
		"example.com",
		"第三方域名接口",
	)

	if len(result.Records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(result.Records))
	}
	record := result.Records[0]
	if record.QueryTarget != "example.com" {
		t.Fatalf("expected query target to be preserved, got %q", record.QueryTarget)
	}
	if record.Source != "第三方域名接口" {
		t.Fatalf("expected source annotation, got %q", record.Source)
	}
	if record.Status != "found" {
		t.Fatalf("expected found status, got %q", record.Status)
	}
	if len(result.Domains) != 1 || result.Domains[0] != "example.com" {
		t.Fatalf("expected domain index to include example.com, got %#v", result.Domains)
	}
}

func TestAppendMissingICPTargetRowsKeepsEveryInputTargetVisible(t *testing.T) {
	result := &ICPQueryResult{
		Targets: []string{"hit.example", "empty.example", "fail.example"},
		Records: []ICPQueryRecord{
			{QueryTarget: "hit.example", Domain: "hit.example", Status: "found"},
		},
		Domains:       []string{"hit.example"},
		FailedTargets: []string{"fail.example"},
		Errors:        map[string]string{"fail.example": "timeout"},
	}

	appendMissingICPTargetRows(result)

	if len(result.Records) != 3 {
		t.Fatalf("expected one row per input target, got %#v", result.Records)
	}

	byTarget := make(map[string]ICPQueryRecord)
	for _, record := range result.Records {
		byTarget[record.QueryTarget] = record
	}
	if byTarget["empty.example"].Status != "not_found" {
		t.Fatalf("expected empty target to be marked not_found, got %#v", byTarget["empty.example"])
	}
	if byTarget["fail.example"].Status != "failed" || byTarget["fail.example"].Error != "timeout" {
		t.Fatalf("expected failed target row with error, got %#v", byTarget["fail.example"])
	}
	if len(result.Domains) != 1 {
		t.Fatalf("placeholder rows must not change domain count, got %#v", result.Domains)
	}
}

func TestRunICPQueryReturnsPartialResultWhenContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := RunICPQuery(ctx, ICPQueryOptions{
		Query:     "示例公司",
		QueryType: "company",
		Timeout:   time.Second,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation error, got %v", err)
	}
	if result == nil {
		t.Fatal("cancelled query must return its partial result instead of discarding it")
	}
	if !result.Partial || result.Warning == "" {
		t.Fatalf("cancelled query must be marked partial with a warning, got %#v", result)
	}
	if len(result.Records) != 1 {
		t.Fatalf("cancelled query must keep the target visible, got %#v", result.Records)
	}
	record := result.Records[0]
	if record.QueryTarget != "示例公司" || record.Status != "failed" || record.Error == "" {
		t.Fatalf("cancelled target must be represented as a failed row, got %#v", record)
	}
	if len(result.FailedTargets) != 1 || result.FailedTargets[0] != "示例公司" {
		t.Fatalf("cancelled target must be included in failed targets, got %#v", result.FailedTargets)
	}
}

func TestFormatICPSingleTargetTimeoutErrorIsUserReadable(t *testing.T) {
	err := formatICPSingleTargetTimeoutError(context.DeadlineExceeded, 90*time.Second)
	if err == nil || err.Error() != "单目标查询超时（已等待 1m30s）" {
		t.Fatalf("expected readable single-target timeout, got %v", err)
	}

	other := errors.New("upstream failed")
	if got := formatICPSingleTargetTimeoutError(other, time.Second); got != other {
		t.Fatalf("non-timeout errors must pass through, got %v", got)
	}
}

func TestRunICPQueryHonorsConcurrencyForCompanyTargets(t *testing.T) {
	oldCompanyQuery := queryCompanyWebsiteRecords
	defer func() { queryCompanyWebsiteRecords = oldCompanyQuery }()

	var inflight int32
	var maxInflight int32
	queryCompanyWebsiteRecords = func(ctx context.Context, task icpQueryTask) ([]ICPQueryRecord, error) {
		current := atomic.AddInt32(&inflight, 1)
		for {
			maxSeen := atomic.LoadInt32(&maxInflight)
			if current <= maxSeen || atomic.CompareAndSwapInt32(&maxInflight, maxSeen, current) {
				break
			}
		}
		defer atomic.AddInt32(&inflight, -1)

		select {
		case <-time.After(60 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []ICPQueryRecord{{Domain: task.Original + ".example", UnitName: task.Original}}, nil
	}

	result, err := RunICPQuery(context.Background(), ICPQueryOptions{
		Query:       "公司A\n公司B\n公司C\n公司D",
		QueryType:   "company",
		Concurrency: 3,
		Timeout:     time.Second,
	})
	if err != nil {
		t.Fatalf("RunICPQuery error: %v", err)
	}
	if result == nil || len(result.Records) != 4 {
		t.Fatalf("expected all company targets to complete, got %#v", result)
	}
	if atomic.LoadInt32(&maxInflight) != 3 {
		t.Fatalf("company targets must honor configured concurrency=3, max inflight=%d", maxInflight)
	}
}
