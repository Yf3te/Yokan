package assets

import (
	"context"
	"strings"
	"testing"
	"time"

	"yokantest2/internal/utils"
)

func TestNewSubdomainHTTPClientFailsClosedWhenPoolHasNoUsableProxy(t *testing.T) {
	client := newSubdomainHTTPClientWithConfig(time.Second, &utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassSubdomain): true,
			},
		},
	})

	_, err := client.Get("http://example.com/should-not-go-direct")
	if err == nil {
		t.Fatal("subdomain client must fail closed when the enabled pool has no usable proxy")
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDomainCollectionConcurrencyScalesWithDomainCount(t *testing.T) {
	collector := &SubdomainCollector{BruteConcurrency: 50}

	cases := []struct {
		name    string
		domains int
		want    int
	}{
		{name: "single", domains: 1, want: 1},
		{name: "two domains no longer serial", domains: 2, want: 2},
		{name: "small batch", domains: 4, want: 4},
		{name: "larger batch", domains: 10, want: 6},
		{name: "large batch capped", domains: 20, want: 8},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := collector.domainCollectionConcurrency(tc.domains); got != tc.want {
				t.Fatalf("domainCollectionConcurrency(%d)=%d, want %d", tc.domains, got, tc.want)
			}
		})
	}
}

func TestDomainCollectionConcurrencyUsesHigherThreadBudgets(t *testing.T) {
	collector := &SubdomainCollector{BruteConcurrency: 200}

	cases := []struct {
		domains int
		want    int
	}{
		{domains: 2, want: 2},
		{domains: 4, want: 4},
		{domains: 10, want: 6},
		{domains: 20, want: 8},
	}

	for _, tc := range cases {
		if got := collector.domainCollectionConcurrency(tc.domains); got != tc.want {
			t.Fatalf("domainCollectionConcurrency(%d)=%d, want %d", tc.domains, got, tc.want)
		}
	}
}

func TestSourceConcurrencyIsBounded(t *testing.T) {
	collector := &SubdomainCollector{BruteConcurrency: 200}
	if got := collector.sourceConcurrency(100, 20); got != 24 {
		t.Fatalf("sourceConcurrency should cap worker pool at 24, got %d", got)
	}

	collector.BruteConcurrency = 8
	if got := collector.sourceConcurrency(20, 14); got != 8 {
		t.Fatalf("sourceConcurrency should respect BruteConcurrency cap, got %d", got)
	}
}

func TestCollectSubdomainsMultiContextReturnsImmediatelyWhenCancelled(t *testing.T) {
	collector := &SubdomainCollector{BruteConcurrency: 50}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, err := collector.CollectSubdomainsMultiContext(ctx, []string{"example.com", "example.org"}, 0, nil, nil)
	if err == nil {
		t.Fatal("expected cancelled context error")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("cancelled collection took too long: %s", elapsed)
	}
}
