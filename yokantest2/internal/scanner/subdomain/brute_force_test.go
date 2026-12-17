package subdomain

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestBruteForceCancelledContextDoesNotBlockOnLargeDictionary(t *testing.T) {
	prefixes := make([]string, 50000)
	for i := range prefixes {
		prefixes[i] = fmt.Sprintf("host-%d", i)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for i := 0; i < 3; i++ {
		bruter := NewBruteForcer([]string{"127.0.0.1:53"}, 500, time.Millisecond, nil)
		start := time.Now()
		results := bruter.BruteForce(ctx, "example.com", prefixes)
		if len(results) != 0 {
			t.Fatalf("expected no results for cancelled context, got %d", len(results))
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("cancelled brute force took too long: %s", elapsed)
		}
	}
}
