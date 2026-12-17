package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLookupDNSRecordsViaDoHClientAggregatesCommonRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/dns-json" {
			t.Fatalf("unexpected accept header: %q", got)
		}
		name := r.URL.Query().Get("name")
		qtype := r.URL.Query().Get("type")
		if name != "example.com" {
			t.Fatalf("unexpected name: %s", name)
		}
		w.Header().Set("Content-Type", "application/dns-json")
		switch qtype {
		case "A":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"203.0.113.10"}]}`)
		case "AAAA":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":28,"TTL":60,"data":"2001:db8::10"}]}`)
		case "CNAME":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"www.example.com.","type":5,"TTL":60,"data":"edge.example.net."}]}`)
		case "MX":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":15,"TTL":60,"data":"10 mail.example.com."}]}`)
		case "TXT":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":16,"TTL":60,"data":"\"v=spf1 -all\""}]}`)
		default:
			fmt.Fprint(w, `{"Status":0}`)
		}
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lookup, err := lookupDNSRecordsViaDoHClient(ctx, server.Client(), []string{server.URL}, "example.com")
	if err != nil {
		t.Fatalf("DoH lookup failed: %v", err)
	}
	if lookup.Via != "proxy_doh" {
		t.Fatalf("lookup via = %q", lookup.Via)
	}
	if got := lookup.Records["A"]; len(got) != 1 || got[0] != "203.0.113.10" {
		t.Fatalf("unexpected A records: %#v", got)
	}
	if got := lookup.Records["CNAME"]; len(got) != 1 || got[0] != "edge.example.net" {
		t.Fatalf("unexpected CNAME records: %#v", got)
	}
	if got := lookup.Records["MX"]; len(got) != 1 || got[0] != "mail.example.com (优先级:10)" {
		t.Fatalf("unexpected MX records: %#v", got)
	}
	if got := lookup.Records["TXT"]; len(got) != 1 || got[0] != "v=spf1 -all" {
		t.Fatalf("unexpected TXT records: %#v", got)
	}
}

func TestLookupDNSRecordsViaDoHClientFallsBackToReachableEndpoint(t *testing.T) {
	failed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "blocked", http.StatusBadGateway)
	}))
	defer failed.Close()

	reachable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		if r.URL.Query().Get("type") == "A" {
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"203.0.113.20"}]}`)
			return
		}
		fmt.Fprint(w, `{"Status":0}`)
	}))
	defer reachable.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lookup, err := lookupDNSRecordsViaDoHClient(
		ctx,
		reachable.Client(),
		[]string{failed.URL, reachable.URL},
		"example.com",
	)
	if err != nil {
		t.Fatalf("DoH fallback lookup failed: %v", err)
	}
	if got := lookup.Records["A"]; len(got) != 1 || got[0] != "203.0.113.20" {
		t.Fatalf("unexpected fallback A records: %#v", got)
	}
}

func TestResolveDNSDomainResultDoesNotBlockDNSOnAliveFailure(t *testing.T) {
	resolverCalled := false
	aliveCalled := false

	item := resolveDNSDomainResult(
		"example.com",
		time.Second,
		http.DefaultClient,
		func(timeout time.Duration, domain string) map[string]interface{} {
			resolverCalled = true
			if domain != "example.com" {
				t.Fatalf("resolver domain=%q", domain)
			}
			return map[string]interface{}{
				"records": map[string][]string{
					"A": {"203.0.113.10"},
				},
				"resolved_by": "proxy_doh",
				"cdn_info": map[string]interface{}{
					"is_cdn":       false,
					"cdn_vendor":   "",
					"real_ips":     []string{},
					"verified_ips": []string{},
					"methods":      []string{},
				},
			}
		},
		func(context.Context, *http.Client, string) (bool, int, string) {
			aliveCalled = true
			return false, 0, ""
		},
	)

	if !resolverCalled {
		t.Fatal("resolver should run before/independent of HTTP alive check")
	}
	if !aliveCalled {
		t.Fatal("alive check should still run as metadata")
	}
	if item.result["ip"] != "203.0.113.10" {
		t.Fatalf("ip=%#v, want resolved IP despite alive failure; item=%#v", item.result["ip"], item)
	}
	if item.result["is_alive"] != false {
		t.Fatalf("is_alive=%#v, want false metadata", item.result["is_alive"])
	}
	if item.result["resolved_by"] != "proxy_doh" {
		t.Fatalf("resolved_by=%#v", item.result["resolved_by"])
	}
	if item.outputLine != "203.0.113.10 <- example.com" {
		t.Fatalf("outputLine=%q", item.outputLine)
	}
}
