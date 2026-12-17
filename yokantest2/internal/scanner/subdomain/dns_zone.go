package subdomain

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
	"yokantest2/internal/utils"
)

// ZoneTransferScanner DNS区域传送和NSEC遍历扫描器
type ZoneTransferScanner struct {
	timeout      time.Duration
	progressChan chan ProgressUpdate
	maxNSECIter  int // NSEC遍历最大迭代次数
	initErr      error
}

// NewZoneTransferScanner 创建区域传送扫描器
func NewZoneTransferScanner(timeout time.Duration, progressChan chan ProgressUpdate) *ZoneTransferScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &ZoneTransferScanner{
		timeout:      timeout,
		progressChan: progressChan,
		maxNSECIter:  10000,
		initErr:      utils.EnsureRawDirectDialAllowed(nil, utils.ProxyClassSubdomain, "DNS区域传送/NSEC探测"),
	}
}

// Scan 执行DNS区域传送和NSEC遍历扫描
func (z *ZoneTransferScanner) Scan(ctx context.Context, domain string) []SubdomainResult {
	var results []SubdomainResult
	if z.initErr != nil {
		fmt.Printf("⚠️ [Subdomain] %v\n", z.initErr)
		return results
	}
	seen := make(map[string]bool)

	// 1. 解析NS记录
	nsServers, err := z.resolveNS(domain)
	if err != nil {
		fmt.Printf("⚠️ 解析NS记录失败: %v\n", err)
		return results
	}
	fmt.Printf("📡 发现 %d 个NS服务器: %v\n", len(nsServers), nsServers)

	// 2. 对每个NS尝试AXFR区域传送
	for _, ns := range nsServers {
		if ctx.Err() != nil {
			break
		}
		axfrResults, err := z.tryAXFR(ctx, domain, ns)
		if err != nil {
			fmt.Printf("  ⚠️ AXFR %s 失败: %v\n", ns, err)
			continue
		}
		if len(axfrResults) > 0 {
			fmt.Printf("  🎉 AXFR %s 成功! 获取 %d 条记录\n", ns, len(axfrResults))
			for _, r := range axfrResults {
				key := strings.ToLower(r.Domain)
				if !seen[key] {
					seen[key] = true
					results = append(results, r)
				}
			}
			break // AXFR成功一个就够了
		}
	}

	// 3. 如果AXFR全部失败，尝试NSEC遍历
	if len(results) == 0 && ctx.Err() == nil {
		fmt.Printf("🔄 AXFR全部失败，尝试NSEC遍历...\n")
		nsecResults := z.walkNSEC(ctx, domain, nsServers)
		for _, r := range nsecResults {
			key := strings.ToLower(r.Domain)
			if !seen[key] {
				seen[key] = true
				results = append(results, r)
			}
		}
	}

	fmt.Printf("✅ DNS区域探测完成，发现 %d 个子域名\n", len(results))
	return results
}

// resolveNS 解析目标域名的NS记录
func (z *ZoneTransferScanner) resolveNS(domain string) ([]string, error) {
	c := new(dns.Client)
	c.Timeout = z.timeout

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeNS)
	m.RecursionDesired = true

	r, _, err := c.Exchange(m, "8.8.8.8:53")
	if err != nil {
		return nil, fmt.Errorf("NS查询失败: %v", err)
	}

	var servers []string
	for _, ans := range r.Answer {
		if ns, ok := ans.(*dns.NS); ok {
			server := strings.TrimSuffix(ns.Ns, ".") + ":53"
			servers = append(servers, server)
		}
	}

	if len(servers) == 0 {
		return nil, fmt.Errorf("未找到NS记录")
	}
	return servers, nil
}

// tryAXFR 尝试对指定NS服务器进行区域传送
func (z *ZoneTransferScanner) tryAXFR(ctx context.Context, domain string, nsServer string) ([]SubdomainResult, error) {
	t := new(dns.Transfer)
	t.DialTimeout = z.timeout
	t.ReadTimeout = z.timeout

	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(domain))

	ch, err := t.In(m, nsServer)
	if err != nil {
		return nil, fmt.Errorf("AXFR连接失败: %v", err)
	}

	var results []SubdomainResult
	seen := make(map[string]bool)
	domainLower := strings.ToLower(domain)

	for envelope := range ch {
		if envelope.Error != nil {
			if len(results) > 0 {
				break // 已有部分结果，不算失败
			}
			return nil, fmt.Errorf("AXFR传输错误: %v", envelope.Error)
		}
		for _, rr := range envelope.RR {
			name := strings.ToLower(strings.TrimSuffix(rr.Header().Name, "."))
			if name == "" || seen[name] {
				continue
			}
			// 必须属于目标域名
			if name != domainLower && !strings.HasSuffix(name, "."+domainLower) {
				continue
			}

			var ips []string
			switch v := rr.(type) {
			case *dns.A:
				ips = []string{v.A.String()}
			case *dns.AAAA:
				ips = []string{v.AAAA.String()}
			case *dns.CNAME, *dns.MX, *dns.NS:
				// 无IP但域名有效
			default:
				continue
			}

			seen[name] = true
			results = append(results, SubdomainResult{
				Domain:    name,
				IP:        ips,
				Source:    "AXFR",
				IsActive:  len(ips) > 0,
				Timestamp: time.Now(),
			})
		}
	}
	return results, nil
}

// walkNSEC 通过NSEC记录遍历DNS区域
func (z *ZoneTransferScanner) walkNSEC(ctx context.Context, domain string, nsServers []string) []SubdomainResult {
	var results []SubdomainResult
	seen := make(map[string]bool)
	domainLower := strings.ToLower(domain)
	fqdn := dns.Fqdn(domain)

	// 选择第一个可用的NS服务器
	server := "8.8.8.8:53"
	if len(nsServers) > 0 {
		server = nsServers[0]
	}

	// 从域名本身开始遍历
	currentName := fqdn
	iterations := 0

	c := new(dns.Client)
	c.Timeout = z.timeout

	for iterations < z.maxNSECIter {
		if ctx.Err() != nil {
			break
		}
		iterations++

		// 查询一个不存在的名称以触发NSEC响应
		m := new(dns.Msg)
		m.SetQuestion(currentName, dns.TypeA)
		m.SetEdns0(4096, true) // 启用DNSSEC

		r, _, err := c.Exchange(m, server)
		if err != nil {
			break
		}

		// 在Authority段中查找NSEC记录
		foundNext := false
		for _, rr := range r.Ns {
			nsec, ok := rr.(*dns.NSEC)
			if !ok {
				// 检测NSEC3（哈希版本，无法直接遍历）
				if _, isNSEC3 := rr.(*dns.NSEC3); isNSEC3 {
					fmt.Printf("  ⚠️ 检测到NSEC3（哈希），无法直接遍历\n")
					return results
				}
				continue
			}

			nextName := strings.ToLower(strings.TrimSuffix(nsec.NextDomain, "."))
			ownerName := strings.ToLower(strings.TrimSuffix(nsec.Header().Name, "."))

			// 记录owner域名
			if ownerName != "" && !seen[ownerName] {
				if ownerName == domainLower || strings.HasSuffix(ownerName, "."+domainLower) {
					seen[ownerName] = true
					results = append(results, SubdomainResult{
						Domain:    ownerName,
						Source:    "NSECWalk",
						IsActive:  false,
						Timestamp: time.Now(),
					})
				}
			}

			// 检查是否回到起点（遍历完成）
			if nextName == strings.TrimSuffix(fqdn, ".") || nextName == "" {
				return results
			}

			currentName = dns.Fqdn(nextName)
			foundNext = true
			break
		}

		if !foundNext {
			break // 没有NSEC记录，停止遍历
		}
	}

	if iterations >= z.maxNSECIter {
		fmt.Printf("  ⚠️ NSEC遍历达到最大迭代次数 %d\n", z.maxNSECIter)
	}
	return results
}
