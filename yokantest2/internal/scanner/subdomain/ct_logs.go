package subdomain

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

// CTLogScanner 证书透明度日志扫描器
type CTLogScanner struct {
	client       *http.Client
	progressChan chan ProgressUpdate
	initErr      error
}

// CrtShEntry crt.sh API响应条目
type CrtShEntry struct {
	IssuerCaID     int    `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
}

// NewCTLogScanner 创建证书透明度扫描器
func NewCTLogScanner(timeout time.Duration, progressChan chan ProgressUpdate) *CTLogScanner {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	baseTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 5,
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	client := &http.Client{
		Timeout:   timeout,
		Transport: baseTransport,
	}
	if err == nil {
		client.Transport = transport
	}
	return &CTLogScanner{
		client:       client,
		progressChan: progressChan,
		initErr:      err,
	}
}

// Scan 查询crt.sh证书透明度日志
func (ct *CTLogScanner) Scan(ctx context.Context, domain string) []SubdomainResult {
	if ct.initErr != nil {
		fmt.Printf("⚠️ crt.sh代理初始化失败: %v\n", ct.initErr)
		return nil
	}
	fmt.Printf("🔍 开始证书透明度查询: %s\n", domain)

	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		fmt.Printf("⚠️ 创建请求失败: %v\n", err)
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; YokanScanner/1.0)")

	resp, err := ct.client.Do(req)
	if err != nil {
		fmt.Printf("⚠️ crt.sh查询失败: %v\n", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Printf("⚠️ crt.sh返回状态码: %d\n", resp.StatusCode)
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Printf("⚠️ 读取响应失败: %v\n", err)
		return nil
	}

	var entries []CrtShEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		fmt.Printf("⚠️ 解析crt.sh响应失败: %v\n", err)
		return nil
	}

	fmt.Printf("📊 crt.sh返回 %d 条证书记录\n", len(entries))

	// 提取并去重子域名
	seen := make(map[string]bool)
	var results []SubdomainResult
	domainLower := strings.ToLower(domain)

	for _, entry := range entries {
		// 从CommonName和NameValue中提取域名
		names := ct.extractNames(entry, domainLower)
		for _, name := range names {
			if !seen[name] {
				seen[name] = true
				results = append(results, SubdomainResult{
					Domain:    name,
					Source:    "CertTransparency",
					IsActive:  false,
					Timestamp: time.Now(),
				})
			}
		}
	}

	fmt.Printf("✅ 证书透明度查询完成，发现 %d 个唯一子域名\n", len(results))
	return results
}

// extractNames 从证书条目中提取有效域名
func (ct *CTLogScanner) extractNames(entry CrtShEntry, targetDomain string) []string {
	var names []string
	seen := make(map[string]bool)

	// 合并CommonName和NameValue
	rawNames := []string{entry.CommonName}
	// NameValue可能包含多个域名，用换行/空格/逗号/分号分隔
	splitter := regexp.MustCompile(`[\n\s,;]+`)
	rawNames = append(rawNames, splitter.Split(entry.NameValue, -1)...)

	for _, raw := range rawNames {
		name := ct.cleanAndValidate(raw, targetDomain)
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

// cleanAndValidate 清理并验证域名
func (ct *CTLogScanner) cleanAndValidate(name string, targetDomain string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	// 去除通配符前缀
	name = strings.TrimPrefix(name, "*.")
	// 去除尾部点号
	name = strings.TrimSuffix(name, ".")

	if name == "" {
		return ""
	}
	// 必须是目标域名或其子域名
	if name != targetDomain && !strings.HasSuffix(name, "."+targetDomain) {
		return ""
	}
	// 过滤无效字符
	validDomain := regexp.MustCompile(`^[a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9]$`)
	if !validDomain.MatchString(name) {
		return ""
	}
	return name
}
