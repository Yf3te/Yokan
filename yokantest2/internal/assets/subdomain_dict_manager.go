package assets

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yokantest2/internal/utils"
)

// SubdomainDict 子域名字典（TXT格式）
type SubdomainDict struct {
	dictPath     string
	prefixes     map[string]bool // 使用map去重
	mu           sync.RWMutex
	learnedCount int // 学习到的前缀数量
	totalCount   int // 总前缀数量
}

// NewSubdomainDict 创建或加载子域名字典
func NewSubdomainDict(dictPath string) (*SubdomainDict, error) {
	dict := &SubdomainDict{
		dictPath: dictPath,
		prefixes: make(map[string]bool),
	}

	// 尝试加载现有字典
	if _, err := os.Stat(dictPath); err == nil {
		if err := dict.Load(); err != nil {
			return nil, fmt.Errorf("加载字典失败: %v", err)
		}
		fmt.Printf("✅ 加载子域名字典: %s, 总计=%d个前缀\n", dictPath, dict.totalCount)
	} else {
		// 字典不存在，创建默认字典
		fmt.Printf("⚠️ 字典文件不存在: %s，将创建新字典\n", dictPath)
	}

	return dict, nil
}

// Load 从TXT文件加载字典
func (d *SubdomainDict) Load() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	file, err := os.Open(d.dictPath)
	if err != nil {
		return err
	}
	defer file.Close()

	d.prefixes = make(map[string]bool)
	scanner := bufio.NewScanner(file)
	inLearnedSection := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// 跳过空行和注释
		if line == "" || strings.HasPrefix(line, "#") {
			// 检测是否进入学习区域
			if strings.Contains(line, "自动学习的前缀") {
				inLearnedSection = true
			}
			continue
		}

		// 将前缀加入map（自动去重）
		prefix := strings.ToLower(line)
		d.prefixes[prefix] = true

		// 统计学习到的前缀
		if inLearnedSection {
			d.learnedCount++
		}
	}

	d.totalCount = len(d.prefixes)

	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}

// Save 保存字典到TXT文件（追加新学习的前缀）
func (d *SubdomainDict) Save(newPrefixes []string) error {
	if len(newPrefixes) == 0 {
		return nil // 没有新前缀，不需要保存
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// 以追加模式打开文件
	file, err := os.OpenFile(d.dictPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := bufio.NewWriter(file)

	// 写入新学习的前缀
	for _, prefix := range newPrefixes {
		_, err := writer.WriteString(prefix + "\n")
		if err != nil {
			return err
		}
	}

	return writer.Flush()
}

// LearnFromSubdomains 从收集到的子域名中学习新前缀
func (d *SubdomainDict) LearnFromSubdomains(subdomains []string, baseDomain string) (int, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	var newPrefixes []string

	// 从每个子域名中提取前缀
	for _, subdomain := range subdomains {
		prefix := extractPrefix(subdomain, baseDomain)
		if prefix == "" {
			continue // 跳过无效前缀
		}

		lowerPrefix := strings.ToLower(prefix)

		// 如果是新前缀，添加到学习列表
		if !d.prefixes[lowerPrefix] {
			d.prefixes[lowerPrefix] = true
			newPrefixes = append(newPrefixes, prefix)
			d.learnedCount++
			d.totalCount++
		}
	}

	return len(newPrefixes), newPrefixes
}

// extractPrefix 从子域名中提取前缀
// 例如: "www.example.com" + "example.com" => "www"
//
//	"mail.cn.example.com" + "example.com" => "mail.cn"
func extractPrefix(subdomain, baseDomain string) string {
	subdomain = strings.ToLower(strings.TrimSpace(subdomain))
	baseDomain = strings.ToLower(strings.TrimSpace(baseDomain))

	// 确保子域名以基础域名结尾
	if !strings.HasSuffix(subdomain, "."+baseDomain) {
		return ""
	}

	// 移除基础域名部分，得到前缀
	prefix := strings.TrimSuffix(subdomain, "."+baseDomain)
	prefix = strings.TrimSpace(prefix)

	// 验证前缀有效性
	if prefix == "" || strings.Contains(prefix, " ") {
		return ""
	}

	return prefix
}

// GetAllPrefixes 获取所有前缀
func (d *SubdomainDict) GetAllPrefixes() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()

	prefixes := make([]string, 0, len(d.prefixes))
	for prefix := range d.prefixes {
		prefixes = append(prefixes, prefix)
	}

	return prefixes
}

// GetStats 获取字典统计信息
func (d *SubdomainDict) GetStats() string {
	d.mu.RLock()
	defer d.mu.RUnlock()

	commonCount := d.totalCount - d.learnedCount
	return fmt.Sprintf("字典: 常用=%d, 学习=%d, 总计=%d", commonCount, d.learnedCount, d.totalCount)
}

// EnumerateSubdomains 使用字典枚举子域名（DNS爆破）- 高速优化版
func (d *SubdomainDict) EnumerateSubdomains(baseDomain string, maxConcurrency int) ([]string, error) {
	if err := utils.EnsureRawDirectDialAllowed(nil, utils.ProxyClassSubdomain, "字典子域名DNS枚举"); err != nil {
		return nil, err
	}
	prefixes := d.GetAllPrefixes()
	startTime := time.Now()

	fmt.Printf("🔍 开始DNS枚举: 使用%d个前缀字典对 %s 进行爆破\n", len(prefixes), baseDomain)
	fmt.Printf("   原理: 对每个前缀进行DNS A记录查询，能解析到IP的即为有效子域名\n")
	fmt.Printf("   并发数: %d个协程同时查询（高速模式）\n", maxConcurrency)

	var (
		mu              sync.Mutex
		wg              sync.WaitGroup
		validSubdomains []string
		semaphore       = make(chan struct{}, maxConcurrency)
		tested          int64 // 使用atomic原子操作
		found           int64
	)

	// 使用自定义DNS Resolver，设置超时为2秒
	resolver := &net.Resolver{
		PreferGo: true, // 使用Go原生DNS解析器
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 2 * time.Second, // DNS查询超时2秒
			}
			return d.DialContext(ctx, network, address)
		},
	}

	for _, prefix := range prefixes {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()

			semaphore <- struct{}{} // 获取信号量
			defer func() { <-semaphore }()

			subdomain := p + "." + baseDomain

			// 执行DNS查询验证子域名是否存在（带超时）
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			// 使用自定义resolver进行DNS查询
			if isSubdomainValidFast(ctx, resolver, subdomain) {
				mu.Lock()
				validSubdomains = append(validSubdomains, subdomain)
				currentFound := len(validSubdomains)
				mu.Unlock()

				atomic.AddInt64(&found, 1)
				// 实时显示发现的子域名
				fmt.Printf("  ✅ 发现 [%d]: %s\n", currentFound, subdomain)
			}

			// 原子操作更新进度（无需锁）
			currentTested := atomic.AddInt64(&tested, 1)
			currentFound := atomic.LoadInt64(&found)

			// 每100个或完成时显示进度
			if currentTested%100 == 0 || int(currentTested) == len(prefixes) {
				elapsed := time.Since(startTime).Seconds()
				speed := float64(currentTested) / elapsed
				fmt.Printf("   📊 进度: %d/%d (%.1f%%) | 已发现: %d个 | 速度: %.0f查询/秒\n",
					currentTested, len(prefixes), float64(currentTested)/float64(len(prefixes))*100,
					currentFound, speed)
			}
		}(prefix)
	}

	wg.Wait()

	elapsed := time.Since(startTime).Seconds()
	avgSpeed := float64(len(prefixes)) / elapsed
	fmt.Printf("✅ DNS枚举完成: 测试了%d个前缀，发现 %d 个有效子域名\n", len(prefixes), len(validSubdomains))
	fmt.Printf("   ⚡ 总耗时: %.2f秒 | 平均速度: %.0f查询/秒\n", elapsed, avgSpeed)
	return validSubdomains, nil
}

// isSubdomainValidFast 高速DNS查询验证（带超时和自定义resolver）
func isSubdomainValidFast(ctx context.Context, resolver *net.Resolver, subdomain string) bool {
	// 使用自定义resolver进行DNS查询，支持超时控制
	addrs, err := resolver.LookupHost(ctx, subdomain)

	if err != nil {
		// DNS查询失败，子域名不存在或超时
		return false
	}

	// 查询成功且有至少一个IP地址，说明子域名存在
	return len(addrs) > 0
}

// isSubdomainValid 验证子域名是否存在（通过DNS查询）- 普通版本
// 工作原理：
// 1. 使用 net.LookupHost 对子域名进行DNS A记录查询
// 2. 如果能解析到IP地址，说明该子域名存在
// 3. 如果查询失败（NXDOMAIN等），说明该子域名不存在
func isSubdomainValid(subdomain string) bool {
	// 使用标准库的 net.LookupHost 进行DNS查询
	// 这个函数会查询DNS A记录，返回对应的IP地址列表
	addrs, err := net.LookupHost(subdomain)

	if err != nil {
		// DNS查询失败，子域名不存在或网络错误
		return false
	}

	// 查询成功且有至少一个IP地址，说明子域名存在
	if len(addrs) > 0 {
		// 可选：记录第一次发现的子域名和对应IP（调试用）
		// fmt.Printf("  ✅ 发现: %s → %s\n", subdomain, addrs[0])
		return true
	}

	return false
}
