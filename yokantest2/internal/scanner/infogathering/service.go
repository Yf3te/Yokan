package infogathering

import (
	"context"
	"strconv"
	"sync"
	"time"

	"yokantest2/internal/scanner/active"
	"yokantest2/internal/scanner/fingerprint"
	"yokantest2/internal/scanner/hostcollision"
	"yokantest2/internal/scanner/port"
	"yokantest2/internal/scanner/subdomain"
)

// GatheringOptions 信息收集选项
type GatheringOptions struct {
	// 基本选项
	Threads    int    `json:"threads"`     // 线程数
	Timeout    int    `json:"timeout"`     // 超时时间(秒)
	OutputFile string `json:"output_file"` // 输出文件

	// 输入类型选项
	InputType string `json:"input_type"` // 输入类型(company/domain/ip)

	// 子域名枚举选项
	EnableSubdomain bool                  `json:"enable_subdomain"` // 启用子域名枚举
	SubdomainOpts   subdomain.ScanOptions `json:"subdomain_opts"`

	// 端口扫描选项
	EnablePortScan bool             `json:"enable_port_scan"` // 启用端口扫描
	PortScanOpts   port.ScanOptions `json:"port_scan_opts"`

	// URL测活选项
	EnableAliveCheck bool                `json:"enable_alive_check"` // 启用存活检测
	AliveCheckOpts   active.CheckOptions `json:"alive_check_opts"`

	// 指纹识别选项
	EnableFingerprint bool                         `json:"enable_fingerprint"` // 启用指纹识别
	FingerprintOpts   fingerprint.DetectionOptions `json:"fingerprint_opts"`

	// Host碰撞选项
	EnableHostCollision bool                      `json:"enable_host_collision"` // 启用Host碰撞
	HostCollisionOpts   hostcollision.ScanOptions `json:"host_collision_opts"`

	// 搜索引擎选项
	UseSearchEngines bool     `json:"use_search_engines"` // 是否使用搜索引擎
	Engines          []string `json:"engines"`            // 要使用的搜索引擎列表
}

// GatheringResult 信息收集结果
type GatheringResult struct {
	StartTime  time.Time `json:"start_time"`  // 开始时间
	EndTime    time.Time `json:"end_time"`    // 结束时间
	InputType  string    `json:"input_type"`  // 输入类型
	InputValue string    `json:"input_value"` // 输入值

	// 域名相关结果
	Domains []subdomain.SubdomainResult `json:"domains,omitempty"` // 域名列表

	// IP相关结果
	IPs   []string                     `json:"ips,omitempty"`   // IP列表
	Ports map[string][]port.PortResult `json:"ports,omitempty"` // 端口结果，按IP分组

	// URL相关结果
	URLs            []string                `json:"urls,omitempty"`              // URL列表
	AliveURLs       []active.URLCheckResult `json:"alive_urls,omitempty"`        // 存活URL结果
	StatusCode200   []active.URLCheckResult `json:"status_code_200,omitempty"`   // 状态码为200的URL
	StatusCodeOther []active.URLCheckResult `json:"status_code_other,omitempty"` // 状态码非200的URL

	// 指纹结果
	Fingerprints map[string][]fingerprint.Fingerprint `json:"fingerprints,omitempty"` // 指纹结果，按URL分组

	// Host碰撞结果
	HostCollisions []hostcollision.CollisionResult `json:"host_collisions,omitempty"` // Host碰撞结果

	// 资产总结
	TotalDomains   int `json:"total_domains"`    // 域名总数
	TotalIPs       int `json:"total_ips"`        // IP总数
	TotalURLs      int `json:"total_urls"`       // URL总数
	TotalAliveURLs int `json:"total_alive_urls"` // 存活URL总数
}

// GatheringProgress 信息收集进度
type GatheringProgress struct {
	CurrentStage    string    `json:"current_stage"`    // 当前阶段
	CurrentProgress float64   `json:"current_progress"` // 当前进度(0-100)
	CurrentMessage  string    `json:"current_message"`  // 当前消息
	TotalProgress   float64   `json:"total_progress"`   // 总进度(0-100)
	Finished        bool      `json:"finished"`         // 是否完成
	StartTime       time.Time `json:"start_time"`       // 开始时间
}

// Service 信息收集服务
type Service struct {
	options              GatheringOptions
	subdomainScanner     *subdomain.Scanner
	portScanner          *port.Scanner
	aliveChecker         *active.Checker
	fingerprintDetector  *fingerprint.Detector
	hostCollisionScanner *hostcollision.Scanner
}

// NewService 创建新的信息收集服务
func NewService(options GatheringOptions) (*Service, error) {
	// 创建子域名扫描器
	subdomainScanner := subdomain.NewScanner(options.SubdomainOpts)

	// 创建端口扫描器
	portScanner := port.NewScanner(options.PortScanOpts)

	// 创建存活检测器
	aliveChecker := active.NewChecker(options.AliveCheckOpts)

	// 创建指纹识别器
	fingerprintDetector, err := fingerprint.NewDetector(options.FingerprintOpts)
	if err != nil {
		return nil, err
	}

	// 创建Host碰撞扫描器
	hostCollisionScanner := hostcollision.NewScanner(options.HostCollisionOpts)

	return &Service{
		options:              options,
		subdomainScanner:     subdomainScanner,
		portScanner:          portScanner,
		aliveChecker:         aliveChecker,
		fingerprintDetector:  fingerprintDetector,
		hostCollisionScanner: hostCollisionScanner,
	}, nil
}

// Gather 执行信息收集
func (s *Service) Gather(ctx context.Context, input string) (*GatheringResult, error) {
	result := &GatheringResult{
		StartTime:    time.Now(),
		InputType:    s.options.InputType,
		InputValue:   input,
		Ports:        make(map[string][]port.PortResult),
		Fingerprints: make(map[string][]fingerprint.Fingerprint),
	}

	// 根据输入类型执行不同的收集流程
	switch s.options.InputType {
	case "domain":
		err := s.gatherByDomain(ctx, input, result)
		if err != nil {
			return result, err
		}
	case "ip":
		err := s.gatherByIP(ctx, input, result)
		if err != nil {
			return result, err
		}
	}

	// 计算总计
	result.TotalDomains = len(result.Domains)
	result.TotalIPs = len(result.IPs)
	result.TotalURLs = len(result.URLs)
	result.TotalAliveURLs = len(result.AliveURLs)
	result.EndTime = time.Now()

	return result, nil
}

// gatherByDomain 根据域名收集信息
func (s *Service) gatherByDomain(ctx context.Context, domain string, result *GatheringResult) error {
	// 1. 子域名枚举
	if s.options.EnableSubdomain {
		subdomains, err := s.subdomainScanner.Scan(ctx, domain)
		if err == nil {
			result.Domains = append(result.Domains, subdomains...)

			// 提取IP地址
			for _, sub := range subdomains {
				for _, ip := range sub.IP {
					if !contains(result.IPs, ip) {
						result.IPs = append(result.IPs, ip)
					}
				}
			}

			// 为每个子域名生成HTTP和HTTPS URL
			for _, sub := range subdomains {
				httpURL := "http://" + sub.Domain
				httpsURL := "https://" + sub.Domain

				if !contains(result.URLs, httpURL) {
					result.URLs = append(result.URLs, httpURL)
				}
				if !contains(result.URLs, httpsURL) {
					result.URLs = append(result.URLs, httpsURL)
				}
			}
		}
	} else {
		// 如果不进行子域名枚举，仅添加输入的域名
		httpURL := "http://" + domain
		httpsURL := "https://" + domain

		if !contains(result.URLs, httpURL) {
			result.URLs = append(result.URLs, httpURL)
		}
		if !contains(result.URLs, httpsURL) {
			result.URLs = append(result.URLs, httpsURL)
		}
	}

	// 2. URL测活
	if s.options.EnableAliveCheck && len(result.URLs) > 0 {
		aliveURLs, err := s.aliveChecker.CheckURLs(ctx, result.URLs)
		if err == nil {
			result.AliveURLs = aliveURLs

			// 根据状态码分类
			for _, urlResult := range aliveURLs {
				if urlResult.StatusCode == 200 {
					result.StatusCode200 = append(result.StatusCode200, urlResult)
				} else if urlResult.StatusCode != 404 {
					result.StatusCodeOther = append(result.StatusCodeOther, urlResult)
				}
			}
		}
	}

	// 3. 指纹识别（针对状态码200的URL）
	if s.options.EnableFingerprint && len(result.StatusCode200) > 0 {
		var urls200 []string
		for _, urlResult := range result.StatusCode200 {
			urls200 = append(urls200, urlResult.URL)
		}

		fingerprints, err := s.fingerprintDetector.DetectURLs(ctx, urls200)
		if err == nil {
			result.Fingerprints = fingerprints
		}
	}

	// 4. 对识别出的IP进行端口扫描
	if s.options.EnablePortScan && len(result.IPs) > 0 {
		var wg sync.WaitGroup
		var mutex sync.Mutex

		for _, ip := range result.IPs {
			wg.Add(1)
			go func(ipAddr string) {
				defer wg.Done()

				portResults, err := s.portScanner.Scan(ctx, ipAddr)
				if err == nil {
					mutex.Lock()
					result.Ports[ipAddr] = portResults
					mutex.Unlock()
				}
			}(ip)
		}

		wg.Wait()
	}

	// 5. 如果启用了Host碰撞，执行碰撞测试
	if s.options.EnableHostCollision && len(result.IPs) > 0 {
		// 提取域名列表
		var domains []string
		for _, subdomain := range result.Domains {
			domains = append(domains, subdomain.Domain)
		}

		collisions, err := s.hostCollisionScanner.ScanCollision(ctx, domains, result.IPs)
		if err == nil {
			result.HostCollisions = collisions
		}
	}

	return nil
}

// gatherByIP 根据IP收集信息
func (s *Service) gatherByIP(ctx context.Context, ip string, result *GatheringResult) error {
	// 添加IP到结果
	result.IPs = append(result.IPs, ip)

	// 1. 端口扫描
	if s.options.EnablePortScan {
		portResults, err := s.portScanner.Scan(ctx, ip)
		if err == nil {
			result.Ports[ip] = portResults

			// 根据开放端口生成URL
			for _, portResult := range portResults {
				if portResult.Status == "open" {
					protocol := "http"
					if portResult.Port == 443 || portResult.Port == 8443 {
						protocol = "https"
					}

					url := protocol + "://" + ip
					if (protocol == "http" && portResult.Port != 80) || (protocol == "https" && portResult.Port != 443) {
						url += ":" + strconv.Itoa(portResult.Port)
					}

					if !contains(result.URLs, url) {
						result.URLs = append(result.URLs, url)
					}
				}
			}
		}
	} else {
		// 如果不进行端口扫描，默认添加80和443端口的URL
		httpURL := "http://" + ip
		httpsURL := "https://" + ip

		if !contains(result.URLs, httpURL) {
			result.URLs = append(result.URLs, httpURL)
		}
		if !contains(result.URLs, httpsURL) {
			result.URLs = append(result.URLs, httpsURL)
		}
	}

	// 2. URL测活
	if s.options.EnableAliveCheck && len(result.URLs) > 0 {
		aliveURLs, err := s.aliveChecker.CheckURLs(ctx, result.URLs)
		if err == nil {
			result.AliveURLs = aliveURLs

			// 根据状态码分类
			for _, urlResult := range aliveURLs {
				if urlResult.StatusCode == 200 {
					result.StatusCode200 = append(result.StatusCode200, urlResult)
				} else if urlResult.StatusCode != 404 {
					result.StatusCodeOther = append(result.StatusCodeOther, urlResult)
				}
			}
		}
	}

	// 3. 指纹识别（针对状态码200的URL）
	if s.options.EnableFingerprint && len(result.StatusCode200) > 0 {
		var urls200 []string
		for _, urlResult := range result.StatusCode200 {
			urls200 = append(urls200, urlResult.URL)
		}

		fingerprints, err := s.fingerprintDetector.DetectURLs(ctx, urls200)
		if err == nil {
			result.Fingerprints = fingerprints
		}
	}

	return nil
}

// 辅助函数：检查字符串切片是否包含指定元素
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
