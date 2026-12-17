package port

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/utils"
)

// PortResult 端口扫描结果
type PortResult struct {
	IP        string    `json:"ip"`        // IP地址
	Port      int       `json:"port"`      // 端口号
	Protocol  string    `json:"protocol"`  // 协议类型(TCP/UDP)
	Status    string    `json:"status"`    // 状态(open/closed/filtered)
	Service   string    `json:"service"`   // 识别的服务
	Banner    string    `json:"banner"`    // 服务Banner
	Latency   int64     `json:"latency"`   // 响应延迟(毫秒)
	Timestamp time.Time `json:"timestamp"` // 扫描时间
}

// ScanType 扫描类型
type ScanType string

const (
	ScanTypeCommonWeb ScanType = "common_web" // 常见Web端口
	ScanTypeCustom    ScanType = "custom"     // 自定义端口
	ScanTypeFull      ScanType = "full"       // 全端口
)

// ScanOptions 端口扫描选项
type ScanOptions struct {
	Type        ScanType `json:"type"`         // 扫描类型
	CustomPorts []int    `json:"custom_ports"` // 自定义端口列表
	Timeout     int      `json:"timeout"`      // 超时时间(秒)
	Threads     int      `json:"threads"`      // 线程数
	BannerGrab  bool     `json:"banner_grab"`  // 是否获取Banner
	ScanUDP     bool     `json:"scan_udp"`     // 是否扫描UDP端口
	AliveOnly   bool     `json:"alive_only"`   // 只测活，不抓Banner
}

// Scanner 端口扫描器
type Scanner struct {
	options ScanOptions
}

// NewScanner 创建新的端口扫描器
func NewScanner(options ScanOptions) *Scanner {
	// 设置默认值
	if options.Timeout <= 0 {
		options.Timeout = 3
	}
	if options.Threads <= 0 {
		options.Threads = 100
	}

	return &Scanner{
		options: options,
	}
}

// Scan 扫描指定IP的端口
func (s *Scanner) Scan(ctx context.Context, ip string) ([]PortResult, error) {
	timeoutDuration := time.Duration(s.options.Timeout) * time.Second
	tcpDialer, proxyDecision, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      timeoutDuration,
	})
	if err != nil {
		return nil, err
	}
	if s.options.ScanUDP && proxyDecision.UseProxy {
		return nil, fmt.Errorf("端口扫描启用了 UDP 探测；代理池模式下 UDP/ICMP 暂不能通过 HTTP/SOCKS 代理转发，已阻止直连以避免暴露真实IP")
	}
	ports := s.getPortsToScan()

	var results []PortResult
	var mutex sync.Mutex
	semaphore := make(chan struct{}, s.options.Threads)
	var wg sync.WaitGroup

	for _, port := range ports {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
			wg.Add(1)
			semaphore <- struct{}{}

			go func(port int) {
				defer func() {
					<-semaphore
					wg.Done()
				}()

				if s.options.AliveOnly {
					// 只测活
					if alive := checkTCPAlive(ctx, ip, port, tcpDialer); alive {
						mutex.Lock()
						results = append(results, PortResult{
							IP: ip, Port: port, Protocol: "tcp", Status: "open", Timestamp: time.Now(),
						})
						mutex.Unlock()
					}
					return
				}

				if result, open := s.scanTCPPort(ctx, ip, port, tcpDialer); open {
					mutex.Lock()
					results = append(results, result)
					mutex.Unlock()
				}

				if s.options.ScanUDP {
					if result, open := s.scanUDPPort(ctx, ip, port); open {
						mutex.Lock()
						results = append(results, result)
						mutex.Unlock()
					}
				}
			}(port)
		}
	}

	wg.Wait()
	close(semaphore)
	return results, nil
}

// getPortsToScan 根据扫描类型获取要扫描的端口列表
func (s *Scanner) getPortsToScan() []int {
	switch s.options.Type {
	case ScanTypeCommonWeb:
		// 返回常见Web端口
		return []int{80, 81, 443, 8080, 8081, 8443, 8888, 9090}
	case ScanTypeCustom:
		// 返回自定义端口
		return s.options.CustomPorts
	case ScanTypeFull:
		// 全端口扫描(1-65535)
		ports := make([]int, 65535)
		for i := 1; i <= 65535; i++ {
			ports[i-1] = i
		}
		return ports
	default:
		// 默认返回最常见的端口 - 只扫描80和443以减少输出
		return []int{80, 443}
	}
}

// scanTCPPort 扫描单个TCP端口
func (s *Scanner) scanTCPPort(ctx context.Context, ip string, port int, dialer *utils.ManagedTCPDialer) (PortResult, bool) {
	result := PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		Status:    "closed",
		Timestamp: time.Now(),
	}

	// 创建带超时的TCP连接
	startTime := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	result.Latency = time.Since(startTime).Milliseconds()

	if err != nil {
		return result, false
	}
	defer conn.Close()

	result.Status = "open"

	// 获取服务和Banner信息
	if s.options.BannerGrab {
		serviceName, banner := s.grabBanner(conn)
		result.Service = serviceName
		result.Banner = banner
	}

	return result, true
}

// scanUDPPort 扫描单个UDP端口（简化版本）
func (s *Scanner) scanUDPPort(ctx context.Context, ip string, port int) (PortResult, bool) {
	result := PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "udp",
		Status:    "unknown", // UDP扫描难以确定端口状态
		Timestamp: time.Now(),
	}

	// UDP端口扫描仅模拟，实际UDP扫描更复杂
	// 此处为示例，实际应实现更复杂的UDP扫描逻辑
	if port == 53 || port == 123 || port == 161 {
		result.Status = "open"
		if port == 53 {
			result.Service = "dns"
		} else if port == 123 {
			result.Service = "ntp"
		} else if port == 161 {
			result.Service = "snmp"
		}
		return result, true
	}

	return result, false
}

// grabBanner 尝试获取服务Banner
func (s *Scanner) grabBanner(conn net.Conn) (string, string) {
	// 设置读取超时
	err := conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		return "", ""
	}

	// 对于一些服务，需要先发送数据才能获取Banner
	// 这里简化处理，仅尝试读取
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err != nil {
		return guessService(conn.RemoteAddr().String()), ""
	}

	banner := string(buffer[:n])
	service := identifyServiceByBanner(banner)
	return service, banner
}

// guessService 根据端口猜测服务
func guessService(address string) string {
	// 从地址中提取端口
	_, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return "unknown"
	}

	switch portStr {
	case "21":
		return "ftp"
	case "22":
		return "ssh"
	case "23":
		return "telnet"
	case "25", "465", "587":
		return "smtp"
	case "80", "8080":
		return "http"
	case "443", "8443":
		return "https"
	case "3306":
		return "mysql"
	case "5432":
		return "postgresql"
	case "1433":
		return "mssql"
	case "3389":
		return "rdp"
	default:
		return "unknown"
	}
}

// identifyServiceByBanner 根据Banner识别服务
func identifyServiceByBanner(banner string) string {
	bannerLower := strings.ToLower(strings.TrimSpace(banner))
	if bannerLower == "" {
		return "unknown"
	}

	// 基于Banner内容识别常见服务
	// 实际实现中应使用更复杂的指纹库
	switch {
	case isHTTPBanner(banner):
		return "http"
	case isSSHBanner(banner):
		return "ssh"
	case isFTPBanner(banner):
		return "ftp"
	case isSMTPBanner(banner):
		return "smtp"
	case strings.Contains(bannerLower, "mysql") || strings.Contains(bannerLower, "mariadb"):
		return "mysql"
	case strings.Contains(bannerLower, "postgresql"):
		return "postgresql"
	case strings.Contains(bannerLower, "redis"):
		return "redis"
	case strings.Contains(bannerLower, "mongodb") || strings.Contains(bannerLower, "ismaster") || strings.Contains(bannerLower, "maxwireversion"):
		return "mongodb"
	case strings.Contains(bannerLower, "elasticsearch") || strings.Contains(bannerLower, "lucene_version"):
		return "elasticsearch"
	case strings.Contains(bannerLower, "zookeeper"):
		return "zookeeper"
	case strings.Contains(bannerLower, "rabbitmq") || strings.Contains(bannerLower, "amqp"):
		return "rabbitmq"
	default:
		return "unknown"
	}
}

// 检测不同服务的Banner特征
func isHTTPBanner(banner string) bool {
	return hasAnyPrefix(banner, "HTTP/1.", "HTTP/2")
}

func isSSHBanner(banner string) bool {
	return hasAnyPrefix(banner, "SSH-1.", "SSH-2.0")
}

func isFTPBanner(banner string) bool {
	return hasAnyPrefix(banner, "220 ", "FTP")
}

func isSMTPBanner(banner string) bool {
	return hasAnyPrefix(banner, "220 ", "SMTP", "ESMTP")
}

// hasAnyPrefix 检查字符串是否以任意给定前缀开始
func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// checkTCPAlive 只判断端口是否存活
func checkTCPAlive(ctx context.Context, ip string, port int, dialer *utils.ManagedTCPDialer) bool {
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
