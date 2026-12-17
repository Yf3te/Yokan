package proxygateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yokantest2/internal/utils"
)

type Config struct {
	Enabled      bool
	SOCKSAddr    string
	HTTPAddr     string
	HealthAddr   string
	TrafficClass utils.ProxyTrafficClass
	MaxAttempts  int
	DialTimeout  time.Duration
}

type Gateway struct {
	cfg       Config
	logger    *log.Logger
	startedAt time.Time
	listeners []net.Listener

	totalConnections  uint64
	failedConnections uint64
	upstreamFailures  uint64
	mu                sync.Mutex
	lastError         string
}

type Status struct {
	Enabled           bool     `json:"enabled"`
	SOCKSAddr         string   `json:"socks_addr"`
	HTTPAddr          string   `json:"http_addr"`
	HealthAddr        string   `json:"health_addr"`
	TrafficClass      string   `json:"traffic_class"`
	StartedAt         string   `json:"started_at,omitempty"`
	TotalConnections  uint64   `json:"total_connections"`
	FailedConnections uint64   `json:"failed_connections"`
	UpstreamFailures  uint64   `json:"upstream_failures"`
	LastError         string   `json:"last_error,omitempty"`
	UpstreamCount     int      `json:"upstream_count"`
	UpstreamPreview   []string `json:"upstream_preview,omitempty"`
}

func ConfigFromEnv() Config {
	cfg := Config{
		Enabled:      envTruthy(os.Getenv("YOKAN_PROXY_GATEWAY_ENABLED")),
		SOCKSAddr:    envDefault("YOKAN_PROXY_GATEWAY_SOCKS_ADDR", "127.0.0.1:10808"),
		HTTPAddr:     envDefault("YOKAN_PROXY_GATEWAY_HTTP_ADDR", "127.0.0.1:18080"),
		HealthAddr:   envDefault("YOKAN_PROXY_GATEWAY_HEALTH_ADDR", "127.0.0.1:18081"),
		TrafficClass: utils.ProxyClassTargetProbe,
		MaxAttempts:  envInt("YOKAN_PROXY_GATEWAY_MAX_ATTEMPTS", 20),
		DialTimeout:  time.Duration(envInt("YOKAN_PROXY_GATEWAY_DIAL_TIMEOUT_SEC", 15)) * time.Second,
	}
	if raw := strings.TrimSpace(os.Getenv("YOKAN_PROXY_GATEWAY_TRAFFIC_CLASS")); raw != "" {
		cfg.TrafficClass = utils.ProxyTrafficClass(raw)
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 1
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	return cfg
}

func StartFromEnv(ctx context.Context, logger *log.Logger) (*Gateway, error) {
	cfg := ConfigFromEnv()
	if !cfg.Enabled {
		return nil, nil
	}
	g := New(cfg, logger)
	if err := g.Start(ctx); err != nil {
		return nil, err
	}
	return g, nil
}

func New(cfg Config, logger *log.Logger) *Gateway {
	if logger == nil {
		logger = log.New(os.Stdout, "[ProxyGateway] ", log.LstdFlags)
	}
	if cfg.TrafficClass == "" {
		cfg.TrafficClass = utils.ProxyClassTargetProbe
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 1
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	return &Gateway{cfg: cfg, logger: logger, startedAt: time.Now()}
}

func (g *Gateway) Start(ctx context.Context) error {
	if !g.cfg.Enabled {
		return nil
	}
	started := 0
	if strings.TrimSpace(g.cfg.SOCKSAddr) != "" {
		ln, err := net.Listen("tcp", g.cfg.SOCKSAddr)
		if err != nil {
			return fmt.Errorf("SOCKS5网关监听失败(%s): %w", g.cfg.SOCKSAddr, err)
		}
		g.listeners = append(g.listeners, ln)
		started++
		go g.serveSOCKS(ctx, ln)
		g.logger.Printf("SOCKS5代理池网关已启动: %s", ln.Addr())
	}
	if strings.TrimSpace(g.cfg.HTTPAddr) != "" {
		ln, err := net.Listen("tcp", g.cfg.HTTPAddr)
		if err != nil {
			g.Close()
			return fmt.Errorf("HTTP CONNECT网关监听失败(%s): %w", g.cfg.HTTPAddr, err)
		}
		g.listeners = append(g.listeners, ln)
		started++
		go g.serveHTTP(ctx, ln)
		g.logger.Printf("HTTP代理池网关已启动: %s", ln.Addr())
	}
	if strings.TrimSpace(g.cfg.HealthAddr) != "" {
		ln, err := net.Listen("tcp", g.cfg.HealthAddr)
		if err != nil {
			g.Close()
			return fmt.Errorf("代理池网关健康检查监听失败(%s): %w", g.cfg.HealthAddr, err)
		}
		g.listeners = append(g.listeners, ln)
		started++
		go g.serveHealth(ctx, ln)
		g.logger.Printf("代理池网关状态端点已启动: %s", ln.Addr())
	}
	if started == 0 {
		return errors.New("代理池网关未配置任何监听地址")
	}
	go func() {
		<-ctx.Done()
		g.Close()
	}()
	return nil
}

func (g *Gateway) Close() {
	for _, ln := range g.listeners {
		_ = ln.Close()
	}
}

func (g *Gateway) Status() Status {
	upstreams, _ := g.upstreamCandidates()
	preview := make([]string, 0, len(upstreams))
	for i, item := range upstreams {
		if i >= 5 {
			break
		}
		preview = append(preview, utils.RedactProxyURL(item))
	}
	g.mu.Lock()
	lastErr := g.lastError
	g.mu.Unlock()
	return Status{
		Enabled:           g.cfg.Enabled,
		SOCKSAddr:         g.cfg.SOCKSAddr,
		HTTPAddr:          g.cfg.HTTPAddr,
		HealthAddr:        g.cfg.HealthAddr,
		TrafficClass:      string(g.cfg.TrafficClass),
		StartedAt:         g.startedAt.Format(time.RFC3339),
		TotalConnections:  atomic.LoadUint64(&g.totalConnections),
		FailedConnections: atomic.LoadUint64(&g.failedConnections),
		UpstreamFailures:  atomic.LoadUint64(&g.upstreamFailures),
		LastError:         lastErr,
		UpstreamCount:     len(upstreams),
		UpstreamPreview:   preview,
	}
}

func (g *Gateway) serveHealth(ctx context.Context, ln net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.Status())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
		g.recordError(fmt.Errorf("health server: %w", err))
	}
}

func (g *Gateway) serveHTTP(ctx context.Context, ln net.Listener) {
	srv := &http.Server{
		Handler:           http.HandlerFunc(g.handleHTTPProxy),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
		g.recordError(fmt.Errorf("http proxy: %w", err))
	}
}

func (g *Gateway) handleHTTPProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		g.handleHTTPConnect(w, r)
		return
	}
	if r.URL == nil || r.URL.Scheme == "" || r.URL.Host == "" {
		http.Error(w, "HTTP proxy requires absolute-form request URI", http.StatusBadRequest)
		return
	}
	atomic.AddUint64(&g.totalConnections, 1)
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	removeHopHeaders(outReq.Header)
	trafficClass := g.trafficClassFromHTTPRequest(r)
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return g.dialTargetForTraffic(ctx, addr, trafficClass)
		},
		ForceAttemptHTTP2: false,
	}
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		atomic.AddUint64(&g.failedConnections, 1)
		g.recordError(err)
		http.Error(w, "代理池网关请求失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (g *Gateway) handleHTTPConnect(w http.ResponseWriter, r *http.Request) {
	atomic.AddUint64(&g.totalConnections, 1)
	target := r.Host
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "443")
	}
	upstream, err := g.dialTargetForTraffic(r.Context(), target, g.trafficClassFromHTTPRequest(r))
	if err != nil {
		atomic.AddUint64(&g.failedConnections, 1)
		g.recordError(err)
		http.Error(w, "代理池网关CONNECT失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, _, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\nProxy-Agent: YokanProxyGateway\r\n\r\n"))
	pipeConns(client, upstream)
}

func (g *Gateway) serveSOCKS(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			g.recordError(err)
			continue
		}
		go g.handleSOCKSConn(ctx, conn)
	}
}

func (g *Gateway) handleSOCKSConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	target, err := readSOCKS5Connect(client)
	if err != nil {
		atomic.AddUint64(&g.failedConnections, 1)
		g.recordError(err)
		return
	}
	atomic.AddUint64(&g.totalConnections, 1)
	dialCtx, cancel := context.WithTimeout(ctx, g.cfg.DialTimeout)
	defer cancel()
	upstream, err := g.dialTarget(dialCtx, target)
	if err != nil {
		atomic.AddUint64(&g.failedConnections, 1)
		g.recordError(err)
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	_ = client.SetDeadline(time.Time{})
	pipeConns(client, upstream)
}

func (g *Gateway) dialTarget(ctx context.Context, target string) (net.Conn, error) {
	return g.dialTargetForTraffic(ctx, target, g.cfg.TrafficClass)
}

func (g *Gateway) dialTargetForTraffic(ctx context.Context, target string, trafficClass utils.ProxyTrafficClass) (net.Conn, error) {
	trafficClass = normalizeGatewayTrafficClass(trafficClass, g.cfg.TrafficClass)
	upstreams, err := g.upstreamCandidatesForTraffic(trafficClass)
	if err != nil {
		return nil, err
	}
	if len(upstreams) == 0 {
		return nil, fmt.Errorf("代理池未为 %s 提供可用上游，已阻止直连", trafficClass)
	}
	var lastErr error
	attempts := g.cfg.MaxAttempts
	if attempts > len(upstreams) {
		attempts = len(upstreams)
	}
	for i := 0; i < attempts; i++ {
		upstream := upstreams[i]
		conn, err := dialViaUpstream(ctx, upstream, target, g.cfg.DialTimeout)
		if err == nil {
			g.logger.Printf("🌐 ProxyGateway traffic=%s upstream=%s target=%s", trafficClass, utils.RedactProxyURL(upstream), target)
			return conn, nil
		}
		atomic.AddUint64(&g.upstreamFailures, 1)
		lastErr = fmt.Errorf("%s -> %s: %w", utils.RedactProxyURL(upstream), target, err)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("代理池无可尝试上游")
	}
	return nil, lastErr
}

func (g *Gateway) upstreamCandidates() ([]string, error) {
	return g.upstreamCandidatesForTraffic(g.cfg.TrafficClass)
}

func (g *Gateway) upstreamCandidatesForTraffic(trafficClass utils.ProxyTrafficClass) ([]string, error) {
	trafficClass = normalizeGatewayTrafficClass(trafficClass, g.cfg.TrafficClass)
	upstreams, _, err := utils.ResolveManagedProxyCandidateURLs(utils.LoadProxyConfig(), trafficClass)
	if err != nil {
		return nil, err
	}
	filtered := make([]string, 0, len(upstreams))
	for _, upstream := range upstreams {
		if g.isSelfProxy(upstream) {
			g.logger.Printf("⚠️ 跳过自引用代理网关: %s", utils.RedactProxyURL(upstream))
			continue
		}
		filtered = append(filtered, upstream)
	}
	return filtered, nil
}

func (g *Gateway) trafficClassFromHTTPRequest(r *http.Request) utils.ProxyTrafficClass {
	if r == nil {
		return g.cfg.TrafficClass
	}
	return normalizeGatewayTrafficClass(
		utils.ProxyTrafficClass(r.Header.Get(utils.ManagedProxyTrafficClassHeader)),
		g.cfg.TrafficClass,
	)
}

func normalizeGatewayTrafficClass(value, fallback utils.ProxyTrafficClass) utils.ProxyTrafficClass {
	switch value {
	case utils.ProxyClassThirdPartyAPI,
		utils.ProxyClassTargetProbe,
		utils.ProxyClassFingerprint,
		utils.ProxyClassFileLeak,
		utils.ProxyClassSubdomain,
		utils.ProxyClassICP,
		utils.ProxyClassSiteScreenshot:
		return value
	default:
		if fallback == "" {
			return utils.ProxyClassTargetProbe
		}
		return fallback
	}
}

func (g *Gateway) isSelfProxy(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	_, port, _ := net.SplitHostPort(u.Host)
	ports := map[string]bool{}
	for _, addr := range []string{g.cfg.SOCKSAddr, g.cfg.HTTPAddr} {
		_, p, err := net.SplitHostPort(addr)
		if err == nil {
			ports[p] = true
		}
	}
	return ports[port] && isGatewaySelfHost(u.Hostname())
}

func (g *Gateway) recordError(err error) {
	if err == nil {
		return
	}
	g.mu.Lock()
	g.lastError = err.Error()
	g.mu.Unlock()
	g.logger.Printf("⚠️ %v", err)
}

func dialViaUpstream(ctx context.Context, upstreamURL, target string, timeout time.Duration) (net.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return dialHTTPProxy(ctx, u, target, timeout)
	case "socks5", "socks5h":
		return dialSOCKS5Proxy(ctx, u, target, timeout)
	case "socks4":
		return dialSOCKS4Proxy(ctx, u, target, timeout)
	default:
		return nil, fmt.Errorf("不支持的上游代理协议: %s", u.Scheme)
	}
}

func dialHTTPProxy(ctx context.Context, u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(u.Scheme, "https") {
		host := u.Hostname()
		conn = tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "http", Host: target},
		Host:   target,
		Header: make(http.Header),
	}
	req.Header.Set("Host", target)
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	if auth := proxyAuthHeader(u); auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP代理CONNECT返回 %s", resp.Status)
	}
	return conn, nil
}

func dialSOCKS5Proxy(ctx context.Context, u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	host, port, err := splitTarget(target)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	authUser, authPass, hasAuth := proxyCredentials(u)
	methods := []byte{0x00}
	if hasAuth {
		methods = []byte{0x00, 0x02}
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if reply[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5版本错误")
	}
	if reply[1] == 0x02 {
		if err := socks5UserPassAuth(conn, authUser, authPass); err != nil {
			_ = conn.Close()
			return nil, err
		}
	} else if reply[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5认证方法不可用: 0x%02x", reply[1])
	}
	req, err := socks5ConnectRequest(host, port)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if head[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5连接失败: 0x%02x", head[1])
	}
	if err := discardSOCKS5Addr(conn, head[3]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func dialSOCKS4Proxy(ctx context.Context, u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	host, port, err := splitTarget(target)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	user, _, _ := proxyCredentials(u)
	ip := net.ParseIP(host).To4()
	use4a := false
	if ip == nil {
		ip = net.IPv4(0, 0, 0, 1)
		use4a = true
	}
	buf := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	buf = append(buf, ip...)
	buf = append(buf, []byte(user)...)
	buf = append(buf, 0x00)
	if use4a {
		buf = append(buf, []byte(host)...)
		buf = append(buf, 0x00)
	}
	if _, err := conn.Write(buf); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[1] != 0x5a {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS4连接失败: 0x%02x", resp[1])
	}
	return conn, nil
}

func readSOCKS5Connect(conn net.Conn) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != 0x05 {
		return "", fmt.Errorf("仅支持SOCKS5")
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}
	reqHead := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHead); err != nil {
		return "", err
	}
	if reqHead[0] != 0x05 || reqHead[1] != 0x01 {
		return "", fmt.Errorf("仅支持SOCKS5 CONNECT")
	}
	host, err := readSOCKSAddr(conn, reqHead[3])
	if err != nil {
		return "", err
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBytes)
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	default:
		return "", fmt.Errorf("不支持的SOCKS地址类型: 0x%02x", atyp)
	}
}

func socks5ConnectRequest(host string, port int) ([]byte, error) {
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("SOCKS5域名过长")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))
	return req, nil
}

func socks5UserPassAuth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("SOCKS5认证信息过长")
	}
	payload := []byte{0x01, byte(len(user))}
	payload = append(payload, []byte(user)...)
	payload = append(payload, byte(len(pass)))
	payload = append(payload, []byte(pass)...)
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5用户名密码认证失败")
	}
	return nil
}

func discardSOCKS5Addr(r io.Reader, atyp byte) error {
	switch atyp {
	case 0x01:
		_, err := io.CopyN(io.Discard, r, 4+2)
		return err
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		_, err := io.CopyN(io.Discard, r, int64(l[0])+2)
		return err
	case 0x04:
		_, err := io.CopyN(io.Discard, r, 16+2)
		return err
	default:
		return fmt.Errorf("不支持的SOCKS5响应地址类型: 0x%02x", atyp)
	}
}

func splitTarget(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("目标端口无效: %s", target)
	}
	return host, port, nil
}

func proxyCredentials(u *url.URL) (string, string, bool) {
	if u == nil || u.User == nil {
		return "", "", false
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	return user, pass, true
}

func proxyAuthHeader(u *url.URL) string {
	user, pass, ok := proxyCredentials(u)
	if !ok {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func pipeConns(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() {
		_ = a.Close()
		_ = b.Close()
	}
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		once.Do(closeBoth)
	}
	go copyOne(a, b)
	copyOne(b, a)
}

func removeHopHeaders(h http.Header) {
	for _, key := range []string{
		"Proxy-Connection",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		utils.ManagedProxyTrafficClassHeader,
		"Connection",
		"Keep-Alive",
		"TE",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(key)
	}
}

func copyHeader(dst, src http.Header) {
	for k, values := range src {
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}

func isGatewaySelfHost(host string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	switch host {
	case "localhost", "0.0.0.0", "::", "host.docker.internal":
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

func envTruthy(raw string) bool {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "1", "true", "yes", "on", "enabled":
		return true
	default:
		return false
	}
}

func envDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}
