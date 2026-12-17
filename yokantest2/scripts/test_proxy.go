//go:build ignore
// +build ignore

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/net/proxy"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("用法: go run test_proxy.go <proxy_url>")
		fmt.Println("示例:")
		fmt.Println("  go run test_proxy.go http://127.0.0.1:7890")
		fmt.Println("  go run test_proxy.go socks5://127.0.0.1:1080")
		os.Exit(1)
	}

	proxyURL := os.Args[1]
	fmt.Printf("🔍 测试代理: %s\n\n", proxyURL)

	// 解析代理URL
	parsed, err := url.Parse(proxyURL)
	if err != nil {
		fmt.Printf("❌ 代理URL格式错误: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("代理类型: %s\n", parsed.Scheme)
	fmt.Printf("代理地址: %s\n\n", parsed.Host)

	// 测试1: TCP连接测试
	fmt.Println("📡 测试1: TCP连接测试")
	if err := testTCPConnection(parsed.Host); err != nil {
		fmt.Printf("❌ TCP连接失败: %v\n", err)
		fmt.Println("💡 请检查:")
		fmt.Println("   1. 代理服务是否正在运行")
		fmt.Println("   2. 端口号是否正确")
		fmt.Println("   3. 防火墙是否阻止连接")
		os.Exit(1)
	}
	fmt.Println("✅ TCP连接成功\n")

	// 测试2: 代理协议测试
	fmt.Println("📡 测试2: 代理协议测试")
	if err := testProxyProtocol(proxyURL); err != nil {
		fmt.Printf("❌ 代理协议测试失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("✅ 代理协议测试成功\n")

	// 测试3: HTTP请求测试
	fmt.Println("📡 测试3: HTTP请求测试")
	if err := testHTTPRequest(proxyURL); err != nil {
		fmt.Printf("❌ HTTP请求失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("✅ HTTP请求成功\n")

	fmt.Println("🎉 所有测试通过!代理工作正常!")
}

// testTCPConnection 测试TCP连接
func testTCPConnection(host string) error {
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

// testProxyProtocol 测试代理协议
func testProxyProtocol(proxyURL string) error {
	parsed, _ := url.Parse(proxyURL)

	switch parsed.Scheme {
	case "http", "https":
		return testHTTPProxy(proxyURL)
	case "socks5", "socks5h", "socks4":
		return testSOCKSProxy(proxyURL)
	default:
		return fmt.Errorf("不支持的代理类型: %s", parsed.Scheme)
	}
}

// testHTTPProxy 测试HTTP代理
func testHTTPProxy(proxyURL string) error {
	parsed, _ := url.Parse(proxyURL)
	transport := &http.Transport{
		Proxy:           http.ProxyURL(parsed),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}

	resp, err := client.Get("http://www.baidu.com")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// testSOCKSProxy 测试SOCKS代理
func testSOCKSProxy(proxyURL string) error {
	parsed, _ := url.Parse(proxyURL)

	var auth *proxy.Auth
	if parsed.User != nil {
		auth = &proxy.Auth{User: parsed.User.Username()}
		if p, ok := parsed.User.Password(); ok {
			auth.Password = p
		}
	}

	dialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, proxy.Direct)
	if err != nil {
		return fmt.Errorf("创建SOCKS5拨号器失败: %v", err)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}

	resp, err := client.Get("http://www.baidu.com")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// testHTTPRequest 测试HTTP请求
func testHTTPRequest(proxyURL string) error {
	parsed, _ := url.Parse(proxyURL)

	var transport *http.Transport

	if parsed.Scheme == "socks5" || parsed.Scheme == "socks5h" || parsed.Scheme == "socks4" {
		var auth *proxy.Auth
		if parsed.User != nil {
			auth = &proxy.Auth{User: parsed.User.Username()}
			if p, ok := parsed.User.Password(); ok {
				auth.Password = p
			}
		}

		dialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, proxy.Direct)
		if err != nil {
			return err
		}

		transport = &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	} else {
		transport = &http.Transport{
			Proxy:           http.ProxyURL(parsed),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}

	testURLs := []string{
		"http://www.baidu.com",
		"https://www.baidu.com",
	}

	for _, testURL := range testURLs {
		fmt.Printf("  测试URL: %s ... ", testURL)
		resp, err := client.Get(testURL)
		if err != nil {
			fmt.Printf("失败: %v\n", err)
			return err
		}
		resp.Body.Close()
		fmt.Printf("成功 (状态码: %d)\n", resp.StatusCode)
	}

	return nil
}
