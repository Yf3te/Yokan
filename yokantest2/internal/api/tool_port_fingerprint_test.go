package api

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"yokantest2/internal/utils"
)

func TestGetDefaultServiceExpandedPorts(t *testing.T) {
	tests := map[int]string{
		389:   "LDAP",
		5672:  "RabbitMQ",
		8500:  "Consul",
		9092:  "Kafka",
		15672: "RabbitMQ-Management",
		4848:  "GlassFish",
		8983:  "Solr",
		6443:  "Kubernetes-API",
		8082:  "HTTP-Alt",
		9443:  "HTTPS-Alt",
		10250: "Kubelet",
		1080:  "Socks5",
		9050:  "Socks5",
	}

	for port, want := range tests {
		if got := getDefaultService(port); got != want {
			t.Fatalf("port %d: got %q want %q", port, got, want)
		}
	}
}

func TestAnalyzeBannerBytesKeepsHighValueHTTPFingerprintHeaders(t *testing.T) {
	raw := []byte("HTTP/1.1 200 OK\r\nServer: Jetty(10.0.20)\r\nX-Jenkins: 2.452.1\r\nX-RabbitMQ-Version: 3.13.2\r\nContent-Type: text/html\r\n\r\n<body>ignore me</body>")
	banner := analyzeBannerBytes(raw)

	checks := []string{"HTTP/1.1 200 OK", "Server: Jetty(10.0.20)", "X-Jenkins: 2.452.1", "X-RabbitMQ-Version: 3.13.2"}
	for _, check := range checks {
		if !strings.Contains(banner, check) {
			t.Fatalf("banner %q missing %q", banner, check)
		}
	}
	if strings.Contains(banner, "ignore me") {
		t.Fatalf("banner should not contain HTTP body: %q", banner)
	}
}

func TestAnalyzeBannerBytesCapturesLightweightHTTPContext(t *testing.T) {
	raw := []byte("HTTP/1.1 302 Found\r\nLocation: /login\r\nSet-Cookie: JSESSIONID=secret; Path=/; HttpOnly\r\nX-Elastic-Product: Elasticsearch\r\n\r\n<html><title>后台管理平台</title></html>")
	banner := analyzeBannerBytes(raw)

	checks := []string{
		"HTTP/1.1 302 Found",
		"Location: /login",
		"Set-Cookie: JSESSIONID",
		"X-Elastic-Product: Elasticsearch",
		"Title: 后台管理平台",
	}
	for _, check := range checks {
		if !strings.Contains(banner, check) {
			t.Fatalf("banner %q missing %q", banner, check)
		}
	}
	if strings.Contains(banner, "secret") {
		t.Fatalf("cookie value should be redacted from banner: %q", banner)
	}
}

func TestIdentifyServiceByBannerAndPortExpandedFingerprints(t *testing.T) {
	tests := []struct {
		name           string
		banner         string
		port           int
		wantService    string
		wantVersionSub string
	}{
		{
			name:           "jenkins header on alt http port",
			banner:         "HTTP/1.1 200 OK | X-Jenkins: 2.452.1 | Server: Jetty(10.0.20)",
			port:           8080,
			wantService:    "Jenkins",
			wantVersionSub: "2.452.1",
		},
		{
			name:           "rabbitmq management header",
			banner:         "HTTP/1.1 200 OK | X-RabbitMQ-Version: 3.13.2 | Server: Cowboy",
			port:           15672,
			wantService:    "RabbitMQ",
			wantVersionSub: "3.13.2",
		},
		{
			name:           "consul product page",
			banner:         "HTTP/1.1 200 OK | Server: Consul/1.17.2 | Content-Type: text/html",
			port:           8500,
			wantService:    "Consul",
			wantVersionSub: "1.17.2",
		},
		{
			name:           "kibana header",
			banner:         "HTTP/1.1 302 Found | kbn-name: kibana | Server: nginx/1.24.0",
			port:           5601,
			wantService:    "Kibana",
			wantVersionSub: "1.24.0",
		},
		{
			name:           "activemq admin console",
			banner:         "HTTP/1.1 200 OK | Server: Jetty(9.4.53) | Apache ActiveMQ/5.18.3",
			port:           8161,
			wantService:    "ActiveMQ",
			wantVersionSub: "5.18.3",
		},
		{
			name:           "etcd header",
			banner:         "HTTP/1.1 200 OK | Server: etcd/3.5.12 | Content-Type: application/json",
			port:           2379,
			wantService:    "etcd",
			wantVersionSub: "3.5.12",
		},
		{
			name:           "solr server header",
			banner:         "HTTP/1.1 200 OK | Server: Jetty(10.0.18) | Solr 9.5.0",
			port:           8983,
			wantService:    "Solr",
			wantVersionSub: "9.5.0",
		},
		{
			name:           "winrm https banner",
			banner:         "HTTP/1.1 401 Unauthorized | Server: Microsoft-HTTPAPI/2.0 | WWW-Authenticate: Negotiate",
			port:           5986,
			wantService:    "WinRM",
			wantVersionSub: "2.0",
		},
		{
			name:           "kubernetes tls banner",
			banner:         "HTTP/1.1 403 Forbidden | Server: kube-apiserver | CN=kubernetes | O=system:masters",
			port:           6443,
			wantService:    "Kubernetes-API",
			wantVersionSub: "",
		},
		{
			name:        "rsync banner",
			banner:      "@RSYNCD: 31.0",
			port:        873,
			wantService: "Rsync",
		},
		{
			name:           "elasticsearch product header",
			banner:         "HTTP/1.1 200 OK | X-Elastic-Product: Elasticsearch",
			port:           9200,
			wantService:    "Elasticsearch",
			wantVersionSub: "",
		},
		{
			name:           "kibana title fallback",
			banner:         "HTTP/1.1 200 OK | Server: nginx | Title: Kibana",
			port:           5601,
			wantService:    "Kibana",
			wantVersionSub: "",
		},
		{
			name:           "docker api headers",
			banner:         "HTTP/1.1 200 OK | Api-Version: 1.43 | Docker-Experimental: false",
			port:           2375,
			wantService:    "Docker",
			wantVersionSub: "1.43",
		},
		{
			name:           "webmin title",
			banner:         "HTTP/1.1 200 OK | Server: MiniServ/2.105 | Title: Webmin",
			port:           10000,
			wantService:    "Webmin",
			wantVersionSub: "2.105",
		},
		{
			name:        "socks5 binary handshake",
			banner:      "SOCKS5 no-auth",
			port:        9050,
			wantService: "Socks5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotService, gotVersion := identifyServiceByBannerAndPort(tt.banner, tt.port)
			if gotService != tt.wantService {
				t.Fatalf("got service %q want %q (version=%q)", gotService, tt.wantService, gotVersion)
			}
			if tt.wantVersionSub != "" && !strings.Contains(gotVersion, tt.wantVersionSub) {
				t.Fatalf("got version %q want substring %q", gotVersion, tt.wantVersionSub)
			}
		})
	}
}

func TestProtocolAwareResponseDetectors(t *testing.T) {
	t.Run("mysql", func(t *testing.T) {
		raw := append([]byte{0x4a, 0x00, 0x00, 0x00, 0x0a}, []byte("8.0.36-0ubuntu0.22.04.1\x00")...)
		if got := detectMySQLResponse(raw); !strings.Contains(got, "8.0.36") {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("ldap", func(t *testing.T) {
		raw := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
		if got := detectLDAPResponse(raw); got != "LDAP BindResponse" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("redis", func(t *testing.T) {
		raw := []byte("# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n")
		if got := detectRedisResponse(raw); !strings.Contains(got, "redis_version:7.2.4") {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("redis sentinel", func(t *testing.T) {
		raw := []byte("# Sentinel\r\nredis_mode:sentinel\r\nsentinel_masters:1\r\n")
		if got := detectRedisResponse(raw); !strings.Contains(strings.ToLower(got), "sentinel") {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("memcached", func(t *testing.T) {
		raw := []byte("STAT version 1.6.21\r\nEND\r\n")
		if got := detectMemcachedResponse(raw); !strings.Contains(got, "1.6.21") {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("zookeeper", func(t *testing.T) {
		raw := []byte("Zookeeper version: 3.8.4-abcdef, built on 2024-01-01\nMode: standalone\n")
		if got := detectZookeeperResponse(raw); !strings.Contains(got, "3.8.4") {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("rmi", func(t *testing.T) {
		raw := []byte{'J', 'R', 'M', 'I', 0x00, 0x02, 0x4b}
		if got := detectRMIResponse(raw); got != "JRMI" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("ajp", func(t *testing.T) {
		raw := []byte{0x41, 0x42, 0x00, 0x01, 0x09}
		if got := detectAJPResponse(raw); got != "AJP CPONG" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("mqtt", func(t *testing.T) {
		raw := []byte{0x20, 0x02, 0x00, 0x00}
		if got := detectMQTTResponse(raw); got != "MQTT CONNACK" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("socks", func(t *testing.T) {
		raw := []byte{0x05, 0x00}
		if got := detectSocksResponse(raw); got != "SOCKS5 no-auth" {
			t.Fatalf("got %q", got)
		}
		if got := analyzeBannerBytes(raw); got != "SOCKS5 no-auth" {
			t.Fatalf("analyzeBannerBytes got %q", got)
		}
	})

	t.Run("dubbo", func(t *testing.T) {
		raw := []byte{0xda, 0xbb, 0x00, 0x00}
		if got := detectDubboResponse(raw); got != "Dubbo RPC" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("db2", func(t *testing.T) {
		raw := []byte("SQLAM 11.5.0 DB2")
		if got := detectDB2Response(raw); !strings.Contains(got, "DB2") {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("kafka", func(t *testing.T) {
		raw := []byte{0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}
		if got := detectKafkaResponse(raw); got != "Kafka ApiVersions" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("cassandra", func(t *testing.T) {
		raw := []byte{0x84, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00}
		if got := detectCassandraResponse(raw); got != "Cassandra Native" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("mongodb", func(t *testing.T) {
		raw := []byte("xxxxmaxWireVersion\x00helloOk\x00")
		if got := detectMongoResponse(raw); got != "MongoDB hello" {
			t.Fatalf("got %q", got)
		}
	})
}

func TestTLSHelpers(t *testing.T) {
	t.Run("tls ports", func(t *testing.T) {
		for _, port := range []int{636, 5671, 5986, 6443, 2379, 9200, 9443} {
			if !shouldUseTLSFingerprinting(port) {
				t.Fatalf("expected TLS fingerprinting for %d", port)
			}
		}
	})

	t.Run("certificate summary", func(t *testing.T) {
		cert := &x509.Certificate{
			Subject: pkix.Name{
				CommonName:   "kubernetes",
				Organization: []string{"system:masters"},
			},
			Issuer: pkix.Name{
				CommonName: "kubernetes-ca",
			},
			DNSNames: []string{"kubernetes", "kubernetes.default.svc"},
		}
		summary := summarizeTLSCertificate(cert)
		for _, part := range []string{"CN=kubernetes", "O=system:masters", "IssuerCN=kubernetes-ca", "SAN=kubernetes,kubernetes.default.svc"} {
			if !strings.Contains(summary, part) {
				t.Fatalf("summary %q missing %q", summary, part)
			}
		}
	})
}

func TestProxyPortRoutingAvoidsHTTPProbe(t *testing.T) {
	for _, port := range []int{1080, 1081, 9050} {
		if !shouldUseSocksFingerprinting(port) {
			t.Fatalf("expected SOCKS fingerprinting for %d", port)
		}
		if shouldUseHTTPFingerprinting(port) {
			t.Fatalf("proxy port %d should not use HTTP GET probing", port)
		}
		if !isKnownServicePort(port) {
			t.Fatalf("proxy port %d should be treated as known to avoid generic slow probes", port)
		}
		if !shouldActiveProbeFirst(port) {
			t.Fatalf("proxy port %d should actively probe before passive read", port)
		}
	}
}

func TestCleanBannerRemovesAnsiAndKeepsUnicode(t *testing.T) {
	banner := cleanBanner("\x1b[31m欢迎\x1b[0m nginx\x00\r\n")
	if !strings.Contains(banner, "欢迎") || !strings.Contains(banner, "nginx") {
		t.Fatalf("cleaned banner lost useful text: %q", banner)
	}
	if strings.Contains(banner, "\x1b") || strings.Contains(banner, "\x00") {
		t.Fatalf("cleaned banner still contains control characters: %q", banner)
	}
}

func TestHTTPProbeFingerprintsNonStandardWebPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Elastic-Product: Elasticsearch\r\nSet-Cookie: sid=secret\r\n\r\n<html><title>Kibana</title></html>"))
	}()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	banner := grabHTTPBanner(nil, "127.0.0.1", port, 500*time.Millisecond)
	<-done
	if !strings.Contains(banner, "HTTP/1.1 200 OK") || !strings.Contains(banner, "X-Elastic-Product: Elasticsearch") {
		t.Fatalf("unexpected HTTP banner: %q", banner)
	}
	if strings.Contains(banner, "secret") {
		t.Fatalf("cookie value should be redacted: %q", banner)
	}
	service, _ := identifyServiceByBannerAndPort(banner, 9200)
	if service != "Elasticsearch" {
		t.Fatalf("got service %q from banner %q", service, banner)
	}
}

func TestInferDetectionSource(t *testing.T) {
	tests := []struct {
		name   string
		port   int
		banner string
		want   string
	}{
		{name: "tcp connect only", port: 22, banner: "", want: "tcp_connect"},
		{name: "plain http", port: 8080, banner: "HTTP/1.1 200 OK | Server: nginx", want: "banner_http"},
		{name: "plain protocol", port: 9092, banner: "Kafka ApiVersions", want: "protocol_probe"},
		{name: "tls http", port: 6443, banner: "HTTP/1.1 403 Forbidden | Server: kube-apiserver | TLS 1.3", want: "tls_http"},
		{name: "tls cert only", port: 2379, banner: "CN=etcd | O=etcd", want: "tls_certificate"},
		{name: "tls protocol", port: 636, banner: "LDAP BindResponse | CN=ldap", want: "tls_protocol"},
		{name: "plain fallback on dual stack port", port: 9200, banner: "HTTP/1.1 200 OK | X-Elastic-Product: Elasticsearch", want: "banner_http"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inferDetectionSource(tt.port, tt.banner); got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestURLConstructorSkipsNonWebHostPorts(t *testing.T) {
	tests := []struct {
		target string
		want   []string
	}{
		{target: "example.test", want: []string{"http://example.test", "https://example.test"}},
		{target: "example.test:80", want: []string{"http://example.test:80"}},
		{target: "example.test:443", want: []string{"https://example.test:443"}},
		{target: "example.test:8080", want: []string{"http://example.test:8080"}},
		{target: "example.test:53", want: nil},
		{target: "https://example.test:53/admin", want: []string{"https://example.test:53/admin"}},
	}

	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			got := constructURLCandidatesFromTarget(tt.target)
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Fatalf("got %#v want %#v", got, tt.want)
			}
		})
	}
}

func TestProxyPortScanDropsConnectOnlyResults(t *testing.T) {
	t.Setenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED", "0")
	t.Setenv("YOKAN_PROXY_GATEWAY_SOCKS_URL", "")
	t.Setenv("YOKAN_PROXY_GATEWAY_HTTP_URL", "")

	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusBadRequest)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("server does not support hijack")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_ = conn.Close()
	}))
	defer proxyServer.Close()

	dialer, decision, err := utils.NewManagedTCPDialer(&utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassTargetProbe): true,
			},
			Proxies: []utils.ProxyPoolProxy{{
				URL:          proxyServer.URL,
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	}, utils.ManagedTCPDialOptions{TrafficClass: utils.ProxyClassTargetProbe, Module: "端口扫描", Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewManagedTCPDialer: %v", err)
	}
	if !decision.UseProxy {
		t.Fatal("expected proxy mode")
	}

	got := scanPortWithFingerprintWithDialer(context.Background(), "example.test", 22, 100*time.Millisecond, true, dialer)
	if got != nil {
		t.Fatalf("CONNECT-only proxy result should be dropped, got %+v", got)
	}
}
