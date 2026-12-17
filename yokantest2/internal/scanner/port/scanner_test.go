package port

import "testing"

func TestIdentifyServiceByBannerUsesTextFingerprints(t *testing.T) {
	tests := []struct {
		name   string
		banner string
		want   string
	}{
		{name: "http", banner: "HTTP/1.1 200 OK\r\nServer: nginx\r\n", want: "http"},
		{name: "ssh", banner: "SSH-2.0-OpenSSH_9.6\r\n", want: "ssh"},
		{name: "redis", banner: "# Server\r\nredis_version:7.2.4\r\n", want: "redis"},
		{name: "mongodb", banner: "maxWireVersion\x00helloOk\x00", want: "mongodb"},
		{name: "elasticsearch", banner: `{"cluster_name":"prod","lucene_version":"9.10.0"}`, want: "elasticsearch"},
		{name: "rabbitmq", banner: "AMQP\x00\x00\x09\x01", want: "rabbitmq"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := identifyServiceByBanner(tt.banner); got != tt.want {
				t.Fatalf("got %q want %q for banner %q", got, tt.want, tt.banner)
			}
		})
	}
}

func TestHasAnyPrefixChecksStringPrefixes(t *testing.T) {
	if !hasAnyPrefix("HTTP/1.1 200 OK", "HTTP/1.", "HTTP/2") {
		t.Fatal("expected HTTP prefix to match")
	}
	if hasAnyPrefix("SSH-2.0-OpenSSH", "HTTP/1.", "HTTP/2") {
		t.Fatal("unexpected prefix match")
	}
}
