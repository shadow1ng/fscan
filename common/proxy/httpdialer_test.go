package proxy

import (
	"net"
	"testing"
	"time"
)

func TestHTTPDialerRejectsConnectTargetWithLineBreak(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	dialer := &httpDialer{
		config: &ProxyConfig{Timeout: time.Second},
		stats:  &ProxyStats{},
	}

	_, err := dialer.sendConnectRequest(client, "example.com:80\r\nX-Injected: yes")
	if err == nil {
		t.Fatal("sendConnectRequest() error = nil, want invalid target error")
	}
}

func TestHTTPDialerPreservesServerBanner(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		buf := make([]byte, 256)
		_, _ = server.Read(buf)
		// 一次 write 同时发回 200 响应和目标服务端先发的 SSH banner
		_, _ = server.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-OpenSSH_9.0\r\n"))
	}()

	dialer := &httpDialer{
		config: &ProxyConfig{Timeout: time.Second},
		stats:  &ProxyStats{},
	}

	tunnel, err := dialer.sendConnectRequest(client, "127.0.0.1:22")
	if err != nil {
		t.Fatalf("sendConnectRequest() error = %v", err)
	}
	banner := make([]byte, 64)
	n, err := tunnel.Read(banner)
	if err != nil {
		t.Fatalf("tunnel.Read() error = %v", err)
	}
	if got := string(banner[:n]); got != "SSH-2.0-OpenSSH_9.0\r\n" {
		t.Fatalf("banner = %q, want %q", got, "SSH-2.0-OpenSSH_9.0\r\n")
	}
}
