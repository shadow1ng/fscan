//go:build plugin_postgresql || !plugin_selective

package services

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

func TestSafePGConnRejectsHTTPAndOversizedFrame(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{
			name:    "http response triggers 1.4GB length in lib/pq",
			payload: []byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"),
		},
		{
			name:    "malicious 4GB wire frame",
			payload: []byte{'E', 0xff, 0xff, 0xff, 0xff, 0x00},
		},
		{
			name:    "invalid tiny length below 4",
			payload: []byte{'E', 0x00, 0x00, 0x00, 0x02},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() {
				_ = clientConn.Close()
				_ = serverConn.Close()
			}()

			go func() {
				_, _ = serverConn.Write(tt.payload)
				_ = serverConn.Close()
			}()

			safe := &safePGConn{Conn: clientConn}
			buf := make([]byte, 64)
			_, err := safe.Read(buf)
			if !errors.Is(err, errPGMessageTooLarge) {
				t.Fatalf("safePGConn.Read() error = %v, want %v", err, errPGMessageTooLarge)
			}
		})
	}
}

func TestPostgreSQLPluginRejectsHTTPAndMaliciousHoneypotWithoutOOM(t *testing.T) {
	// 1. 模拟返回 HTTP/1.1 的非 PG 端口
	lnHTTP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnHTTP.Close() }()

	go func() {
		for {
			conn, err := lnHTTP.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 16)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
			}(conn)
		}
	}()

	addr := lnHTTP.Addr().(*net.TCPAddr)
	cfg := common.NewConfig()
	cfg.Timeout = 2 * time.Second
	session := common.NewScanSession(cfg, common.NewState(), &common.FlagVars{})
	info := &common.HostInfo{Host: "127.0.0.1", Port: addr.Port}

	if probePostgreSQLWire(context.Background(), info, session) {
		t.Fatal("probePostgreSQLWire() = true for HTTP server, want false")
	}

	// 2. 模拟恶意蜜罐：先回 'N' 骗过 SSLRequest，再对 StartupMessage 回 4GB 帧
	lnEvil, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnEvil.Close() }()

	go func() {
		for {
			conn, err := lnEvil.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 128)
				n, _ := c.Read(buf)
				// SSLRequest 恰好 8 字节且带 magic code 0x04d2162f
				if n == 8 && buf[4] == 0x04 && buf[5] == 0xd2 && buf[6] == 0x16 && buf[7] == 0x2f {
					_, _ = c.Write([]byte{'N'})
					return
				}
				// StartupMessage 后直接下发 4GB 恶意长度帧
				_, _ = c.Write([]byte{'E', 0xff, 0xff, 0xff, 0xff, 'S', 'F', 'A', 'T', 'A', 'L', 0})
			}(conn)
		}
	}()

	evilAddr := lnEvil.Addr().(*net.TCPAddr)
	evilInfo := &common.HostInfo{Host: "127.0.0.1", Port: evilAddr.Port}
	connStr := postgreSQLConnString("postgres", "", evilInfo, 2)
	db, err := openSafePGDB(context.Background(), session, connStr, 2*time.Second)
	if err != nil {
		t.Fatalf("openSafePGDB() error = %v", err)
	}
	defer func() { _ = db.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = db.PingContext(ctx)
	if !errors.Is(err, errPGMessageTooLarge) {
		t.Fatalf("PingContext() error = %v, want %v", err, errPGMessageTooLarge)
	}
}
