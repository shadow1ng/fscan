package fscan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/core"
)

// 并发 ScanEach 的回归测试：端口检测阶段写入的服务缓存必须落在本次会话的 State 里。
//
// #620 把 core.globalState 改成了原子指针，并提供了按会话读写的 WithState 版本，但 core/port_scan.go 里
// processServiceResult（探针识别出服务）与 tryHTTPFallbackDetection（HTTP 回退探测）两处仍通过全局指针写。
// 判断 Web 插件是否执行时读的是会话自己的 State，所以只要本次扫描的检测窗口内全局指针被别的 RunScan 改指
// （每次 ScanEach 调用启动时都会改指），webtitle 就会因为查不到缓存而被跳过。

// scanAndCountWebResults 用 SDK 扫一次 127.0.0.1:port，返回 webtitle 产出的结果数。
// afterStart 在本次扫描报出第一条结果（端口开放）时被调用：此时 RunScan 已经设置过全局 State，
// 而服务缓存要到探针识别完成之后才写入。
func scanAndCountWebResults(t *testing.T, port int, afterStart func()) int {
	t.Helper()

	var (
		mu      sync.Mutex
		web     int
		results []string
		started bool
	)
	scanner := NewScanner(Config{AllowUnsafePlugins: true, DisablePing: true, DisableBrute: true, Ports: []int{port}})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	err := scanner.ScanEach(ctx, func(result Result) error {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, fmt.Sprintf("%s/%s %v", result.Type, result.Status, result.Details))
		if result.Type == ResultTypeService && result.Status == "web" {
			web++
		}
		if !started {
			started = true
			if afterStart != nil {
				afterStart()
			}
		}
		return nil
	}, Target{Host: "127.0.0.1"})
	if err != nil {
		t.Fatalf("ScanEach: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("results: %v", results)
	return web
}

// newPlainHTTPServer 起一个普通的 HTTP 服务：探针一问就回 HTTP 响应，指纹识别能直接认出是 http。
func newPlainHTTPServer(t *testing.T) int {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>Probe</title></head><body>ok</body></html>"))
	}))
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr).Port
}

// newGoClientOnlyServer 起一个“探针问不出、只应答带 Host 头的 HTTP/1.1 请求”的服务。
// 指纹探针库里的请求不带 Host 头，这里一律不应答，所以指纹识别认不出服务，
// 只能靠 HTTP 回退探测（发一个 HEAD）判定为 Web。
func newGoClientOnlyServer(t *testing.T) int {
	t.Helper()

	const page = "<html><head><title>Fallback</title></head><body>ok</body></html>"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n == 0 {
						if err != nil {
							return
						}
						continue
					}
					request := string(buf[:n])
					if !strings.Contains(request, " HTTP/1.1\r\n") || !strings.Contains(request, "\r\nHost:") {
						return
					}
					body := page
					if strings.HasPrefix(request, "HEAD ") {
						body = ""
					}
					fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(page), body)
					return
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestConcurrentScansKeepWebPlugin(t *testing.T) {
	t.Cleanup(func() { core.SetGlobalState(common.NewState()) })

	// 另一个 RunScan 启动时会把全局 State 改指它自己的，这里直接模拟这一次改指。
	anotherScanStarts := func() { core.SetGlobalState(common.NewState()) }

	t.Run("single scan", func(t *testing.T) {
		port := newPlainHTTPServer(t)

		// 基线：没有别的扫描启动
		if got := scanAndCountWebResults(t, port, nil); got != 1 {
			t.Fatalf("webtitle produced %d results, want 1", got)
		}
	})

	t.Run("probe-identified service", func(t *testing.T) {
		port := newPlainHTTPServer(t)

		if got := scanAndCountWebResults(t, port, anotherScanStarts); got != 1 {
			t.Fatalf("webtitle produced %d results, want 1: the service cache was written to another session's State", got)
		}
	})

	t.Run("http fallback detection", func(t *testing.T) {
		port := newGoClientOnlyServer(t)

		if got := scanAndCountWebResults(t, port, anotherScanStarts); got != 1 {
			t.Fatalf("webtitle produced %d results, want 1: the web service mark was written to another session's State", got)
		}
	})
}
