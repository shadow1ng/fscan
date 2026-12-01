package lib

import (
	"context"
	"crypto/tls"
	"embed"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/common/proxy"
	gmtls "github.com/tjfoc/gmsm/gmtls"
	"gopkg.in/yaml.v2"
)

const (
	// ProxyShortcutBurp Burp Suite默认代理快捷配置
	ProxyShortcutBurp = "1"
	// ProxyShortcutSocks5 SOCKS5默认代理快捷配置
	ProxyShortcutSocks5 = "2"
	// ProxyBurpURL Burp Suite代理地址
	ProxyBurpURL = "http://127.0.0.1:8080"
	// ProxySocks5URL SOCKS5代理地址
	ProxySocks5URL = "socks5://127.0.0.1:1080"
)

var clientMu sync.RWMutex

// 全局HTTP客户端变量
var (
	Client             *http.Client      // 标准HTTP客户端
	ClientNoRedirect   *http.Client      // 不自动跟随重定向的HTTP客户端
	ClientGM           *http.Client      // 国密TLS HTTP客户端
	ClientNoRedirectGM *http.Client      // 国密TLS 不跟随重定向
	dialTimeout        = 5 * time.Second // 连接超时时间
	keepAlive          = 5 * time.Second // 连接保持时间
)

// HTTPClientSet 封装单次扫描会话独立的 HTTP/国密客户端集合，避免并发扫描互相覆写全局客户端。
type HTTPClientSet struct {
	Client             *http.Client
	ClientNoRedirect   *http.Client
	ClientGM           *http.Client
	ClientNoRedirectGM *http.Client
}

// Get 根据是否跟随重定向和是否国密返回对应客户端
func (s *HTTPClientSet) Get(followRedirect, isGM bool) *http.Client {
	if s == nil {
		return nil
	}
	switch {
	case isGM && followRedirect:
		return s.ClientGM
	case isGM && !followRedirect:
		return s.ClientNoRedirectGM
	case !isGM && followRedirect:
		return s.Client
	default:
		return s.ClientNoRedirect
	}
}

// Close 释放客户端集合持有的空闲连接
func (s *HTTPClientSet) Close() {
	if s == nil {
		return
	}
	if s.Client != nil {
		if tr, ok := s.Client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	if s.ClientGM != nil {
		if tr, ok := s.ClientGM.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

// GetHTTPClient 线程安全地获取全局 HTTP 客户端（未初始化时回退到默认客户端，避免 nil panic）
func GetHTTPClient(followRedirect, isGM bool) *http.Client {
	clientMu.RLock()
	var c *http.Client
	switch {
	case isGM && followRedirect:
		c = ClientGM
	case isGM && !followRedirect:
		c = ClientNoRedirectGM
	case !isGM && followRedirect:
		c = Client
	default:
		c = ClientNoRedirect
	}
	clientMu.RUnlock()
	if c != nil {
		return c
	}
	if isGM {
		return nil
	}
	fallback := &http.Client{Timeout: dialTimeout}
	if !followRedirect {
		fallback.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return fallback
}

// GetSessionHTTPClient 优先从 ScanSession 获取独立 HTTP 客户端，未绑定时回退全局客户端
func GetSessionHTTPClient(session *common.ScanSession, followRedirect, isGM bool) *http.Client {
	if session != nil {
		if set, ok := session.HTTPClients().(*HTTPClientSet); ok && set != nil {
			if c := set.Get(followRedirect, isGM); c != nil {
				return c
			}
		}
	}
	return GetHTTPClient(followRedirect, isGM)
}

// NewHTTPClientSet 为单个扫描配置构建独立的 HTTP 客户端集合（不修改全局变量）
func NewHTTPClientSet(cfg *common.Config) (*HTTPClientSet, error) {
	pocNum := cfg.POC.Num
	if pocNum == 0 {
		pocNum = 20
	}
	set, err := buildHTTPClientSet(pocNum, cfg.Network.HTTPProxy, cfg.Network.WebTimeout, cfg.Network.MaxRedirects, &cfg.Network)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.GetText("webscan_http_client_init_failed"), err)
	}
	return set, nil
}

// InitSessionHTTP 为 ScanSession 初始化并绑定独立 HTTP 客户端集合（并发安全）
func InitSessionHTTP(session *common.ScanSession) (*HTTPClientSet, error) {
	if session == nil || session.Config == nil {
		return nil, fmt.Errorf("nil scan session")
	}
	set, err := NewHTTPClientSet(session.Config)
	if err != nil {
		return nil, err
	}
	session.SetHTTPClients(set)

	// 兼容仍直接访问全局 lib.Client 的遗留路径：仅在全局未初始化时填充，不覆写已有客户端
	clientMu.Lock()
	if Client == nil {
		Client = set.Client
		ClientNoRedirect = set.ClientNoRedirect
		ClientGM = set.ClientGM
		ClientNoRedirectGM = set.ClientNoRedirectGM
	}
	clientMu.Unlock()

	return set, nil
}

// Inithttp 初始化HTTP客户端配置
func Inithttp(cfg *common.Config) error {
	// 获取POC并发数，默认20
	pocNum := cfg.POC.Num
	if pocNum == 0 {
		pocNum = 20
	}

	// 初始化HTTP客户端
	err := InitHTTPClient(pocNum, cfg.Network.HTTPProxy, cfg.Network.WebTimeout, cfg.Network.MaxRedirects, &cfg.Network)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.GetText("webscan_http_client_init_failed"), err)
	}
	return nil
}

// configureHTTPProxy 统一配置HTTP代理（SOCKS5优先于HTTP代理）
func configureHTTPProxy(tr *http.Transport, legacyProxy string, networkConfig *common.NetworkConfig) error {
	// 优先使用SOCKS5代理（与服务扫描保持一致）
	if networkConfig.Socks5Proxy != "" {
		proxyConfig := &proxy.ProxyConfig{
			Type:    proxy.ProxyTypeSOCKS5,
			Timeout: time.Second * 10,
		}

		// 解析SOCKS5 URL以提取认证信息
		socks5URL := networkConfig.Socks5Proxy
		if !strings.HasPrefix(socks5URL, "socks5://") {
			socks5URL = "socks5://" + socks5URL
		}

		if parsedURL, err := url.Parse(socks5URL); err == nil {
			proxyConfig.Address = parsedURL.Host
			if parsedURL.User != nil {
				proxyConfig.Username = parsedURL.User.Username()
				if password, hasPassword := parsedURL.User.Password(); hasPassword {
					proxyConfig.Password = password
				}
			}
		} else {
			proxyConfig.Address = networkConfig.Socks5Proxy
		}

		proxyManager, _ := proxy.NewIsolatedProxyManager(proxyConfig, false)
		proxyDialer, err := proxyManager.GetDialer()
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.GetText("webscan_socks5_proxy_config_failed"), err)
		}
		tr.DialContext = proxyDialer.DialContext
		return nil
	}

	// 其次使用HTTP代理（优先级低于SOCKS5）
	httpProxyURL := networkConfig.HTTPProxy
	if httpProxyURL == "" && legacyProxy != "" {
		// 兼容旧参数DownProxy
		httpProxyURL = legacyProxy
	}

	if httpProxyURL != "" {
		// 处理快捷代理配置
		if httpProxyURL == ProxyShortcutBurp {
			httpProxyURL = ProxyBurpURL
		} else if httpProxyURL == ProxyShortcutSocks5 {
			httpProxyURL = ProxySocks5URL
		} else if !strings.Contains(httpProxyURL, "://") {
			httpProxyURL = normalizeHTTPProxyURL(httpProxyURL)
		}

		// 验证代理类型
		if !strings.HasPrefix(httpProxyURL, "socks5://") && !strings.HasPrefix(httpProxyURL, "http://") && !strings.HasPrefix(httpProxyURL, "https://") {
			return fmt.Errorf("%s: %s", i18n.GetText("webscan_unsupported_proxy_type"), httpProxyURL)
		}

		// 解析代理URL
		parsedURL, err := url.Parse(httpProxyURL)
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.GetText("webscan_proxy_url_parse_failed"), err)
		}
		tr.Proxy = http.ProxyURL(parsedURL)
		return nil
	}

	// 无代理配置
	return nil
}

func normalizeHTTPProxyURL(proxyURL string) string {
	if _, err := strconv.Atoi(proxyURL); err == nil {
		return "http://127.0.0.1:" + proxyURL
	}
	return "http://" + proxyURL
}

// InitHTTPClient 创建并更新全局 HTTP 客户端（兼容旧入口）
func InitHTTPClient(ThreadsNum int, DownProxy string, Timeout time.Duration, maxRedirects int, networkConfig *common.NetworkConfig) error {
	set, err := buildHTTPClientSet(ThreadsNum, DownProxy, Timeout, maxRedirects, networkConfig)
	if err != nil {
		return err
	}

	clientMu.Lock()
	oldClient, oldClientGM := Client, ClientGM
	Client = set.Client
	ClientNoRedirect = set.ClientNoRedirect
	ClientGM = set.ClientGM
	ClientNoRedirectGM = set.ClientNoRedirectGM
	clientMu.Unlock()

	if oldClient != nil {
		if oldTr, ok := oldClient.Transport.(*http.Transport); ok {
			oldTr.CloseIdleConnections()
		}
	}
	if oldClientGM != nil {
		if oldTr, ok := oldClientGM.Transport.(*http.Transport); ok {
			oldTr.CloseIdleConnections()
		}
	}

	return nil
}

func buildHTTPClientSet(ThreadsNum int, DownProxy string, Timeout time.Duration, maxRedirects int, networkConfig *common.NetworkConfig) (*HTTPClientSet, error) {
	// 配置基础连接参数
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: keepAlive,
	}

	// 连接池参数随并发数动态调整
	maxConns := ThreadsNum * 2
	if maxConns < 20 {
		maxConns = 20
	}
	if maxConns > 200 {
		maxConns = 200
	}
	idlePerHost := ThreadsNum / 2
	if idlePerHost < 5 {
		idlePerHost = 5
	}
	if idlePerHost > 20 {
		idlePerHost = 20
	}

	// 配置Transport参数
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		MaxConnsPerHost:     maxConns,
		MaxIdleConns:        maxConns,
		MaxIdleConnsPerHost: idlePerHost,
		IdleConnTimeout:     keepAlive,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives:   false,
	}

	// 统一配置代理
	if err := configureHTTPProxy(tr, DownProxy, networkConfig); err != nil {
		return nil, err
	}

	// 创建标准HTTP客户端（限制重定向次数）
	newClient := &http.Client{
		Transport: tr,
		Timeout:   Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse // 达到限制，使用最后响应
			}
			return nil // 继续跟随
		},
	}

	// 创建不跟随重定向的HTTP客户端
	newClientNoRedirect := &http.Client{
		Transport:     tr,
		Timeout:       Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 创建国密TLS客户端（复用 tr.DialContext 以继承代理配置与 ctx 取消，不再劫持进程 os.Stdout）
	baseDialContext := tr.DialContext
	trGM := &http.Transport{
		Proxy: tr.Proxy,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := baseDialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if deadline, ok := ctx.Deadline(); ok {
				_ = rawConn.SetDeadline(deadline)
			} else {
				_ = rawConn.SetDeadline(time.Now().Add(dialTimeout))
			}
			gmConn := gmtls.Client(rawConn, &gmtls.Config{
				GMSupport:          gmtls.NewGMSupport(),
				InsecureSkipVerify: true,
			})
			if err := gmConn.Handshake(); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			_ = rawConn.SetDeadline(time.Time{})
			return gmConn, nil
		},
		MaxConnsPerHost:     20,
		MaxIdleConns:        20,
		MaxIdleConnsPerHost: 5,
		IdleConnTimeout:     keepAlive,
		TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives:   false,
	}

	newClientGM := &http.Client{
		Transport: trGM,
		Timeout:   Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	newClientNoRedirectGM := &http.Client{
		Transport:     trGM,
		Timeout:       Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	return &HTTPClientSet{
		Client:             newClient,
		ClientNoRedirect:   newClientNoRedirect,
		ClientGM:           newClientGM,
		ClientNoRedirectGM: newClientNoRedirectGM,
	}, nil
}

// Poc 定义漏洞检测配置结构
type Poc struct {
	Name   string  `yaml:"name"`   // POC名称
	Set    StrMap  `yaml:"set"`    // 单值配置映射
	Sets   ListMap `yaml:"sets"`   // 列表值配置映射
	Rules  []Rules `yaml:"rules"`  // 检测规则列表
	Groups RuleMap `yaml:"groups"` // 规则组映射
	Detail Detail  `yaml:"detail"` // 漏洞详情
}

// MapSlice 用于解析YAML的通用映射类型
type MapSlice = yaml.MapSlice

// StrMap 字符串键值对映射（自定义映射类型）
type (
	StrMap []StrItem
	// ListMap 字符串键列表值映射
	ListMap []ListItem
	// RuleMap 字符串键规则列表映射
	RuleMap []RuleItem
)

// 映射项结构定义
type (
	// StrItem 字符串键值对
	StrItem struct {
		Key   string // 键名
		Value string // 值
	}

	// ListItem 字符串键列表值对
	ListItem struct {
		Key   string   // 键名
		Value []string // 值列表
	}

	// RuleItem 字符串键规则列表对
	RuleItem struct {
		Key   string  // 键名
		Value []Rules // 规则列表
	}
)

// UnmarshalYAML 实现StrMap的YAML解析接口
func (r *StrMap) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// 临时使用MapSlice存储解析结果
	var tmp yaml.MapSlice
	if err := unmarshal(&tmp); err != nil {
		return err
	}

	// 转换为StrMap结构
	for _, one := range tmp {
		key, keyOk := one.Key.(string)
		value, valueOk := one.Value.(string)
		if !keyOk || !valueOk {
			return fmt.Errorf("%s", i18n.GetText("webscan_strmap_parse_failed"))
		}
		*r = append(*r, StrItem{key, value})
	}

	return nil
}

// UnmarshalYAML 实现RuleMap的YAML解析接口
// 参数：
//   - unmarshal: YAML解析函数
//
// 返回：
//   - error: 解析错误
func (r *RuleMap) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// 使用MapSlice保持键的顺序
	var tmp1 yaml.MapSlice
	if err := unmarshal(&tmp1); err != nil {
		return err
	}

	// 解析规则内容
	var tmp = make(map[string][]Rules)
	if err := unmarshal(&tmp); err != nil {
		return err
	}

	// 按顺序转换为RuleMap结构
	for _, one := range tmp1 {
		key, ok := one.Key.(string)
		if !ok {
			return fmt.Errorf("%s", i18n.GetText("webscan_rulemap_key_invalid"))
		}
		value := tmp[key]
		*r = append(*r, RuleItem{key, value})
	}
	return nil
}

// UnmarshalYAML 实现ListMap的YAML解析接口
// 参数：
//   - unmarshal: YAML解析函数
//
// 返回：
//   - error: 解析错误
func (r *ListMap) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// 解析YAML映射
	var tmp yaml.MapSlice
	if err := unmarshal(&tmp); err != nil {
		return err
	}

	// 转换为ListMap结构
	for _, one := range tmp {
		key, keyOk := one.Key.(string)
		if !keyOk {
			return fmt.Errorf("%s", i18n.GetText("webscan_listmap_key_invalid"))
		}

		valueSlice, valueOk := one.Value.([]interface{})
		if !valueOk {
			return fmt.Errorf("%s", i18n.GetText("webscan_listmap_value_invalid"))
		}

		var value []string
		// 将接口类型转换为字符串
		for _, val := range valueSlice {
			v := fmt.Sprintf("%v", val)
			value = append(value, v)
		}
		*r = append(*r, ListItem{key, value})
	}
	return nil
}

// Rules 定义POC检测规则结构
type Rules struct {
	Method          string            `yaml:"method"`           // HTTP请求方法
	Path            string            `yaml:"path"`             // 请求路径
	Headers         map[string]string `yaml:"headers"`          // 请求头
	Body            string            `yaml:"body"`             // 请求体
	Search          string            `yaml:"search"`           // 搜索模式
	FollowRedirects bool              `yaml:"follow_redirects"` // 是否跟随重定向
	Expression      string            `yaml:"expression"`       // 匹配表达式
	Continue        bool              `yaml:"continue"`         // 是否继续执行
}

// Detail 定义POC详情结构
type Detail struct {
	Author      string   `yaml:"author"`      // POC作者
	Links       []string `yaml:"links"`       // 相关链接
	Description string   `yaml:"description"` // POC描述
	Version     string   `yaml:"version"`     // POC版本
}

// LoadMultiPoc 加载多个POC文件
func LoadMultiPoc(Pocs embed.FS, pocname string) []*Poc {
	var pocs []*Poc
	// 遍历选中的POC文件
	for _, f := range SelectPoc(Pocs, pocname) {
		if p, err := LoadPoc(f, Pocs); err == nil {
			pocs = append(pocs, p)
		} else {
			common.LogError(i18n.Tr("webscan_poc_load_one_failed", f, err))
		}
	}
	return pocs
}

// parsePocYAML 解析POC YAML内容（提取公共逻辑）
func parsePocYAML(data []byte, fileName string) (*Poc, error) {
	// 使用通用适配器加载POC（自动识别格式）
	universalPoc, err := LoadUniversalPoc(fileName, data)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", i18n.GetText("webscan_poc_parse_failed"), fileName, err)
	}

	// 转换为fscan内部格式
	poc, err := universalPoc.ToFscanPoc()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", i18n.GetText("webscan_poc_convert_failed"), fileName, err)
	}

	return poc, nil
}

// LoadPoc 从内嵌文件系统加载单个POC
func LoadPoc(fileName string, Pocs embed.FS) (*Poc, error) {
	// 读取POC文件内容
	yamlFile, err := Pocs.ReadFile("pocs/" + fileName)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", i18n.GetText("webscan_poc_file_read_failed"), fileName, err)
	}

	// 解析YAML内容
	return parsePocYAML(yamlFile, fileName)
}

// SelectPoc 根据名称关键字选择POC文件
func SelectPoc(Pocs embed.FS, pocname string) []string {
	entries, err := Pocs.ReadDir("pocs")
	if err != nil {
		common.LogError(i18n.Tr("webscan_poc_dir_read_failed", err))
	}

	var foundFiles []string
	// 查找匹配关键字的POC文件
	for _, entry := range entries {
		if strings.Contains(entry.Name(), pocname) {
			foundFiles = append(foundFiles, entry.Name())
		}
	}
	return foundFiles
}

// LoadPocbyPath 从文件系统路径加载POC
func LoadPocbyPath(fileName string) (*Poc, error) {
	// 读取POC文件内容
	data, err := os.ReadFile(fileName)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", i18n.GetText("webscan_poc_file_read_failed"), fileName, err)
	}

	// 解析YAML内容
	return parsePocYAML(data, fileName)
}
