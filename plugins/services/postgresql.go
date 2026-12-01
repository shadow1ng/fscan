//go:build plugin_postgresql || !plugin_selective

package services

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

const maxPGWireMessageBytes = 4 * 1024 * 1024 // 4MB：防止恶意/HTTP 响应触发 lib/pq 无上限 make([]byte, n) OOM

var errPGMessageTooLarge = errors.New("postgresql wire message length out of bounds")

// safePGConn 包装底层 TCP 连接，在字节送入 lib/pq 前强制校验每条 PostgreSQL 消息的 4 字节长度上限。
// 防止非 PG 响应（如 HTTP/1.1 解析出 1.41GB）或恶意蜜罐（0xffffffff）触发 lib/pq Remote OOM。
type safePGConn struct {
	net.Conn
	header    [5]byte
	headerPos int
	remaining int64
}

func (c *safePGConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if vErr := c.inspect(p[:n]); vErr != nil {
			_ = c.Conn.Close()
			return 0, vErr
		}
	}
	return n, err
}

func (c *safePGConn) inspect(data []byte) error {
	for len(data) > 0 {
		if c.remaining > 0 {
			skip := int64(len(data))
			if skip > c.remaining {
				skip = c.remaining
			}
			c.remaining -= skip
			data = data[skip:]
			continue
		}
		need := 5 - c.headerPos
		take := len(data)
		if take > need {
			take = need
		}
		copy(c.header[c.headerPos:], data[:take])
		c.headerPos += take
		data = data[take:]
		if c.headerPos == 5 {
			msgLen := binary.BigEndian.Uint32(c.header[1:5])
			if msgLen < 4 || msgLen > maxPGWireMessageBytes {
				return fmt.Errorf("%w: type=0x%02x len=%d", errPGMessageTooLarge, c.header[0], msgLen)
			}
			c.remaining = int64(msgLen) - 4
			c.headerPos = 0
		}
	}
	return nil
}

type safePGDialer struct {
	ctx     context.Context
	session *common.ScanSession
	timeout time.Duration
}

func (d *safePGDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialTimeout(network, address, d.timeout)
}

func (d *safePGDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = d.timeout
	}
	var (
		conn net.Conn
		err  error
	)
	if d.session != nil {
		conn, err = d.session.DialTCP(d.ctx, network, address, timeout)
	} else {
		conn, err = (&net.Dialer{Timeout: timeout}).DialContext(d.ctx, network, address)
	}
	if err != nil {
		return nil, err
	}
	return &safePGConn{Conn: conn}, nil
}

func openSafePGDB(ctx context.Context, session *common.ScanSession, connStr string, timeout time.Duration) (*sql.DB, error) {
	connector, err := pq.NewConnector(connStr)
	if err != nil {
		return nil, err
	}
	connector.Dialer(&safePGDialer{
		ctx:     ctx,
		session: session,
		timeout: timeout,
	})
	return sql.OpenDB(connector), nil
}

// probePostgreSQLWire 发送 8 字节标准 PostgreSQL SSLRequest 预检目标是否为 PostgreSQL 协议，
// 提前过滤 HTTP/非 PG 端口，避免浪费大量无效凭据连接。
func probePostgreSQLWire(ctx context.Context, info *common.HostInfo, session *common.ScanSession) bool {
	timeout := 3 * time.Second
	if session != nil && session.Config != nil && session.Config.ModuleTimeout() > 0 {
		timeout = session.Config.ModuleTimeout()
	}
	var (
		conn net.Conn
		err  error
	)
	if session != nil {
		conn, err = session.DialTCP(ctx, "tcp", info.Target(), timeout)
	} else {
		conn, err = (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", info.Target())
	}
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
	sslReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslReq); err != nil {
		return false
	}
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return false
	}
	switch first[0] {
	case 'S', 'N':
		return true
	case 'E':
		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return false
		}
		msgLen := binary.BigEndian.Uint32(lenBuf[:])
		return msgLen >= 4 && msgLen <= maxPGWireMessageBytes
	default:
		return false
	}
}

// PostgreSQLPlugin PostgreSQL扫描插件
type PostgreSQLPlugin struct {
	plugins.BasePlugin
}

func NewPostgreSQLPlugin() *PostgreSQLPlugin {
	return &PostgreSQLPlugin{
		BasePlugin: plugins.NewBasePlugin("postgresql"),
	}
}

func (p *PostgreSQLPlugin) Scan(ctx context.Context, info *common.HostInfo, session *common.ScanSession) *ScanResult {
	config := session.Config
	target := info.Target()

	// 先做 PostgreSQL SSLRequest 协议预检，过滤 HTTP 等非 PG 服务
	if !probePostgreSQLWire(ctx, info, session) {
		return &ScanResult{
			Success: false,
			Service: "postgresql",
			Error:   fmt.Errorf("%s", i18n.Tr("service_not_identified", "PostgreSQL")),
		}
	}

	if config.DisableBrute {
		return p.identifyService(ctx, info, session)
	}

	// 先测试未授权访问
	if result := p.testUnauthorizedAccess(ctx, info, session); result != nil && result.Success {
		session.LogVuln(i18n.Tr("postgresql_vuln", target, result.VulInfo))
		return result
	}

	credentials := GenerateCredentials("postgresql", config)
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "postgresql",
			Error:   fmt.Errorf("%s", i18n.GetText("service_no_credentials")),
		}
	}

	// 使用公共框架进行并发凭据测试
	authFn := p.createAuthFunc(info, session)
	testConfig := DefaultConcurrentTestConfigWithTarget(config, info)

	result := TestCredentialsConcurrently(ctx, credentials, authFn, "postgresql", testConfig)

	if result.Success {
		session.LogVuln(i18n.Tr("postgresql_credential", target, result.Username, result.Password))
	}

	return result
}

// createAuthFunc 创建PostgreSQL认证函数
func (p *PostgreSQLPlugin) createAuthFunc(info *common.HostInfo, session *common.ScanSession) AuthFunc {
	return func(ctx context.Context, cred Credential) *AuthResult {
		return p.doPostgreSQLAuth(ctx, info, cred, session)
	}
}

// doPostgreSQLAuth 执行PostgreSQL认证
func (p *PostgreSQLPlugin) doPostgreSQLAuth(ctx context.Context, info *common.HostInfo, cred Credential, session *common.ScanSession) *AuthResult {
	config := session.Config
	state := session.State
	connStr := postgreSQLConnString(cred.Username, cred.Password, info, int64(config.ModuleTimeout().Seconds()))

	db, err := openSafePGDB(ctx, session, connStr, config.ModuleTimeout())
	if err != nil {
		state.IncrementTCPFailedPacketCount()
		return &AuthResult{
			Success:   false,
			ErrorType: classifyPostgreSQLErrorType(err),
			Error:     err,
		}
	}

	db.SetConnMaxLifetime(config.ModuleTimeout())
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, config.ModuleTimeout())
	defer cancel()

	err = db.PingContext(pingCtx)
	if err != nil {
		_ = db.Close()
		state.IncrementTCPFailedPacketCount()
		return &AuthResult{
			Success:   false,
			ErrorType: classifyPostgreSQLErrorType(err),
			Error:     err,
		}
	}

	state.IncrementTCPSuccessPacketCount()

	return &AuthResult{
		Success:   true,
		Conn:      &SQLDBWrapper{db},
		ErrorType: ErrorTypeUnknown,
		Error:     nil,
	}
}

// classifyPostgreSQLErrorType PostgreSQL错误分类
func classifyPostgreSQLErrorType(err error) ErrorType {
	if err == nil {
		return ErrorTypeUnknown
	}

	pgAuthErrors := []string{
		"authentication failed",
		"password authentication failed",
		"role does not exist",
		"invalid authorization",
		"permission denied",
		"unauthorized",
		"invalid credentials",
		"access denied",
		"pq: password authentication failed",
		"pq: role",
		"pq: invalid authorization specification",
		"pq: permission denied",
		"pq: authentication failed",
		"pq: FATAL: password authentication failed",
		"pq: FATAL: role",
	}

	pgNetworkErrors := append(CommonNetworkErrors,
		"dial tcp",
		"connection closed",
		"eof",
		"network error",
		"context deadline exceeded",
		"pq: server closed the connection unexpectedly",
	)

	return ClassifyError(err, pgAuthErrors, pgNetworkErrors)
}

func postgreSQLConnString(username, password string, info *common.HostInfo, timeoutSeconds int64) string {
	u := &url.URL{
		Scheme: "postgres",
		Host:   info.Target(),
		Path:   "postgres",
	}
	if password == "" {
		u.User = url.User(username)
	} else {
		u.User = url.UserPassword(username, password)
	}
	q := u.Query()
	q.Set("sslmode", "disable")
	q.Set("connect_timeout", strconv.FormatInt(timeoutSeconds, 10))
	u.RawQuery = q.Encode()
	return u.String()
}

// testUnauthorizedAccess 测试PostgreSQL未授权访问
func (p *PostgreSQLPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo, session *common.ScanSession) *ScanResult {
	config := session.Config
	state := session.State
	connStr := postgreSQLConnString("postgres", "", info, int64(config.ModuleTimeout().Seconds()))

	db, err := openSafePGDB(ctx, session, connStr, config.ModuleTimeout())
	if err != nil {
		return nil
	}
	defer func() { _ = db.Close() }()

	db.SetConnMaxLifetime(config.ModuleTimeout())
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, config.ModuleTimeout())
	defer cancel()

	err = db.PingContext(pingCtx)
	if err != nil {
		state.IncrementTCPFailedPacketCount()
		return nil
	}

	state.IncrementTCPSuccessPacketCount()

	queryCtx, queryCancel := context.WithTimeout(ctx, config.ModuleTimeout())
	defer queryCancel()

	var version string
	err = db.QueryRowContext(queryCtx, "SELECT version()").Scan(&version)
	if err != nil {
		return &ScanResult{
			Type:    plugins.ResultTypeVuln,
			Success: true,
			Service: "postgresql",
			VulInfo: i18n.GetText("postgresql_trust_unauth"),
		}
	}

	vulInfo := i18n.Tr("postgresql_trust_unauth_version", version)
	vulInfo = truncateRunes(vulInfo, 100)

	return &ScanResult{
		Type:    plugins.ResultTypeVuln,
		Success: true,
		Service: "postgresql",
		VulInfo: vulInfo,
	}
}

func (p *PostgreSQLPlugin) identifyService(ctx context.Context, info *common.HostInfo, session *common.ScanSession) *ScanResult {
	config := session.Config
	state := session.State
	target := info.Target()

	connStr := postgreSQLConnString("invalid", "invalid", info, int64(config.ModuleTimeout().Seconds()))

	db, err := openSafePGDB(ctx, session, connStr, config.ModuleTimeout())
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "postgresql",
			Error:   err,
		}
	}
	defer func() { _ = db.Close() }()

	pingCtx, cancel := context.WithTimeout(ctx, config.ModuleTimeout())
	defer cancel()

	err = db.PingContext(pingCtx)

	if err != nil {
		state.IncrementTCPFailedPacketCount()
	} else {
		state.IncrementTCPSuccessPacketCount()
	}

	var banner string
	if err != nil {
		errMsg := strings.ToLower(err.Error())
		if strings.Contains(errMsg, "postgres") ||
			strings.Contains(errMsg, "authentication") ||
			strings.Contains(errMsg, "database") ||
			strings.Contains(errMsg, "password") ||
			strings.Contains(errMsg, "role") ||
			strings.Contains(errMsg, "user") ||
			strings.Contains(errMsg, "pq:") {
			banner = "PostgreSQL"
		} else {
			return &ScanResult{
				Success: false,
				Service: "postgresql",
				Error:   fmt.Errorf("%s", i18n.Tr("service_not_identified", "PostgreSQL")),
			}
		}
	} else {
		banner = "PostgreSQL"
	}

	session.LogSuccess(i18n.Tr("postgresql_service", target, banner))

	return &ScanResult{
		Type:    plugins.ResultTypeService,
		Success: true,
		Service: "postgresql",
		Banner:  banner,
	}
}

func init() {
	RegisterPluginWithPorts("postgresql", func() Plugin {
		return NewPostgreSQLPlugin()
	}, []int{5432, 5433, 5434})
}
