//go:build plugin_ldap || !plugin_selective

package services

import (
	"context"
	"fmt"
	"time"

	ldaplib "github.com/go-ldap/ldap/v3"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// LDAPPlugin LDAP扫描插件
type LDAPPlugin struct {
	plugins.BasePlugin
}

func NewLDAPPlugin() *LDAPPlugin {
	return &LDAPPlugin{
		BasePlugin: plugins.NewBasePlugin("ldap"),
	}
}

func (p *LDAPPlugin) Scan(ctx context.Context, info *common.HostInfo, session *common.ScanSession) *ScanResult {
	config := session.Config
	if config.DisableBrute {
		return p.identifyService(ctx, info, session)
	}

	target := info.Target()

	// Hash 认证优先：检查是否配置了 Hash 和 Domain
	if len(config.Credentials.HashValues) > 0 && config.Credentials.Domain != "" {
		result := p.tryHashAuth(ctx, info, session)
		if result != nil && result.Success {
			return result
		}
	}

	credentials := GenerateCredentials("ldap", config)
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "ldap",
			Error:   fmt.Errorf("%s", i18n.GetText("service_no_credentials")),
		}
	}

	// 使用公共框架进行并发凭据测试
	authFn := p.createAuthFunc(info, session)
	testConfig := DefaultConcurrentTestConfigWithTarget(config, info)

	result := TestCredentialsConcurrently(ctx, credentials, authFn, "ldap", testConfig)

	if result.Success {
		session.LogVuln(i18n.Tr("ldap_credential", target, result.Username, result.Password))
	}

	return result
}

// createAuthFunc 创建LDAP认证函数
func (p *LDAPPlugin) createAuthFunc(info *common.HostInfo, session *common.ScanSession) AuthFunc {
	return func(ctx context.Context, cred Credential) *AuthResult {
		return p.doLDAPAuth(ctx, info, cred, session)
	}
}

// doLDAPAuth 执行LDAP认证
func (p *LDAPPlugin) doLDAPAuth(ctx context.Context, info *common.HostInfo, cred Credential, session *common.ScanSession) *AuthResult {
	conn, err := p.connectLDAP(ctx, info, session)
	if err != nil {
		return &AuthResult{
			Success:   false,
			ErrorType: classifyLDAPErrorType(err),
			Error:     err,
		}
	}
	stopCancelClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancelClose()

	// 尝试多种DN格式进行绑定测试
	escapedUser := ldaplib.EscapeDN(cred.Username)
	dnFormats := []string{
		fmt.Sprintf("cn=%s,dc=example,dc=com", escapedUser),
		fmt.Sprintf("uid=%s,dc=example,dc=com", escapedUser),
		fmt.Sprintf("cn=%s,ou=users,dc=example,dc=com", escapedUser),
		cred.Username,
	}

	for _, dn := range dnFormats {
		if bindErr := conn.Bind(dn, cred.Password); bindErr == nil {
			return &AuthResult{
				Success:   true,
				Conn:      &ldapConnWrapper{conn},
				ErrorType: ErrorTypeUnknown,
				Error:     nil,
			}
		}
	}

	_ = conn.Close()
	return &AuthResult{
		Success:   false,
		ErrorType: ErrorTypeAuth,
		Error:     fmt.Errorf("%s", i18n.GetText("ldap_all_dn_failed")),
	}
}

// ldapConnWrapper 包装 ldap.Conn 以实现 io.Closer
type ldapConnWrapper struct {
	*ldaplib.Conn
}

func (w *ldapConnWrapper) Close() error {
	return w.Conn.Close()
}

// tryHashAuth 尝试 NTLM Hash 认证
func (p *LDAPPlugin) tryHashAuth(ctx context.Context, info *common.HostInfo, session *common.ScanSession) *ScanResult {
	config := session.Config
	target := info.Target()
	domain := config.Credentials.Domain
	users := config.Credentials.Userdict["ldap"]

	// 如果没有用户名，使用默认用户名
	if len(users) == 0 {
		users = []string{"administrator", "admin"}
	}

	for _, user := range users {
		for _, hash := range config.Credentials.HashValues {
			select {
			case <-ctx.Done():
				return &ScanResult{
					Success: false,
					Service: "ldap",
					Error:   ctx.Err(),
				}
			default:
			}

			result := p.doNTLMHashAuth(ctx, info, domain, user, hash, session)
			if result.Success {
				if result.Conn != nil {
					_ = result.Conn.Close()
				}
				// 截断 hash 用于显示
				displayHash := hash
				if len(hash) > 16 {
					displayHash = hash[:16] + "..."
				}
				session.LogVuln(i18n.Tr("ldap_hash_credential", target, domain, user, displayHash))
				return &ScanResult{
					Type:     plugins.ResultTypeVuln,
					Success:  true,
					Service:  "ldap",
					Username: user,
					Password: hash, // 使用 Password 字段存储 hash
				}
			}
		}
	}

	return nil
}

// doNTLMHashAuth 执行单次 NTLM Hash 认证
func (p *LDAPPlugin) doNTLMHashAuth(ctx context.Context, info *common.HostInfo, domain, username, hash string, session *common.ScanSession) *AuthResult {
	conn, err := p.connectLDAP(ctx, info, session)
	if err != nil {
		return &AuthResult{
			Success:   false,
			ErrorType: classifyLDAPErrorType(err),
			Error:     err,
		}
	}
	stopCancelClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancelClose()

	if err := conn.NTLMBindWithHash(domain, username, hash); err == nil {
		return &AuthResult{
			Success:   true,
			Conn:      &ldapConnWrapper{conn},
			ErrorType: ErrorTypeUnknown,
			Error:     nil,
		}
	}

	_ = conn.Close()
	return &AuthResult{
		Success:   false,
		ErrorType: ErrorTypeAuth,
		Error:     fmt.Errorf("NTLM hash authentication failed"),
	}
}

// connectLDAP 连接LDAP服务器
func (p *LDAPPlugin) connectLDAP(ctx context.Context, info *common.HostInfo, session *common.ScanSession) (*ldaplib.Conn, error) {
	target := info.Target()

	type result struct {
		conn *ldaplib.Conn
		err  error
	}
	resultChan := make(chan result, 1)

	go func() {
		var conn *ldaplib.Conn
		if info.Port == 636 || info.Port == 3269 {
			tlsConn, dialErr := dialServiceTLS(ctx, session, target, session.Config.ModuleTimeout())
			if dialErr != nil {
				resultChan <- result{nil, dialErr}
				return
			}
			conn = ldaplib.NewConn(tlsConn, true)
		} else {
			tcpConn, dialErr := session.DialTCP(ctx, "tcp", target, session.Config.ModuleTimeout())
			if dialErr != nil {
				resultChan <- result{nil, dialErr}
				return
			}
			conn = ldaplib.NewConn(tcpConn, false)
		}
		conn.SetTimeout(session.Config.ModuleTimeout())
		conn.Start()

		resultChan <- result{conn, nil}
	}()

	select {
	case res := <-resultChan:
		return res.conn, res.err
	case <-ctx.Done():
		go func() {
			timer := time.NewTimer(authCleanupWait())
			defer timer.Stop()

			select {
			case res := <-resultChan:
				if res.conn != nil {
					_ = res.conn.Close()
				}
			case <-timer.C:
			}
		}()
		return nil, ctx.Err()
	}
}

// classifyLDAPErrorType LDAP错误分类
func classifyLDAPErrorType(err error) ErrorType {
	if err == nil {
		return ErrorTypeUnknown
	}

	ldapAuthErrors := []string{
		"invalid credentials",
		"authentication failed",
		"bind failed",
		"ldap result code",
		"invalid dn",
		"access denied",
	}

	ldapNetworkErrors := append(CommonNetworkErrors,
		"ldap: connection lost",
		"ldap: connection error",
	)

	return ClassifyError(err, ldapAuthErrors, ldapNetworkErrors)
}

func (p *LDAPPlugin) identifyService(ctx context.Context, info *common.HostInfo, session *common.ScanSession) *ScanResult {
	target := info.Target()

	conn, err := p.connectLDAP(ctx, info, session)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "ldap",
			Error:   err,
		}
	}
	defer func() { _ = conn.Close() }()

	banner := "LDAP"
	session.LogSuccess(i18n.Tr("ldap_service", target, banner))

	return &ScanResult{
		Type:    plugins.ResultTypeService,
		Success: true,
		Service: "ldap",
		Banner:  banner,
	}
}

func init() {
	RegisterPluginWithPorts("ldap", func() Plugin {
		return NewLDAPPlugin()
	}, []int{389, 636, 3268, 3269})
}
