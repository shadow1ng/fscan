package lib

import (
	"strings"
	"testing"

	"github.com/google/cel-go/common/types"
)

// TestDetectPocFormat 测试POC格式检测
func TestDetectPocFormat(t *testing.T) {
	tests := []struct {
		name     string
		yaml     string
		expected PocFormat
	}{
		{
			name: "fscan格式 - 有name和rules",
			yaml: `
name: test-poc
rules:
  - method: GET
    path: /test
`,
			expected: FormatFscan,
		},
		{
			name: "fscan格式 - 有name和groups",
			yaml: `
name: test-poc
groups:
  group1:
    - method: GET
      path: /test
`,
			expected: FormatFscan,
		},
		{
			name: "Nuclei格式 - 有id和info",
			yaml: `
id: test-nuclei
info:
  name: Test Template
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`,
			expected: FormatNuclei,
		},
		{
			name: "未知格式",
			yaml: `
unknown: field
data: test
`,
			expected: FormatUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			format := DetectPocFormat([]byte(tt.yaml))
			if format != tt.expected {
				t.Errorf("DetectPocFormat() = %v, want %v", format, tt.expected)
			}
		})
	}
}

// TestFscanPocAdapter 测试fscan格式适配器
func TestFscanPocAdapter(t *testing.T) {
	yaml := `
name: poc-yaml-test-fscan
set:
  rand: randomInt(10000, 99999)
rules:
  - method: GET
    path: /api/test
    expression: |
      response.status == 200
detail:
  author: test
  links:
    - https://example.com
`

	adapter, err := loadFscanPoc([]byte(yaml))
	if err != nil {
		t.Fatalf("loadFscanPoc() error = %v", err)
	}

	if adapter.GetFormat() != FormatFscan {
		t.Errorf("GetFormat() = %v, want %v", adapter.GetFormat(), FormatFscan)
	}

	if adapter.GetName() != "poc-yaml-test-fscan" {
		t.Errorf("GetName() = %v, want %v", adapter.GetName(), "poc-yaml-test-fscan")
	}

	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}

	if poc.Name != "poc-yaml-test-fscan" {
		t.Errorf("Poc.Name = %v, want %v", poc.Name, "poc-yaml-test-fscan")
	}

	if len(poc.Rules) != 1 {
		t.Errorf("len(Poc.Rules) = %v, want %v", len(poc.Rules), 1)
	}

	if poc.Detail.Author != "test" {
		t.Errorf("Poc.Detail.Author = %v, want %v", poc.Detail.Author, "test")
	}
}

// TestNucleiPocAdapter 测试Nuclei格式适配器
func TestNucleiPocAdapter(t *testing.T) {
	yaml := `
id: test-nuclei-template
info:
  name: Test Nuclei Template
  author: pdteam
  severity: high
  description: Test template for nuclei adapter
  reference:
    - https://example.com/vuln
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
      - "{{BaseURL}}/api"
    matchers:
      - type: word
        words:
          - "admin panel"
          - "dashboard"
      - type: status
        status:
          - 200
`

	adapter, err := loadNucleiPoc([]byte(yaml))
	if err != nil {
		t.Fatalf("loadNucleiPoc() error = %v", err)
	}

	if adapter.GetFormat() != FormatNuclei {
		t.Errorf("GetFormat() = %v, want %v", adapter.GetFormat(), FormatNuclei)
	}

	if adapter.GetName() != "Test Nuclei Template" {
		t.Errorf("GetName() = %v, want %v", adapter.GetName(), "Test Nuclei Template")
	}

	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}

	if poc.Name != "Test Nuclei Template" {
		t.Errorf("Poc.Name = %v, want %v", poc.Name, "Test Nuclei Template")
	}

	// Nuclei的两个path是OR语义，应该转换为2个规则组
	if len(poc.Groups) != 2 {
		t.Fatalf("len(Poc.Groups) = %v, want %v", len(poc.Groups), 2)
	}
	if len(poc.Groups[0].Value) != 1 || len(poc.Groups[1].Value) != 1 {
		t.Fatalf("unexpected group rule counts: %d, %d", len(poc.Groups[0].Value), len(poc.Groups[1].Value))
	}
	if poc.Groups[0].Value[0].Path != "/admin" || poc.Groups[1].Value[0].Path != "/api" {
		t.Fatalf("Nuclei paths = %q, %q; want /admin, /api", poc.Groups[0].Value[0].Path, poc.Groups[1].Value[0].Path)
	}

	if poc.Detail.Author != "pdteam" {
		t.Errorf("Poc.Detail.Author = %v, want %v", poc.Detail.Author, "pdteam")
	}

	// 验证expression包含word匹配
	if poc.Groups[0].Value[0].Expression == "" {
		t.Error("Rule.Expression should not be empty")
	}
}

func TestNormalizeNucleiPath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"{{BaseURL}}", "/"},
		{"{{BaseURL}}/admin", "/admin"},
		{"{{RootURL}}/login", "/login"},
		{" {{BaseURL}}/api?q=1 ", "/api?q=1"},
		{"/plain", "/plain"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := normalizeNucleiPath(tt.in); got != tt.want {
				t.Fatalf("normalizeNucleiPath(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNucleiInfoAcceptsScalarAndListMetadata(t *testing.T) {
	yaml := `
id: metadata-flex
info:
  name: Metadata Flex
  author:
    - alice
    - bob
  reference: https://example.com/ref
http:
  - path:
      - "{{BaseURL}}"
`

	adapter, err := loadNucleiPoc([]byte(yaml))
	if err != nil {
		t.Fatalf("loadNucleiPoc() error = %v", err)
	}
	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}
	if poc.Detail.Author != "alice, bob" {
		t.Fatalf("Author = %q, want alice, bob", poc.Detail.Author)
	}
	if len(poc.Detail.Links) != 1 || poc.Detail.Links[0] != "https://example.com/ref" {
		t.Fatalf("Links = %#v, want scalar reference converted to slice", poc.Detail.Links)
	}
}

func TestAfrogInfoAcceptsScalarAndListMetadata(t *testing.T) {
	yaml := `
id: afrog-metadata-flex
info:
  name: Afrog Metadata Flex
  author: carol
  reference:
    - https://example.com/a
    - https://example.com/b
rules:
  r0:
    request:
      method: GET
      path: "{{BaseURL}}/panel"
    expression: response.status == 200
`

	adapter, err := loadAfrogPoc([]byte(yaml))
	if err != nil {
		t.Fatalf("loadAfrogPoc() error = %v", err)
	}
	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}
	if poc.Detail.Author != "carol" {
		t.Fatalf("Author = %q, want carol", poc.Detail.Author)
	}
	if len(poc.Detail.Links) != 2 {
		t.Fatalf("Links = %#v, want two references", poc.Detail.Links)
	}
}

// TestConvertNucleiMatchers 测试Nuclei matcher转换
func TestConvertNucleiMatchers(t *testing.T) {
	tests := []struct {
		name              string
		matchers          []NucleiMatcher
		matchersCondition string
		wantContains      string
	}{
		{
			name: "单个word matcher",
			matchers: []NucleiMatcher{
				{
					Type:  "word",
					Words: []string{"admin"},
				},
			},
			matchersCondition: "",
			wantContains:      "response.body.bcontains",
		},
		{
			name: "单个status matcher",
			matchers: []NucleiMatcher{
				{
					Type:   "status",
					Status: []int{200},
				},
			},
			matchersCondition: "",
			wantContains:      "response.status == 200",
		},
		{
			name: "多个matcher - AND条件",
			matchers: []NucleiMatcher{
				{
					Type:  "word",
					Words: []string{"admin"},
				},
				{
					Type:   "status",
					Status: []int{200},
				},
			},
			matchersCondition: "",
			wantContains:      "&&",
		},
		{
			name: "多个matcher - OR条件",
			matchers: []NucleiMatcher{
				{
					Type:  "word",
					Words: []string{"admin"},
				},
				{
					Type:   "status",
					Status: []int{200},
				},
			},
			matchersCondition: "or",
			wantContains:      "||",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := convertNucleiMatchers(tt.matchers, tt.matchersCondition)
			if result == "" {
				t.Error("convertNucleiMatchers() returned empty string")
			}
			// 简单验证是否包含预期内容
			if tt.wantContains != "" {
				found := false
				for _, word := range []string{tt.wantContains} {
					if contains(result, word) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("convertNucleiMatchers() = %v, want to contain %v", result, tt.wantContains)
				}
			}
		})
	}
}

func TestConvertNucleiMatchersEscapesCELByteLiterals(t *testing.T) {
	matchers := []NucleiMatcher{
		{
			Type:  "word",
			Words: []string{`C:\Windows "System32"`},
		},
		{
			Type:  "regex",
			Regex: []string{`admin\\d+"`},
		},
	}

	expr := convertNucleiMatchers(matchers, "and")
	if !strings.Contains(expr, `C:\\Windows \"System32\"`) {
		t.Fatalf("word matcher was not escaped correctly: %s", expr)
	}
	if !strings.Contains(expr, `admin\\\\d+\"`) {
		t.Fatalf("regex matcher was not escaped correctly: %s", expr)
	}
	if !strings.Contains(expr, `.bmatches(response.body)`) {
		t.Fatalf("regex matcher should use pattern receiver and response body argument: %s", expr)
	}
}

func TestConvertNucleiMatchersRespectsHeaderPart(t *testing.T) {
	expr := convertNucleiMatchers([]NucleiMatcher{
		{
			Type:  "word",
			Words: []string{"nginx"},
			Part:  "header",
		},
	}, "")

	result, err := Evaluate(GetBaseEnv(), expr, map[string]interface{}{
		"response": &Response{
			Headers: map[string]string{"Server": "nginx"},
			Body:    []byte("no match in body"),
		},
	})
	if err != nil {
		t.Fatalf("Evaluate(%q) error = %v", expr, err)
	}
	if result != types.True {
		t.Fatalf("header matcher result = %v, want true; expr = %s", result, expr)
	}
}

func TestConvertNucleiMatchersRespectsAllPart(t *testing.T) {
	expr := convertNucleiMatchers([]NucleiMatcher{
		{
			Type:  "regex",
			Regex: []string{`JSESSIONID=\w+`},
			Part:  "all",
		},
	}, "")

	result, err := Evaluate(GetBaseEnv(), expr, map[string]interface{}{
		"response": &Response{
			Headers: map[string]string{"Set-Cookie": "JSESSIONID=abc123"},
			Body:    []byte("no match in body"),
		},
	})
	if err != nil {
		t.Fatalf("Evaluate(%q) error = %v", expr, err)
	}
	if result != types.True {
		t.Fatalf("all matcher result = %v, want true; expr = %s", result, expr)
	}
}

func TestConvertNucleiMatchersRespectsNegative(t *testing.T) {
	expr := convertNucleiMatchers([]NucleiMatcher{
		{
			Type:     "word",
			Words:    []string{"error"},
			Negative: true,
		},
	}, "")

	result, err := Evaluate(GetBaseEnv(), expr, map[string]interface{}{
		"response": &Response{Body: []byte("fatal error")},
	})
	if err != nil {
		t.Fatalf("Evaluate(%q) error = %v", expr, err)
	}
	if result != types.False {
		t.Fatalf("negative matcher result = %v, want false; expr = %s", result, expr)
	}
}

func TestConvertNucleiMatchersConditionIsCaseInsensitive(t *testing.T) {
	expr := convertNucleiMatchers([]NucleiMatcher{
		{
			Type:      "word",
			Words:     []string{"alpha", "beta"},
			Condition: "OR",
		},
	}, "AND")
	if !strings.Contains(expr, " || ") {
		t.Fatalf("matcher condition should be case-insensitive OR: %s", expr)
	}

	expr = convertNucleiMatchers([]NucleiMatcher{
		{Type: "word", Words: []string{"alpha"}},
		{Type: "word", Words: []string{"beta"}},
	}, "OR")
	if !strings.Contains(expr, " || ") {
		t.Fatalf("matchers-condition should be case-insensitive OR: %s", expr)
	}
}

func TestConvertNucleiMatchersTypeIsCaseInsensitive(t *testing.T) {
	expr := convertNucleiMatchers([]NucleiMatcher{
		{
			Type:  "WORD",
			Words: []string{"admin"},
		},
	}, "")
	if !strings.Contains(expr, `response.body.bcontains(b"admin")`) {
		t.Fatalf("matcher type should be case-insensitive: %s", expr)
	}
}

// contains 检查字符串是否包含子串
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) && hasSubstring(s, substr))
}

func hasSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// TestLoadUniversalPoc 测试通用加载器
func TestLoadUniversalPoc(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		yaml     string
		wantType PocFormat
		wantErr  bool
	}{
		{
			name:     "加载fscan格式",
			filename: "test-fscan.yml",
			yaml: `
name: test-fscan
rules:
  - method: GET
    path: /test
`,
			wantType: FormatFscan,
			wantErr:  false,
		},
		{
			name:     "加载nuclei格式",
			filename: "test-nuclei.yaml",
			yaml: `
id: test-nuclei
info:
  name: Test
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`,
			wantType: FormatNuclei,
			wantErr:  false,
		},
		{
			name:     "未知格式报错",
			filename: "test-unknown.yml",
			yaml: `
unknown: format
`,
			wantType: FormatUnknown,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			poc, err := LoadUniversalPoc(tt.filename, []byte(tt.yaml))
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadUniversalPoc() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil {
				if poc.GetFormat() != tt.wantType {
					t.Errorf("LoadUniversalPoc() format = %v, want %v", poc.GetFormat(), tt.wantType)
				}

				// 验证转换为fscan格式
				fscanPoc, err := poc.ToFscanPoc()
				if err != nil {
					t.Errorf("ToFscanPoc() error = %v", err)
				}
				if fscanPoc == nil {
					t.Error("ToFscanPoc() returned nil")
				}
			}
		})
	}
}

// TestXrayOutputToSearch 测试 xray output 字段到 Search 的转换
func TestXrayOutputToSearch(t *testing.T) {
	// 多步POC: r0 提取 cookie，r1 使用 {{cookie}}
	yamlData := `
name: poc-yaml-test-cookie-extract
transport: http
rules:
  r0:
    request:
      method: POST
      path: /login
      headers:
        Content-Type: text/xml
      body: userID=admin
      follow_redirects: false
    expression: response.status == 200
    output:
      search: "Set-Cookie:(?P<cookie>.*)"
  r1:
    request:
      method: GET
      path: "{{BaseURL}}/admin/dashboard"
      headers:
        Cookie: "{{cookie}}"
    expression: response.status == 200
detail:
  author: test
`

	adapter, err := loadXrayPoc([]byte(yamlData))
	if err != nil {
		t.Fatalf("loadXrayPoc() error = %v", err)
	}

	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}

	if len(poc.Rules) != 2 {
		t.Fatalf("len(Poc.Rules) = %d, want 2", len(poc.Rules))
	}

	// r0 应该有 Search 字段（从 output.search 转换）
	if poc.Rules[0].Search == "" {
		t.Error("Rules[0].Search should not be empty — output.search was not converted")
	}
	if !strings.Contains(poc.Rules[0].Search, "cookie") {
		t.Errorf("Rules[0].Search = %q, should contain 'cookie'", poc.Rules[0].Search)
	}

	// r1 不应该有 Search（没有 output 字段）
	if poc.Rules[1].Search != "" {
		t.Errorf("Rules[1].Search = %q, should be empty", poc.Rules[1].Search)
	}

	// r1 的 Headers 应保留 {{cookie}} 占位符
	if poc.Rules[1].Headers["Cookie"] != `{{cookie}}` {
		t.Errorf("Rules[1].Headers[Cookie] = %q, want %q", poc.Rules[1].Headers["Cookie"], `{{cookie}}`)
	}
	if poc.Rules[1].Path != "/admin/dashboard" {
		t.Errorf("Rules[1].Path = %q, want /admin/dashboard", poc.Rules[1].Path)
	}
}

// TestXrayNoOutput 测试 xray 没有 output 字段时 Search 为空（回归）
func TestXrayNoOutput(t *testing.T) {
	yamlData := `
name: poc-yaml-test-simple
transport: http
rules:
  r0:
    request:
      method: GET
      path: /api/test
    expression: response.status == 200
detail:
  author: test
`

	adapter, err := loadXrayPoc([]byte(yamlData))
	if err != nil {
		t.Fatalf("loadXrayPoc() error = %v", err)
	}

	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}

	if len(poc.Rules) != 1 {
		t.Fatalf("len(Poc.Rules) = %d, want 1", len(poc.Rules))
	}

	if poc.Rules[0].Search != "" {
		t.Errorf("Rules[0].Search = %q, should be empty when no output field", poc.Rules[0].Search)
	}
}

// TestAfrogOutputToSearch 测试 afrog output 字段到 Search 的转换
func TestAfrogOutputToSearch(t *testing.T) {
	yamlData := `
id: test-afrog-cookie
info:
  name: 测试Cookie提取
  author: test
  severity: high
rules:
  r0:
    request:
      method: POST
      path: /login
      headers:
        Content-Type: application/x-www-form-urlencoded
      body: username=admin&password=123456
    expression: response.status == 200 && response.body.bcontains(b"success")
    output:
      search: "Set-Cookie:(?P<sessid>.*)"
  r1:
    request:
      method: GET
      path: "{{BaseURL}}/panel"
      headers:
        Cookie: "{{sessid}}"
    expression: response.status == 200 && response.body.bcontains(b"admin")
`

	adapter, err := loadAfrogPoc([]byte(yamlData))
	if err != nil {
		t.Fatalf("loadAfrogPoc() error = %v", err)
	}

	poc, err := adapter.ToFscanPoc()
	if err != nil {
		t.Fatalf("ToFscanPoc() error = %v", err)
	}

	if len(poc.Rules) != 2 {
		t.Fatalf("len(Poc.Rules) = %d, want 2", len(poc.Rules))
	}

	if poc.Rules[0].Search == "" {
		t.Error("Rules[0].Search should not be empty — output.search was not converted")
	}

	// r1 的占位符应对应捕获组名 sessid
	if poc.Rules[1].Headers["Cookie"] != `{{sessid}}` {
		t.Errorf("Rules[1].Headers[Cookie] = %q, want %q", poc.Rules[1].Headers["Cookie"], `{{sessid}}`)
	}
	if poc.Rules[1].Path != "/panel" {
		t.Errorf("Rules[1].Path = %q, want /panel", poc.Rules[1].Path)
	}
}
