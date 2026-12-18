package finger

import (
	"os"
	"path/filepath"
	"testing"
)

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "fingers", "http")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	regexps := `- name: nginx
  rule:
    - regexps:
        header: ['nginx']
- name: poweredby
  rule:
    - regexps:
        regexp:
          - 'X-Powered-By: ([\x20-\x7e]+)'
- name: myapp
  focus: true
  rule:
    - regexps:
        body: ['powered by myapp']
        favicon:
          md5: ['d41d8cd98f00b204e9800998ecf8427e']
`
	if err := os.WriteFile(filepath.Join(dir, "component.yaml"), []byte(regexps), 0o644); err != nil {
		t.Fatal(err)
	}
	dsl := `APACHE-ActiveMQ:
  - '(title="Apache ActiveMQ" && header!="couchdb") || banner="Apache ActiveMQ"'
BadExpr:
  - 'field_missing="x"'
`
	if err := os.MkdirAll(filepath.Join(root, "fingers", "dsl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "fingers", "dsl", "dddd.yaml"), []byte(dsl), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLoadDirAndMatchRegexps(t *testing.T) {
	s, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	rules, dsl := s.Counts()
	if rules != 3 || dsl != 1 { // BadExpr 编译失败被跳过，只计可用的 1 条
		t.Fatalf("counts rules=%d dsl=%d", rules, dsl)
	}
	// 2 条 DSL 里 1 条无法编译 → warning
	if len(s.Warnings()) == 0 {
		t.Fatal("无效 DSL 表达式应产生 warning")
	}

	obs := &Observation{
		HeaderText: "Server: nginx\r\nContent-Type: text/html",
		Status:     200,
	}
	matches := s.Match(obs)
	if len(matches) != 1 || matches[0].Name != "nginx" {
		t.Fatalf("matches = %+v", matches)
	}
	if matches[0].Protocol != "http" || matches[0].Category != "http/component" {
		t.Fatalf("match 元数据 = %+v", matches[0])
	}
}

func TestVersionCaptureFromRegexp(t *testing.T) {
	s, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	obs := &Observation{
		Banner: "200 OK\r\nX-Powered-By: PHP/8.1.2",
		Status: 200,
	}
	matches := s.Match(obs)
	var hit *Match
	for i := range matches {
		if matches[i].Name == "poweredby" {
			hit = &matches[i]
		}
	}
	if hit == nil || hit.Version != "PHP/8.1.2" {
		t.Fatalf("版本捕获应得 PHP/8.1.2，实际 %+v", hit)
	}
}

func TestFaviconAndFocus(t *testing.T) {
	s, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	obs := &Observation{Body: "hello powered by myapp world", IconMD5: "d41d8cd98f00b204e9800998ecf8427e"}
	matches := s.Match(obs)
	var hit *Match
	for i := range matches {
		if matches[i].Name == "myapp" {
			hit = &matches[i]
		}
	}
	if hit == nil || !hit.Focus {
		t.Fatalf("favicon+body 应命中 myapp 且 focus: %+v", matches)
	}
}

func TestDSLMatchAndNegation(t *testing.T) {
	s, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	hit := s.Match(&Observation{Title: "Apache ActiveMQ", HeaderText: "Server: Jetty"})
	if len(hit) != 1 || hit[0].Name != "APACHE-ActiveMQ" || hit[0].Source != "dsl" {
		t.Fatalf("DSL 命中应得 APACHE-ActiveMQ: %+v", hit)
	}
	// header 含 couchdb → 与门不成立；banner 兜底也不满足 → 不命中
	if got := s.Match(&Observation{Title: "Apache ActiveMQ", HeaderText: "couchdb"}); len(got) != 0 {
		t.Fatalf("带排除词不应命中: %+v", got)
	}
}

func TestHasAndGet(t *testing.T) {
	s, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if !s.Has("NGINX") || s.Has("not-exist") {
		t.Fatal("Has 大小写不敏感匹配失败")
	}
	if len(s.Get("nginx")) != 1 {
		t.Fatal("Get 应返回同名规则")
	}
}
