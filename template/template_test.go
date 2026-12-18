package template

import (
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("README.md", "# fixture\n")
	mk("fingers/http/component.yaml", `- name: nginx
  rule:
    - regexps:
        header: ['nginx']
- name: nginx
  rule:
    - regexps:
        body: ['nginx']
`)
	mk("fingers/dsl/dddd.yaml", "SomeTool:\n  - 'title=\"SomeTool\"'\n")
	mk("pocs/a.yaml", "id: a\nfinger:\n  - nginx\ninfo:\n  name: A\n  severity: info\nhttp: []\n")
	mk("pocs/b.yaml", "id: b\nfinger:\n  - ghost-finger\ninfo:\n  name: B\n  severity: info\nhttp: []\n")
	mk("entries/kb001.json", `{"id":"kb001","title":"t","description":"d","detail":"x"}`)
	mk("aliases/cpe.yaml", "version: 1\nfingers:\n  nginx:\n    aliases: [nginx]\n")
	return root
}

func TestValidateFixtureReport(t *testing.T) {
	rep, err := Validate(fixture(t), Options{Bindings: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FingerNames != 2 || rep.DuplicateFit != 1 {
		t.Fatalf("fingers=%d dups=%d（同名 nginx 应计一次重复）", rep.FingerNames, rep.DuplicateFit)
	}
	if rep.POCs != 2 || rep.POCsWithFing != 2 || rep.Entries != 1 || rep.Aliases != 1 {
		t.Fatalf("统计不符: %+v", rep)
	}
	// 未解析绑定：ghost-finger
	found := false
	for _, u := range rep.UnresolvedFingers {
		if u == "ghost-finger" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应报告未解析 finger: %v", rep.UnresolvedFingers)
	}
	// SomeTool 无 POC 绑定 → 覆盖缺口
	found = false
	for _, f := range rep.FingersWithoutPOC {
		if f == "SomeTool" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应报告无 POC 指纹: %v", rep.FingersWithoutPOC)
	}
	if rep.Blocking() {
		t.Fatalf("warning 不应阻断: %v", rep.Errors)
	}
}

func TestValidateStructuralErrors(t *testing.T) {
	root := t.TempDir()
	// fingers 缺失 → 直接 error
	if _, err := Validate(root, Options{}); err == nil {
		t.Fatal("fingers 缺失应返回 error")
	}
	// POC id 重复 → LoadDir error
	mk := func(rel, body string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	mk("fingers/http/x.yaml", "- name: x\n  rule:\n    - regexps:\n        header: ['x']\n")
	mk("pocs/a.yaml", "id: dup\ninfo:\n  name: A\n  severity: info\nhttp: []\n")
	mk("pocs/b.yaml", "id: dup\ninfo:\n  name: B\n  severity: info\nhttp: []\n")
	rep, err := Validate(root, Options{})
	if err == nil {
		t.Fatal("POC id 重复应返回 error")
	}
	_ = rep
}
