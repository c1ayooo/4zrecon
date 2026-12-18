package brief

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/c1ayooo/4zrecon/finger"
	"github.com/c1ayooo/4zrecon/intel"
	"github.com/c1ayooo/4zrecon/kb"
	"github.com/c1ayooo/4zrecon/poc"
)

// fixtureRoot 造一个最小模板仓：nginx 指纹 + 2 个 POC + 1 条知识 + 别名表。
func fixtureRoot(t *testing.T) string {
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
	mk("fingers/http/component.yaml", `- name: nginx
  rule:
    - regexps:
        header: ['nginx']
        regexp:
          - 'Server: nginx/([\d.]+)'
`)
	mk("pocs/CVE-2021-41773.yaml", `id: CVE-2021-41773
finger:
  - nginx
info:
  name: Apache Path Traversal
  severity: critical
  tags: cve,intrusive
  classification:
    cve-id: CVE-2021-41773
  metadata:
    vendor: apache
    product: http_server
http: []
`)
	mk("pocs/nginx-panel.yaml", `id: nginx-panel
finger:
  - nginx
info:
  name: Nginx Detect
  severity: info
  tags: detect
http: []
`)
	mk("entries/kb500.json", `{"id":"kb500","title":"nginx 调优残留","description":"server_token 泄露","detail":"off 未关闭","tags":["nginx"],"products":["nginx"]}`)
	mk("aliases/cpe.yaml", "version: 1\nfingers:\n  nginx:\n    aliases: [nginx]\n    cpe:\n      - vendor: nginx\n        product: nginx\n")
	return root
}

type fakeIntel struct{}

func (fakeIntel) SearchVulns(_ context.Context, vendor, product, version string, limit int) ([]intel.VulnHit, error) {
	if product != "nginx" && product != "http_server" {
		return nil, nil
	}
	score := 9.8
	epss := 0.97
	inRange := version == "1.24.0"
	return []intel.VulnHit{{
		CVEID: "CVE-2021-41773", Severity: "CRITICAL", Score: &score,
		EPSS: &epss, KEV: true, Title: "Apache path traversal",
		Cwes: []string{"CWE-22"}, VersionInRange: &inRange,
	}}, nil
}

type fakeSkills struct{}

func (fakeSkills) ByCWE(cwes []string) []string {
	for _, c := range cwes {
		if c == "CWE-22" {
			return []string{"lfi-traversal"}
		}
	}
	return nil
}

func TestBriefEndToEnd(t *testing.T) {
	eng, err := Load(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	eng.Intel = fakeIntel{}
	eng.Skills = fakeSkills{}

	res, err := eng.Brief(context.Background(), Input{
		Observation: &finger.Observation{HeaderText: "Server: nginx/1.24.0", Status: 200},
		Mode:        "detect",
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.FingerHits) != 1 || res.FingerHits[0].Name != "nginx" || res.FingerHits[0].Version != "1.24.0" {
		t.Fatalf("指纹命中 = %+v", res.FingerHits)
	}
	if len(res.Vulns) != 1 || res.Vulns[0].CVEID != "CVE-2021-41773" {
		t.Fatalf("情报 = %+v", res.Vulns)
	}
	if len(res.POCs) == 0 {
		t.Fatal("应有 POC 候选")
	}
	// detect 模式：非 intrusive 的面板检测应排第一
	if res.POCs[0].Template.ID != "nginx-panel" {
		t.Fatalf("detect 首位应 nginx-panel，实际 %s", res.POCs[0].Template.ID)
	}
	if len(res.KB) == 0 || res.KB[0].Entry.ID != "kb500" {
		t.Fatalf("知识 = %+v", res.KB)
	}
	if len(res.Skills) != 1 || res.Skills[0] != "lfi-traversal" {
		t.Fatalf("skills = %v", res.Skills)
	}
}

func TestBriefWithoutIntelStillSelects(t *testing.T) {
	eng, err := Load(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Brief(context.Background(), Input{
		Fingers: []poc.FingerHit{{Name: "nginx"}},
		Mode:    "all",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.POCs) != 2 {
		t.Fatalf("无情报时仍应按绑定给出 2 条候选，实际 %d", len(res.POCs))
	}
	found := false
	for _, n := range res.Notes {
		if len(n) > 0 && (n[0] != 0) && contains(n, "漏洞情报未注入") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应提示情报未注入: %v", res.Notes)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

var _ = kb.Hit{} // 保持 import 稳定（结构未直接使用）
