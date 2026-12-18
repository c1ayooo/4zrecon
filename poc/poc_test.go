package poc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/c1ayooo/4zrecon/finger"
)

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "pocs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("CVE-2017-12615.yaml", `id: CVE-2017-12615
finger:
  - tomcat
info:
  name: Tomcat PUT RCE
  severity: high
  tags: cve,rce,intrusive
  classification:
    cvss-score: 8.1
    cve-id: CVE-2017-12615
    cpe: cpe:2.3:a:apache:tomcat:7.0:*:*:*:*:*:*:*
  metadata:
    vendor: apache
    product: tomcat
    verified: true
http: []
`)
	write("tomcat-panel.yaml", `id: tomcat-panel
finger:
  - tomcat
info:
  name: Tomcat Panel Detect
  severity: info
  tags: panel,detect
  metadata:
    vendor: apache
    product: tomcat
http: []
`)
	write("generic.yaml", `id: generic-no-binding
info:
  name: No Binding
  severity: info
http: []
`)
	// 别名表：tomcat 别名 apache_tomcat
	aliases := `version: 1
fingers:
  tomcat:
    aliases: [apache_tomcat, Tomcat-Monitor-uses-WADL]
    cpe:
      - vendor: apache
        product: tomcat
`
	if err := os.MkdirAll(filepath.Join(root, "aliases"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "aliases", "cpe.yaml"), []byte(aliases), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLoadDirCounts(t *testing.T) {
	ix, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if ix.Count() != 3 {
		t.Fatalf("count = %d", ix.Count())
	}
	if ix.Get("CVE-2017-12615") == nil || ix.Get("nope") != nil {
		t.Fatal("Get 按 id 查找失败")
	}
	names := ix.FingerNames()
	if len(names) != 1 || names[0] != "tomcat" {
		t.Fatalf("FingerNames = %v", names)
	}
}

func TestExplicitFingerAndAliasLookup(t *testing.T) {
	root := fixtureRoot(t)
	ix, err := LoadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	aliases, err := finger.LoadAliases(root)
	if err != nil {
		t.Fatal(err)
	}
	ix.AddAliases(aliases)

	if got := ix.byFingerLookup("tomcat"); len(got) != 2 {
		t.Fatalf("显式 finger 应命中 2 条，实际 %d", len(got))
	}
	// 别名（POC 里没写这个名）→ 通过别名表挂到 tomcat 的模板
	if got := ix.byFingerLookup("apache_tomcat"); len(got) != 2 {
		t.Fatalf("别名应命中同样 2 条，实际 %d", len(got))
	}
	// CPE 自动绑定
	if got := ix.byCPELookup("apache", "tomcat"); len(got) != 2 {
		t.Fatalf("CPE 应命中 2 条，实际 %d", len(got))
	}
}

func TestSelectRankingDetectVsExploit(t *testing.T) {
	root := fixtureRoot(t)
	ix, err := LoadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	aliases, _ := finger.LoadAliases(root)
	ix.AddAliases(aliases)

	inRange := true
	detect, err := ix.Select(Query{
		Fingers: []FingerHit{{Name: "tomcat", Version: "7.0.79"}},
		Mode:    "detect", Limit: 10,
		Intel: map[string]VulnMeta{"CVE-2017-12615": {CVEID: "CVE-2017-12615", VersionInRange: &inRange}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(detect) != 2 {
		t.Fatalf("detect 候选应 2 条，实际 %d", len(detect))
	}
	if detect[0].Template.ID != "tomcat-panel" {
		t.Fatalf("detect 模式面板检测应排第一，实际 %s（score %.1f vs %.1f）",
			detect[0].Template.ID, detect[0].Score, detect[1].Score)
	}
	if detect[0].MatchedBy != "finger" || detect[0].Confidence != "high" {
		t.Fatalf("detect 首位应 finger/high: %+v", detect[0])
	}

	exploit, err := ix.Select(Query{
		Fingers: []FingerHit{{Name: "tomcat", Version: "7.0.79"}},
		Mode:    "exploit", Limit: 10,
		Intel: map[string]VulnMeta{"CVE-2017-12615": {CVEID: "CVE-2017-12615", VersionInRange: &inRange}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if exploit[0].Template.ID != "CVE-2017-12615" {
		t.Fatalf("exploit 模式 CVE 利用应排第一，实际 %s", exploit[0].Template.ID)
	}
}

func TestSelectCVEFallback(t *testing.T) {
	ix, err := LoadDir(fixtureRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	sel, err := ix.Select(Query{CVEIDs: []string{"cve-2017-12615"}, Mode: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != 1 || sel[0].MatchedBy != "cve" {
		t.Fatalf("CVE 反向兜底应命中 1 条 cve 路径: %+v", sel)
	}
}

func TestDuplicateIDRejected(t *testing.T) {
	root := fixtureRoot(t)
	dup := filepath.Join(root, "pocs", "dup.yaml")
	if err := os.WriteFile(dup, []byte("id: tomcat-panel\ninfo:\n  name: dup\n  severity: info\nhttp: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(root); err == nil {
		t.Fatal("重复 id 应报错")
	}
}
