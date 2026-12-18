package kb

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDirAndSearch(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "entries")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	entries := []string{
		`{"id":"kb001","title":"SQL 注入判据","description":"确认注入点","detail":"单引号报错、布尔差异","commands":["curl T"],"tags":["sqli"],"products":["mysql"]}`,
		`{"id":"kb002","title":"Tomcat 默认口令","description":"manager 弱口令","detail":"tomcat/tomcat","tags":["default-login"],"products":["tomcat"]}`,
	}
	for i, body := range entries {
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := LoadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 {
		t.Fatalf("load = %d", len(loaded))
	}

	hits := Search(loaded, Query{Products: []string{"tomcat"}})
	if len(hits) != 1 || hits[0].Entry.ID != "kb002" {
		t.Fatalf("按产品检索应得 kb002: %+v", hits)
	}
	hits = Search(loaded, Query{Q: "注入"})
	if len(hits) != 1 || hits[0].Entry.ID != "kb001" {
		t.Fatalf("按关键词检索应得 kb001: %+v", hits)
	}
	if got := Search(loaded, Query{}); got != nil {
		t.Fatalf("空条件应返回空: %+v", got)
	}
}

func TestLoadDirOptionalAndValidation(t *testing.T) {
	root := t.TempDir()
	loaded, err := LoadDir(root) // 无 entries/ 目录 → 可选层，nil 无错
	if err != nil || loaded != nil {
		t.Fatalf("entries 缺失应可选: %v %v", loaded, err)
	}

	dir := filepath.Join(root, "entries")
	os.MkdirAll(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"id":"kb001","title":"t"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(root); err == nil {
		t.Fatal("缺 description/detail 应报错")
	}
}
