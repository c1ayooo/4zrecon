package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"github.com/c1ayooo/4zrecon/ghintel"
	"reflect"
	"testing"
	"time"
)

// fakeGitHub 模拟 /repos/{repo}、/commits/{ref}、/tarball/{ref} 三个端点。
type fakeGitHub struct {
	mux    *http.ServeMux
	commit string
	tree   map[string]string            // 当前 head 的树
	trees  map[string]map[string]string // 按 commit 固定的树（回退测试用）
}

func newFakeGitHub(t *testing.T, commit string, tree map[string]string) (*fakeGitHub, *httptest.Server) {
	t.Helper()
	f := &fakeGitHub{mux: http.NewServeMux(), commit: commit, tree: tree,
		trees: map[string]map[string]string{commit: tree}}
	f.mux.HandleFunc("GET /repos/owner/repo", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"default_branch": "main"})
	})
	// ghintel.LatestCommit 走列表端点 /commits?sha=<ref>，取首个元素。
	f.mux.HandleFunc("GET /repos/owner/repo/commits", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"sha": f.commit}})
	})
	f.mux.HandleFunc("GET /repos/owner/repo/tarball/", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/repos/owner/repo/tarball/")
		tree, ok := f.trees[ref]
		if !ok {
			tree = f.tree
		}
		w.Write(tarballBytes(t, "owner-repo-"+ref, tree))
	})
	srv := httptest.NewServer(f.mux)
	t.Cleanup(srv.Close)
	return f, srv
}

func tarballBytes(t *testing.T, prefix string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{Name: prefix + "/" + name, Mode: 0o644, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func testConfig(srv *httptest.Server) Config {
	// Config.Client 现在是 ghintel.Client，Base 指向 httptest。
	c, err := ghintel.New(ghintel.Config{Base: srv.URL})
	if err != nil {
		panic(err)
	}
	return Config{Repo: "owner/repo", Ref: "main", Client: c}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSyncFirstPassThenUnchanged(t *testing.T) {
	f, srv := newFakeGitHub(t, "c1", map[string]string{
		"fingers/http/component.yaml": "- name: nginx\n  rule:\n    - regexps:\n        header: ['nginx']\n",
		"pocs/x.yaml":                 "id: x\ninfo:\n  name: X\n  severity: info\nhttp: []\n",
		"entries/kb999.json":          `{"id":"kb999","title":"t","description":"d","detail":"x"}`,
	})
	root := t.TempDir()
	mgr, err := New(context.Background(), root, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := mgr.SyncWait(testConfig(srv), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusSynced {
		t.Fatalf("第一趟应 synced，实际 %s", res.Status)
	}
	if _, err := os.Stat(filepath.Join(root, treeDirName, "fingers/http/component.yaml")); err != nil {
		t.Fatalf("tree 未换入: %v", err)
	}
	st := mgr.Status()
	if st.State.Commit != "c1" || st.State.Head != "c1" {
		t.Fatalf("state commit/head = %s/%s", st.State.Commit, st.State.Head)
	}

	// head 不变 → unchanged
	f.commit = "c1"
	res, err = mgr.SyncWait(testConfig(srv), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUnchanged {
		t.Fatalf("第二趟应 unchanged，实际 %s", res.Status)
	}

	// head 变化 → synced，且 PreviousCommit 记录回退目标
	f.commit = "c2"
	c2tree := map[string]string{
		"fingers/http/component.yaml": "- name: nginx\n  rule:\n    - regexps:\n        header: ['nginx']\n",
		"pocs/x.yaml":                 "id: x2\ninfo:\n  name: X2\n  severity: low\nhttp: []\n",
		"entries/kb999.json":          `{"id":"kb999","title":"t","description":"d","detail":"x"}`,
	}
	f.tree = c2tree
	f.trees["c2"] = c2tree
	res, err = mgr.SyncWait(testConfig(srv), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusSynced || res.Added != 0 || res.Updated != 1 || res.Deleted != 0 {
		t.Fatalf("第三趟应 synced(updated=1)，实际 %s added=%d updated=%d deleted=%d",
			res.Status, res.Added, res.Updated, res.Deleted)
	}
	st = mgr.Status()
	if st.State.PreviousCommit != "c1" {
		t.Fatalf("PreviousCommit 应为 c1，实际 %s", st.State.PreviousCommit)
	}

	// 回退到 c1；Head 保持 c2，同一 head 不会重复套用
	res, err = mgr.SyncWait(testConfig(srv), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusRolledBack {
		t.Fatalf("回退趟应 rolled-back，实际 %s", res.Status)
	}
	st = mgr.Status()
	if st.State.Commit != "c1" || st.State.Head != "c2" {
		t.Fatalf("回退后 commit/head = %s/%s", st.State.Commit, st.State.Head)
	}
	body, _ := os.ReadFile(filepath.Join(root, treeDirName, "pocs/x.yaml"))
	if !bytes.Contains(body, []byte("id: x\n")) {
		t.Fatalf("回退后 tree 应回到 c1 内容，实际 %q", body)
	}
}

func TestSyncValidationFailureKeepsOldTree(t *testing.T) {
	f, srv := newFakeGitHub(t, "c1", map[string]string{
		"pocs/ok.yaml": "id: ok\ninfo:\n  name: OK\n  severity: info\nhttp: []\n",
	})
	root := t.TempDir()
	mgr, err := New(context.Background(), root, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SyncWait(testConfig(srv), ""); err != nil {
		t.Fatal(err)
	}

	f.commit = "c2"
	f.tree["pocs/ok.yaml"] = "id: dup\ninfo: {}\n" // 非法：缺 name
	calls := 0
	mgr.validate = func(dir string) error {
		calls++
		return errValidation("故意失败")
	}
	res, err := mgr.SyncWait(testConfig(srv), "")
	if err != nil {
		t.Fatalf("校验失败应记入 Result 而不是返回错误: %v", err)
	}
	if res.Status != StatusFailed || calls != 1 {
		t.Fatalf("res=%s calls=%d", res.Status, calls)
	}
	st := mgr.Status()
	if st.State.Commit != "c1" || st.State.ConsecutiveFailures != 1 {
		t.Fatalf("失败趟不应推进 commit；commit=%s failures=%d", st.State.Commit, st.State.ConsecutiveFailures)
	}
	if _, err := os.Stat(filepath.Join(root, treeDirName, "pocs/ok.yaml")); err != nil {
		t.Fatal("旧树应保持可用")
	}
}

type errValidation string

func (e errValidation) Error() string { return string(e) }

func TestCorruptStateRefusesPass(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, stateFileName), "{broken")
	_, srv := newFakeGitHub(t, "c1", map[string]string{"pocs/a.yaml": "id: a\ninfo:\n  name: A\n  severity: info\nhttp: []\n"})
	mgr, err := New(context.Background(), root, nil, nil)
	if err == nil {
		t.Fatal("损坏清单应返回错误")
	}
	res, err := mgr.SyncWait(testConfig(srv), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusFailed || res.Error == "" {
		t.Fatalf("损坏清单应让趟拒绝执行: %+v", res)
	}
}

func TestDiffManifest(t *testing.T) {
	oldM := []FileRecord{{Path: "a", SHA256: "1"}, {Path: "b", SHA256: "2"}}
	newM := []FileRecord{{Path: "a", SHA256: "1"}, {Path: "c", SHA256: "3"}}
	added, updated, deleted := diffManifest(oldM, newM)
	if added != 1 || updated != 0 || deleted != 1 {
		t.Fatalf("added=%d updated=%d deleted=%d", added, updated, deleted)
	}
	if !reflect.DeepEqual(manifestOf(nil), manifestOf(nil)) {
		t.Fatal("空清单应稳定")
	}
}

func manifestOf(fs []FileRecord) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Path)
	}
	return out
}

func TestDueBackoff(t *testing.T) {
	now := time.Now()
	state := State{LastCheckAt: now.Add(-30 * time.Second),
		LastResult:          &Result{Status: StatusFailed},
		ConsecutiveFailures: 1}
	if due(state, time.Minute, now) {
		t.Fatal("失败后 1 分钟退避内不应 due")
	}
	if !due(state, time.Minute, now.Add(2*time.Minute)) {
		t.Fatal("退避期满应 due")
	}
	if due(State{LastCheckAt: now}, 0, now) {
		t.Fatal("interval=0 应从不 due")
	}
}
