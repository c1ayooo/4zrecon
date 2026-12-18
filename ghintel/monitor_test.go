package ghintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fixedSearch serves one mutable JSON body so a test can change the results
// between monitor passes.
func fixedSearch(t *testing.T, body *string) *Client {
	t.Helper()
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write([]byte(*body))
	}))
	t.Cleanup(server.Close)
	client, err := New(Config{Base: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestMonitorBaselineThenOnlyNewKeys(t *testing.T) {
	body := `{"items":[
		{"id":1,"full_name":"acme/a","html_url":"https://github.com/acme/a","owner":{"login":"acme"}},
		{"id":2,"full_name":"acme/b","html_url":"https://github.com/acme/b","owner":{"login":"acme"}}]}`
	client := fixedSearch(t, &body)
	monitor := &Monitor{Client: client, Rules: BuiltinRules(), State: emptyState()}
	q := Query{ID: "repos", Kind: KindRepos, Syntax: "org:acme"}

	first, err := monitor.Run(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if first.Baseline != 2 || len(first.New) != 0 || first.Checked != 2 {
		t.Fatalf("first pass = %+v", first)
	}
	if !monitor.State.Queries["repos"].Baseline || len(monitor.State.Queries["repos"].Seen) != 2 {
		t.Fatalf("state = %+v", monitor.State.Queries["repos"])
	}

	second, err := monitor.Run(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if second.Baseline != 0 || len(second.New) != 0 {
		t.Fatalf("second pass = %+v", second)
	}

	body = `{"items":[
		{"id":1,"full_name":"acme/a","html_url":"https://github.com/acme/a","owner":{"login":"acme"}},
		{"id":2,"full_name":"acme/b","html_url":"https://github.com/acme/b","owner":{"login":"acme"}},
		{"id":3,"full_name":"acme/c","html_url":"https://github.com/acme/c","owner":{"login":"acme"}}]}`
	third, err := monitor.Run(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(third.New) != 1 {
		t.Fatalf("third pass = %+v", third)
	}
	finding := third.New[0]
	if len(finding.ID) != 16 || finding.Status != StatusNew || finding.Category != CategoryKeyword || finding.Severity != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Repo != "acme/c" || finding.QueryID != "repos" || finding.Kind != KindRepos {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.FirstSeen.IsZero() || !finding.LastSeen.Equal(finding.FirstSeen) {
		t.Fatalf("finding times = %+v", finding)
	}
}

func TestMonitorCredentialFindingKeepsTheSecret(t *testing.T) {
	issue := func(number int, body string) string {
		return `{"title":"issue","body":"` + body + `","html_url":"https://github.com/acme/app/issues/` +
			string(rune('0'+number)) + `","user":{"login":"bob"},"repository_url":"https://api.github.com/repos/acme/app"}`
	}
	body := `{"items":[` + issue(1, "clean") + `]}`
	client := fixedSearch(t, &body)
	monitor := &Monitor{Client: client, Rules: BuiltinRules(), State: emptyState()}
	q := Query{ID: "issues", Kind: KindIssues, Syntax: "x"}

	if _, err := monitor.Run(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	body = `{"items":[` + issue(1, "clean") + `,` + issue(2, "key AKIAIOSFODNN7EXAMPLE here") + `]}`
	res, err := monitor.Run(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.New) != 1 {
		t.Fatalf("new = %+v", res.New)
	}
	finding := res.New[0]
	if finding.Category != CategoryCredential || finding.RuleID != "aws-access-key-id" || finding.Severity != "high" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Secret != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("secret = %q", finding.Secret)
	}
	if finding.Line != 1 || !strings.Contains(finding.Context, "AKIA") {
		t.Fatalf("line/context = %d / %q", finding.Line, finding.Context)
	}
	if finding.Repo != "acme/app" {
		t.Fatalf("repo = %q", finding.Repo)
	}
}

func TestMonitorUserFindingIsAnAsset(t *testing.T) {
	body := `{"items":[{"login":"carol","html_url":"https://github.com/carol"}]}`
	client := fixedSearch(t, &body)
	monitor := &Monitor{Client: client, Rules: BuiltinRules(), State: emptyState()}
	q := Query{ID: "users", Kind: KindUsers, Syntax: "carol"}

	if _, err := monitor.Run(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	body = `{"items":[{"login":"carol","html_url":"https://github.com/carol"},{"login":"dave","html_url":"https://github.com/dave"}]}`
	res, err := monitor.Run(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.New) != 1 || res.New[0].Category != CategoryAsset || res.New[0].Severity != "low" {
		t.Fatalf("new = %+v", res.New)
	}
}

func TestMonitorRecordsQueryFailureWithoutStopping(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer server.Close()
	client, err := New(Config{Base: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	monitor := &Monitor{Client: client, Rules: BuiltinRules(), State: emptyState()}
	q := Query{ID: "q1", Kind: KindRepos, Syntax: "x"}
	res, err := monitor.Run(context.Background(), q)
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(res.Errors) != 1 || res.Errors[0].QueryID != "q1" {
		t.Fatalf("errors = %+v", res.Errors)
	}
	if monitor.State.Queries["q1"].LastError == "" {
		t.Fatal("LastError was not recorded")
	}
	if monitor.State.Queries["q1"].Baseline {
		t.Fatal("a failed first pass must not become a baseline")
	}
}

func TestMonitorEvictsPastMaxSeen(t *testing.T) {
	body := `{"items":[
		{"id":1,"full_name":"acme/a","owner":{"login":"acme"}},
		{"id":2,"full_name":"acme/b","owner":{"login":"acme"}},
		{"id":3,"full_name":"acme/c","owner":{"login":"acme"}}]}`
	client := fixedSearch(t, &body)
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	monitor := &Monitor{Client: client, Rules: BuiltinRules(), State: emptyState(), MaxSeen: 2,
		Now: func() time.Time { return now }}
	if _, err := monitor.Run(context.Background(), Query{ID: "q", Kind: KindRepos, Syntax: "x"}); err != nil {
		t.Fatal(err)
	}
	if got := len(monitor.State.Queries["q"].Seen); got != 2 {
		t.Fatalf("seen = %d, want 2", got)
	}
}

// A code hit usually arrives with only highlighted fragments; when the syntax
// matches a path (filename:.env) there is no fragment at all, and the pass used
// to see an empty text and report nothing. The hit must be read in full, within
// the per-pass budget.
func TestMonitorReadsFragmentlessCodeHits(t *testing.T) {
	const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	var fetches int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search/code":
			_, _ = w.Write([]byte(`{"items":[
				{"name":".env","path":".env","sha":"abc","repository":{"full_name":"acme/app","id":7}},
				{"name":".env.local","path":".env.local","sha":"def","repository":{"full_name":"acme/app","id":7}}]}`))
		case "/repos/acme/app/contents/.env", "/repos/acme/app/contents/.env.local":
			fetches++
			_, _ = w.Write([]byte("PASSWORD=postgres://root:pass@db/app\nTOKEN=" + token + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := New(Config{Base: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	state := emptyState()
	state.Queries["code"] = QueryState{Baseline: true, Seen: map[string]time.Time{}}
	monitor := &Monitor{Client: client, Rules: BuiltinRules(), State: state, MaxFetch: 1}

	res, err := monitor.Run(context.Background(), Query{ID: "code", Kind: KindCode, Syntax: "filename:.env"})
	if err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Fatalf("fetches = %d, want the MaxFetch budget of 1", fetches)
	}
	var found *Finding
	for i := range res.New {
		if res.New[i].RuleID == "github-token" {
			found = &res.New[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("token in the fetched file was not reported: %+v", res.New)
	}
	if found.Secret != token || !strings.Contains(found.Context, token) {
		t.Fatalf("finding = %+v", found)
	}
}
