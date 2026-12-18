package ghintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSearchNormalizesEveryKind(t *testing.T) {
	payloads := map[string]string{
		"/search/code":         `{"items":[{"name":"config.py","path":"src/config.py","sha":"abc","html_url":"https://github.com/acme/app/blob/abc/src/config.py","repository":{"full_name":"acme/app","id":42},"text_matches":[{"fragment":"AWS_KEY = AKIAIOSFODNN7EXAMPLE\n","matches":[{"text":"AKIAIOSFODNN7EXAMPLE"}]}]}]}`,
		"/search/repositories": `{"items":[{"id":7,"name":"app","full_name":"acme/app","description":"demo repo","html_url":"https://github.com/acme/app","owner":{"login":"acme"},"updated_at":"2026-01-02T03:04:05Z"}]}`,
		"/search/commits":      `{"items":[{"sha":"def","html_url":"https://github.com/acme/app/commit/def","commit":{"message":"add key\n\nlong body","author":{"name":"Alice","date":"2026-02-03T04:05:06Z"}},"repository":{"full_name":"acme/app","id":7}}]}`,
		"/search/issues":       `{"items":[{"title":"leak","body":"token here","html_url":"https://github.com/acme/app/issues/3","user":{"login":"bob"},"updated_at":"2026-03-04T05:06:07Z","repository_url":"https://api.github.com/repos/acme/app"}]}`,
		"/search/users":        `{"items":[{"login":"carol","html_url":"https://github.com/carol","id":9}]}`,
	}
	var gotPath, gotQuery, gotPerPage, gotAccept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("q")
		gotPerPage = r.URL.Query().Get("per_page")
		gotAccept = r.Header.Get("Accept")
		body, ok := payloads[r.URL.Path]
		if !ok {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL

	tests := []struct {
		kind  Kind
		path  string
		check func(t *testing.T, hit Hit)
	}{
		{KindCode, "/search/code", func(t *testing.T, hit Hit) {
			if hit.Repo != "acme/app" || hit.RepoID != 42 || hit.Path != "src/config.py" || hit.SHA != "abc" || hit.Title != "config.py" {
				t.Fatalf("code hit = %+v", hit)
			}
			// A code hit is only useful with its fragment: GitHub returns no
			// content at all under the plain JSON media type.
			if !strings.Contains(hit.Text, "AKIAIOSFODNN7EXAMPLE") {
				t.Fatalf("code text = %q", hit.Text)
			}
		}},
		{KindRepos, "/search/repositories", func(t *testing.T, hit Hit) {
			if hit.Repo != "acme/app" || hit.RepoID != 7 || hit.Title != "acme/app" || hit.Text != "demo repo" || hit.Author != "acme" {
				t.Fatalf("repo hit = %+v", hit)
			}
			if hit.UpdatedAt.IsZero() {
				t.Fatalf("repo updated_at was not parsed: %+v", hit)
			}
		}},
		{KindCommits, "/search/commits", func(t *testing.T, hit Hit) {
			if hit.Repo != "acme/app" || hit.RepoID != 7 || hit.SHA != "def" || hit.Title != "add key" || hit.Author != "Alice" {
				t.Fatalf("commit hit = %+v", hit)
			}
			if !strings.Contains(hit.Text, "long body") {
				t.Fatalf("commit text = %q", hit.Text)
			}
		}},
		{KindIssues, "/search/issues", func(t *testing.T, hit Hit) {
			if hit.Repo != "acme/app" || hit.Title != "leak" || hit.Text != "token here" || hit.Author != "bob" {
				t.Fatalf("issue hit = %+v", hit)
			}
		}},
		{KindUsers, "/search/users", func(t *testing.T, hit Hit) {
			if hit.Title != "carol" || hit.Author != "carol" || hit.URL != "https://github.com/carol" {
				t.Fatalf("user hit = %+v", hit)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(string(tc.kind), func(t *testing.T) {
			hits, err := client.Search(context.Background(), Query{ID: "q", Kind: tc.kind, Syntax: "aws key in:file", Limit: 250})
			if err != nil {
				t.Fatal(err)
			}
			if gotPath != tc.path {
				t.Fatalf("path = %q, want %q", gotPath, tc.path)
			}
			if gotQuery != "aws key in:file" {
				t.Fatalf("q = %q", gotQuery)
			}
			if gotPerPage != "100" {
				t.Fatalf("per_page = %q, want the 100 cap", gotPerPage)
			}
			wantAccept := acceptJSON
			if tc.kind == KindCode {
				wantAccept = acceptTextMatch
			}
			if gotAccept != wantAccept {
				t.Fatalf("accept = %q, want %q", gotAccept, wantAccept)
			}
			if len(hits) != 1 {
				t.Fatalf("hits = %d", len(hits))
			}
			tc.check(t, hits[0])
		})
	}
}

func TestSearchDefaultLimitAndTruncation(t *testing.T) {
	var perPage string
	long := strings.Repeat("x", 5000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		perPage = r.URL.Query().Get("per_page")
		_, _ = w.Write([]byte(`{"items":[{"id":1,"full_name":"acme/app","description":"` + long + `","owner":{"login":"acme"}}]}`))
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL
	hits, err := client.Search(context.Background(), Query{Kind: KindRepos, Syntax: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if perPage != "20" {
		t.Fatalf("per_page = %q, want 20", perPage)
	}
	if len(hits[0].Text) != hitTextCap {
		t.Fatalf("text length = %d, want %d", len(hits[0].Text), hitTextCap)
	}
}

func TestSearchInvalidSyntaxIsNamed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"Validation Failed"}`))
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL
	_, err := client.Search(context.Background(), Query{Kind: KindCode, Syntax: "language:"})
	if err == nil || !strings.Contains(err.Error(), "查询语法无效") {
		t.Fatalf("error = %v", err)
	}
}

func TestSearchRejectsUnknownKind(t *testing.T) {
	client := newTestClient(t, "")
	if _, err := client.Search(context.Background(), Query{Kind: "gists", Syntax: "x"}); err == nil || !strings.Contains(err.Error(), "未知的搜索类型") {
		t.Fatalf("error = %v", err)
	}
}

func TestFileReadsRawTextAndEscapesThePath(t *testing.T) {
	var gotPath, gotRef, gotAccept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		gotRef = r.URL.Query().Get("ref")
		gotAccept = r.Header.Get("Accept")
		_, _ = w.Write([]byte("package main\n"))
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL
	data, err := client.File(context.Background(), "acme/app", "dir/a b.go", "main")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "package main\n" {
		t.Fatalf("body = %q", data)
	}
	if gotPath != "/repos/acme/app/contents/dir/a%20b.go" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotRef != "main" {
		t.Fatalf("ref = %q", gotRef)
	}
	if gotAccept != acceptRaw {
		t.Fatalf("accept = %q", gotAccept)
	}
}

func TestFileRefusesBinaryAndOversize(t *testing.T) {
	body := []byte("good text")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL

	body = []byte("text\x00binary")
	if _, err := client.File(context.Background(), "acme/app", "a.bin", ""); err == nil || !strings.Contains(err.Error(), "二进制") {
		t.Fatalf("NUL error = %v", err)
	}

	body = []byte{0xff, 0xfe, 0xfd}
	if _, err := client.File(context.Background(), "acme/app", "a.bin", ""); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("UTF-8 error = %v", err)
	}

	body = []byte(strings.Repeat("a", maxFileBytes+1))
	if _, err := client.File(context.Background(), "acme/app", "big.txt", ""); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("oversize error = %v", err)
	}
}
