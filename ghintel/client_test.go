package ghintel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestClient(t *testing.T, token string) *Client {
	t.Helper()
	client, err := New(Config{Token: token})
	if err != nil {
		t.Fatal(err)
	}
	client.Sleep = func(context.Context, time.Duration) error { return nil }
	return client
}

func TestLatestCommitSendsTheTokenAndNamesAuthFailures(t *testing.T) {
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if gotAuth != "Bearer ghp_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/repos/acme/rules/commits" || r.URL.Query().Get("sha") != "4z/rules" {
			t.Errorf("unexpected request: %s", r.URL.String())
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{"sha": "abc123"}})
	}))
	defer server.Close()

	client := newTestClient(t, "ghp_token")
	client.Base = server.URL
	sha, err := client.LatestCommit(context.Background(), "acme/rules", "4z/rules")
	if err != nil {
		t.Fatal(err)
	}
	if sha != "abc123" || gotAuth != "Bearer ghp_token" {
		t.Fatalf("sha/auth = %q / %q", sha, gotAuth)
	}

	unauthorized := newTestClient(t, "wrong")
	unauthorized.Base = server.URL
	_, err = unauthorized.LatestCommit(context.Background(), "acme/rules", "4z/rules")
	if err == nil || !strings.Contains(err.Error(), "令牌无效或已过期") {
		t.Fatalf("401 error = %v", err)
	}
}

// The tarball endpoint redirects to codeload; the token authenticates the API
// host and must not follow to the download host.
func TestTarballRedirectDoesNotCarryTheToken(t *testing.T) {
	var downloadAuth string
	download := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloadAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("tarball-bytes"))
	}))
	defer download.Close()

	var apiAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiAuth = r.Header.Get("Authorization")
		http.Redirect(w, r, download.URL+"/codeload.tgz", http.StatusFound)
	}))
	defer api.Close()

	client := newTestClient(t, "ghp_token")
	client.Base = api.URL
	data, err := client.Tarball(context.Background(), "acme/rules", "abc123")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "tarball-bytes" {
		t.Fatalf("body = %q", data)
	}
	if apiAuth != "Bearer ghp_token" {
		t.Fatalf("api host did not receive the token: %q", apiAuth)
	}
	if downloadAuth != "" {
		t.Fatalf("the download host received the token: %q", downloadAuth)
	}
}

func TestRateLimitHonoursRetryAfterAndIsRecorded(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{"sha": "abc123"}})
	}))
	defer server.Close()

	var waits []time.Duration
	client := newTestClient(t, "")
	client.Base = server.URL
	client.Sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	if _, err := client.LatestCommit(context.Background(), "acme/rules", "main"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if len(waits) != 1 || waits[0] != time.Second {
		t.Fatalf("waits = %v", waits)
	}
	if note := client.RateLimitNote(); !strings.Contains(note, "1 秒") {
		t.Fatalf("rate-limit note = %q", note)
	}
}

// A Retry-After longer than the cap is reported, not slept through: a
// background check must not stall for an hour.
func TestLongRetryAfterIsReportedInsteadOfSlept(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	slept := false
	client := newTestClient(t, "")
	client.Base = server.URL
	client.Sleep = func(context.Context, time.Duration) error {
		slept = true
		return nil
	}
	_, err := client.LatestCommit(context.Background(), "acme/rules", "main")
	if err == nil || !strings.Contains(err.Error(), "3600 秒") {
		t.Fatalf("error = %v", err)
	}
	if slept {
		t.Fatal("the client slept through a Retry-After above the cap")
	}
}

func TestForbiddenWithoutRetryAfterIsNotARateLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "forbidden")
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL
	_, err := client.LatestCommit(context.Background(), "acme/rules", "main")
	if err == nil || !strings.Contains(err.Error(), "拒绝访问") {
		t.Fatalf("error = %v", err)
	}
}

func TestPrivateRepoWithoutTokenReadsAsNeedingOne(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client := newTestClient(t, "")
	client.Base = server.URL
	_, err := client.LatestCommit(context.Background(), "acme/private", "main")
	if err == nil || !strings.Contains(err.Error(), "私有仓需要令牌") {
		t.Fatalf("error = %v", err)
	}
}

func TestTheDedicatedProxyCarriesTheRequest(t *testing.T) {
	var seen string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.URL.String()
		_ = json.NewEncoder(w).Encode([]map[string]string{{"sha": "abc123"}})
	}))
	defer proxy.Close()

	client, err := New(Config{Proxy: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	client.Base = "http://api.example"
	if _, err := client.LatestCommit(context.Background(), "acme/rules", "main"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen, "api.example/repos/acme/rules/commits") {
		t.Fatalf("the proxy saw %q", seen)
	}
}
