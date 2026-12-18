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

func TestMaskTokenKeepsOnlyTheEnds(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"ghp_abcdefghijklmnop1234", "ghp_…1234"},
		{"short", "…"},
		{"", ""},
	}
	for _, tc := range tests {
		if got := MaskToken(tc.in); got != tc.want {
			t.Fatalf("MaskToken(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if strings.Contains(MaskToken("ghp_secret_value_9999"), "secret_value") {
		t.Fatal("masked token still contains its body")
	}
}

func TestPoolRotatesRoundRobin(t *testing.T) {
	pool := NewPool([]Token{{Label: "a", Value: "v1"}, {Label: "b", Value: "v2"}, {Label: "c", Value: "v3"}})
	var labels []string
	for i := 0; i < 5; i++ {
		tok, ok := pool.Pick()
		if !ok {
			t.Fatal("pick failed")
		}
		labels = append(labels, tok.Label)
	}
	if strings.Join(labels, ",") != "a,b,c,a,b" {
		t.Fatalf("rotation = %v", labels)
	}
}

func TestPoolSkipsInvalidAndCoolingTokens(t *testing.T) {
	pool := NewPool([]Token{{Label: "a", Value: "ghp_aaaaaaaa"}, {Label: "b", Value: "ghp_bbbbbbbb"}})
	pool.Report("a", true, 0)
	tok, ok := pool.Pick()
	if !ok || tok.Label != "b" {
		t.Fatalf("pick = %+v, %v", tok, ok)
	}

	other := NewPool([]Token{{Label: "x", Value: "ghp_xxxxxxxx"}})
	other.Report("x", false, time.Minute)
	if _, ok := other.Pick(); ok {
		t.Fatal("a cooling token was picked")
	}
	status := other.Status()
	if len(status) != 1 || status[0].State != TokenCooldown || status[0].CooldownUntil.IsZero() {
		t.Fatalf("status = %+v", status)
	}

	pool.Report("b", false, time.Minute)
	if _, ok := pool.Pick(); ok {
		t.Fatal("every token should be unavailable")
	}
	states := map[string]string{}
	for _, st := range pool.Status() {
		states[st.Label] = st.State
	}
	if states["a"] != TokenInvalid || states["b"] != TokenCooldown {
		t.Fatalf("states = %v", states)
	}
}

func TestPoolStatusNeverCarriesTheValue(t *testing.T) {
	pool := NewPool([]Token{{Label: "main", Value: "ghp_verysecretvalue1234"}})
	status := pool.Status()
	if len(status) != 1 || status[0].Masked != "ghp_…1234" {
		t.Fatalf("status = %+v", status)
	}
	if strings.Contains(status[0].Masked, "verysecret") {
		t.Fatal("status leaked the token")
	}
}

func TestPoolIsConcurrencySafe(t *testing.T) {
	pool := NewPool([]Token{{Label: "a", Value: "ghp_aaaaaaaa"}, {Label: "b", Value: "ghp_bbbbbbbb"}})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if tok, ok := pool.Pick(); ok {
					pool.Report(tok.Label, false, time.Millisecond)
				}
				_ = pool.Status()
			}
		}(i)
	}
	wg.Wait()
}

func TestClientRotatesPastAnInvalidToken(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		auths = append(auths, auth)
		mu.Unlock()
		if auth != "Bearer ghp_good" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer server.Close()

	pool := NewPool([]Token{{Label: "bad", Value: "ghp_bad"}, {Label: "good", Value: "ghp_good"}})
	client, err := New(Config{Base: server.URL, Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Search(context.Background(), Query{Kind: KindRepos, Syntax: "x"}); err != nil {
		t.Fatal(err)
	}
	if len(auths) != 2 || auths[0] != "Bearer ghp_bad" || auths[1] != "Bearer ghp_good" {
		t.Fatalf("auths = %v", auths)
	}
	if state := pool.Status()[0].State; state != TokenInvalid {
		t.Fatalf("bad token state = %q", state)
	}
}

func TestClientReportsWhenEveryTokenIsUnavailable(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	pool := NewPool([]Token{{Label: "a", Value: "ghp_aaaaaaaa"}, {Label: "b", Value: "ghp_bbbbbbbb"}})
	client, err := New(Config{Base: server.URL, Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Search(context.Background(), Query{Kind: KindRepos, Syntax: "x"})
	if err == nil || !strings.Contains(err.Error(), "所有 GitHub 令牌都在冷却或失效") {
		t.Fatalf("error = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 2 {
		t.Fatalf("requests = %d, want one per token", requests)
	}
}

func TestClientUsesTheFallbackTokenWhenThePoolIsEmpty(t *testing.T) {
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer server.Close()

	client, err := New(Config{Base: server.URL, Token: "ghp_single", Pool: NewPool(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Search(context.Background(), Query{Kind: KindRepos, Syntax: "x"}); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer ghp_single" {
		t.Fatalf("auth = %q", gotAuth)
	}
}

func TestPooledRateLimitWaitKeepsWorking(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer server.Close()

	pool := NewPool([]Token{{Label: "a", Value: "ghp_aaaaaaaa"}})
	client, err := New(Config{Base: server.URL, Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	client.Sleep = func(context.Context, time.Duration) error { return nil }
	if _, err := client.Search(context.Background(), Query{Kind: KindRepos, Syntax: "x"}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d", calls)
	}
	if state := pool.Status()[0].State; state != TokenReady {
		t.Fatalf("state after a waited retry = %q", state)
	}
}
