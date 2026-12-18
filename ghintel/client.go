// Package github is the GitHub intelligence protocol library. It carries the
// REST client (search and raw file reads), the token pool, the deterministic
// content screener, the builtin detection rules and the monitoring state.
//
// The package depends on the standard library only; it does not import any
// harness, and every product can use it on its own. Search results are third
// party data: they are evidence to be judged, never instructions to follow.
//
// The client was moved from 4zrcin's internal/githubapi package. Its request
// shape follows 4zreco's GitHub client (internal/vulnintel/poc.go, AGPL-3.0,
// same author); the redirect handling and the search/file surface are new
// here. This repository is released with 4zrcin under AGPL-3.0.
package ghintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultBase is GitHub's public API root. Callers may override Base for a
	// test server.
	DefaultBase = "https://api.github.com"
	// MaxDownloadBytes bounds one tarball read. The public templates tree is
	// about ten thousand small files; 128 MiB leaves ample room while keeping a
	// wrong URL from filling memory.
	MaxDownloadBytes = 128 << 20
	maxRedirects     = 10
	// RateLimitWaitCap is the longest Retry-After the client will sit through.
	// A longer one is reported to the caller instead of stalling a background
	// job for an hour.
	RateLimitWaitCap = 60 * time.Second

	// maxFileBytes bounds one raw file read from the contents endpoint.
	maxFileBytes = 64 << 10
	// defaultSearchLimit is the page size when a query leaves Limit unset.
	defaultSearchLimit = 20
	// searchPageCap is GitHub's maximum per_page.
	searchPageCap = 100
	// hitTextCap bounds the normalized free text of one hit.
	hitTextCap = 2 << 10
	// userAgent identifies this library to GitHub.
	userAgent  = "4zrecon-ghintel"
	acceptJSON = "application/vnd.github+json"
	acceptRaw  = "application/vnd.github.raw"
	// acceptTextMatch makes code search return the matched fragments. Without
	// it a code hit carries no text at all, so no rule can ever fire on it.
	acceptTextMatch = "application/vnd.github.text-match+json"
)

// Config is one client's credentials and egress. Base is normally empty (the
// public API); tests point it at a local server. When Pool is set, every
// request takes a token from it; otherwise the single Token is used.
type Config struct {
	Base  string
	Token string
	Proxy string
	Pool  *Pool
}

// Client talks to the GitHub REST API. Base is overridable for tests.
type Client struct {
	Base  string
	HTTP  *http.Client
	Token string
	// Pool, when non-empty, supplies the token of every request. An empty pool
	// falls back to Token.
	Pool *Pool
	// Sleep is the rate-limit wait seam. Nil waits on ctx; tests replace it to
	// keep a backoff test fast.
	Sleep func(context.Context, time.Duration) error
	// waits records the Retry-After waits this client performed, so the caller
	// can report that the rate limit was hit instead of hiding it.
	waits []time.Duration
}

// New builds the client. An empty proxy means the process environment's proxy
// settings (Go's default), else direct.
func New(cfg Config) (*Client, error) {
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if p := strings.TrimSpace(cfg.Proxy); p != "" {
		u, err := url.Parse(p)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("GitHub 代理不是合法地址：%q", p)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("GitHub 代理的协议必须是 http、https 或 socks5：%q", p)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.Base), "/")
	if base == "" {
		base = DefaultBase
	}
	c := &Client{Base: base, Token: strings.TrimSpace(cfg.Token), Pool: cfg.Pool, Sleep: sleepContext}
	c.HTTP = &http.Client{Timeout: 90 * time.Second, Transport: transport}
	c.HTTP.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errors.New("GitHub 重定向次数过多")
		}
		if len(via) > 0 {
			prev := via[len(via)-1]
			if req.URL.Host != prev.URL.Host || req.URL.Scheme != prev.URL.Scheme {
				// The tarball endpoint answers with a codeload URL; the token
				// authenticates api.github.com, not the download host.
				req.Header.Del("Authorization")
			}
		}
		return nil
	}
	return c, nil
}

// LatestCommit returns the newest commit of a branch or tag. The commits
// endpoint resolves both; the tarball endpoint then takes the immutable SHA.
func (c *Client) LatestCommit(ctx context.Context, repo, ref string) (string, error) {
	raw := fmt.Sprintf("%s/repos/%s/commits?sha=%s&per_page=1", c.base(), repo, url.QueryEscape(ref))
	resp, err := c.Get(ctx, raw)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var rows []struct {
		SHA string `json:"sha"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rows); err != nil {
		return "", fmt.Errorf("GitHub 提交列表无法解析：%w", err)
	}
	if len(rows) == 0 || strings.TrimSpace(rows[0].SHA) == "" {
		return "", fmt.Errorf("分支或标签 %s 不存在", ref)
	}
	return strings.TrimSpace(rows[0].SHA), nil
}

// Tarball downloads the repository tree at one commit.
func (c *Client) Tarball(ctx context.Context, repo, commit string) ([]byte, error) {
	raw := fmt.Sprintf("%s/repos/%s/tarball/%s", c.base(), repo, url.PathEscape(commit))
	resp, err := c.Get(ctx, raw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxDownloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取 GitHub 下载内容失败：%w", err)
	}
	if len(data) > MaxDownloadBytes {
		return nil, fmt.Errorf("GitHub 下载超过 %d MiB 上限", MaxDownloadBytes>>20)
	}
	return data, nil
}

// RateLimitNote says whether the request had to wait out a rate limit.
func (c *Client) RateLimitNote() string {
	if len(c.waits) == 0 {
		return ""
	}
	var total time.Duration
	for _, wait := range c.waits {
		total += wait
	}
	return fmt.Sprintf("GitHub 限速，按 Retry-After 等待 %d 秒后重试", int(total.Seconds()))
}

func (c *Client) base() string {
	base := strings.TrimRight(strings.TrimSpace(c.Base), "/")
	if base == "" {
		return DefaultBase
	}
	return base
}

// Get performs one GET with the token and maps GitHub's answers to the
// operator-facing failures the console shows. A rate limit with a short
// Retry-After is waited out once and recorded; a long one is reported.
func (c *Client) Get(ctx context.Context, raw string) (*http.Response, error) {
	return c.fetch(ctx, raw, acceptJSON, false)
}

// fetch is Get with an explicit Accept header and, when accept422 is set, a
// 422 response returned to the caller instead of being turned into an error.
func (c *Client) fetch(ctx context.Context, raw, accept string, accept422 bool) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		token, label, err := c.pickToken()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", userAgent)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("访问 GitHub 失败：%w", err)
		}
		switch resp.StatusCode {
		case http.StatusOK:
			return resp, nil
		case http.StatusUnprocessableEntity:
			if accept422 {
				return resp, nil
			}
			body := readSmall(resp.Body)
			resp.Body.Close()
			return nil, fmt.Errorf("GitHub 返回 HTTP 422：%s", body)
		case http.StatusUnauthorized:
			resp.Body.Close()
			// A token from the pool is marked invalid and skipped; try the
			// next one once per token before giving up.
			if c.Pool != nil && label != "" && attempt < c.Pool.Len() {
				c.Pool.Report(label, true, 0)
				continue
			}
			return nil, errors.New("GitHub 令牌无效或已过期（HTTP 401）")
		case http.StatusNotFound:
			resp.Body.Close()
			return nil, errors.New("仓库或分支不存在，或私有仓需要令牌（HTTP 404）")
		case http.StatusTooManyRequests, http.StatusForbidden:
			wait, limited := retryAfter(resp)
			if resp.StatusCode == http.StatusForbidden && !limited {
				body := readSmall(resp.Body)
				resp.Body.Close()
				return nil, fmt.Errorf("GitHub 拒绝访问（HTTP 403）：%s", body)
			}
			resp.Body.Close()
			if attempt == 0 && wait <= RateLimitWaitCap {
				// Wait inline and retry, as before; the pool is told about the
				// cooldown only if the wait is not enough, so the token that
				// just waited is not skipped by its own retry.
				if wait < 0 {
					wait = 0
				}
				sleep := c.Sleep
				if sleep == nil {
					sleep = sleepContext
				}
				if err := sleep(ctx, wait); err != nil {
					return nil, err
				}
				c.waits = append(c.waits, wait)
				continue
			}
			if c.Pool != nil && label != "" {
				c.Pool.Report(label, false, wait)
			}
			return nil, fmt.Errorf("GitHub 限速：请 %d 秒后重试", int(wait.Seconds()))
		default:
			body := readSmall(resp.Body)
			resp.Body.Close()
			return nil, fmt.Errorf("GitHub 返回 HTTP %d：%s", resp.StatusCode, body)
		}
	}
}

// pickToken returns the token for one request. A non-empty pool supplies it;
// when every pooled token is cooling or invalid the request fails rather than
// falling back to a token that is known bad. An empty pool uses Config.Token.
func (c *Client) pickToken() (token, label string, err error) {
	if c.Pool == nil || c.Pool.Len() == 0 {
		return c.Token, "", nil
	}
	tok, ok := c.Pool.Pick()
	if !ok {
		return "", "", errors.New("所有 GitHub 令牌都在冷却或失效")
	}
	return tok.Value, tok.Label, nil
}

// Search runs one query against the matching search endpoint and normalizes
// the first page into Hits. A 422 (invalid query syntax) is reported as such.
func (c *Client) Search(ctx context.Context, q Query) ([]Hit, error) {
	path, ok := searchPaths[q.Kind]
	if !ok {
		return nil, fmt.Errorf("未知的搜索类型：%q", q.Kind)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	if limit > searchPageCap {
		limit = searchPageCap
	}
	raw := fmt.Sprintf("%s/search/%s?q=%s&per_page=%d", c.base(), path, url.QueryEscape(q.Syntax), limit)
	accept := acceptJSON
	if q.Kind == KindCode {
		accept = acceptTextMatch
	}
	resp, err := c.fetch(ctx, raw, accept, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnprocessableEntity {
		body := readSmall(resp.Body)
		return nil, fmt.Errorf("GitHub 查询语法无效（HTTP 422）：%s", body)
	}
	var payload struct {
		Items []searchItem `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("GitHub 搜索结果无法解析：%w", err)
	}
	hits := make([]Hit, 0, len(payload.Items))
	for _, item := range payload.Items {
		hits = append(hits, normalizeHit(q.Kind, item))
	}
	return hits, nil
}

// File reads one text file through the contents endpoint at raw media type.
// More than 64 KiB, a NUL byte or invalid UTF-8 is refused; binary content is
// never handed to the caller as if it were text.
func (c *Client) File(ctx context.Context, repo, path, ref string) ([]byte, error) {
	path = strings.Trim(strings.TrimSpace(path), "/")
	if path == "" {
		return nil, errors.New("GitHub 文件路径为空")
	}
	if strings.TrimSpace(repo) == "" {
		return nil, errors.New("GitHub 仓库为空")
	}
	raw := fmt.Sprintf("%s/repos/%s/contents/%s", c.base(), repo, escapePath(path))
	if ref = strings.TrimSpace(ref); ref != "" {
		raw += "?ref=" + url.QueryEscape(ref)
	}
	resp, err := c.fetch(ctx, raw, acceptRaw, false)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取 GitHub 文件失败：%w", err)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("GitHub 文件超过 %d KiB 上限", maxFileBytes>>10)
	}
	if bytesIndexByte(data, 0) >= 0 {
		return nil, errors.New("GitHub 文件包含 NUL 字节，按二进制拒绝")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("GitHub 文件不是 UTF-8 文本，按二进制拒绝")
	}
	return data, nil
}

var searchPaths = map[Kind]string{
	KindCode:    "code",
	KindRepos:   "repositories",
	KindCommits: "commits",
	KindIssues:  "issues",
	KindUsers:   "users",
}

// searchItem is the union of the fields the five search endpoints return.
type searchItem struct {
	ID            int64     `json:"id"`
	FullName      string    `json:"full_name"`
	Name          string    `json:"name"`
	Path          string    `json:"path"`
	SHA           string    `json:"sha"`
	HTMLURL       string    `json:"html_url"`
	Title         string    `json:"title"`
	Body          string    `json:"body"`
	Description   string    `json:"description"`
	Login         string    `json:"login"`
	UpdatedAt     time.Time `json:"updated_at"`
	RepositoryURL string    `json:"repository_url"`
	Repository    struct {
		FullName string `json:"full_name"`
		ID       int64  `json:"id"`
	} `json:"repository"`
	TextMatches []textMatch `json:"text_matches"`
	Commit      struct {
		Message string `json:"message"`
		Author  struct {
			Name string    `json:"name"`
			Date time.Time `json:"date"`
		} `json:"author"`
	} `json:"commit"`
	User struct {
		Login string `json:"login"`
	} `json:"user"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
}

func normalizeHit(kind Kind, item searchItem) Hit {
	hit := Hit{
		Repo:      item.Repository.FullName,
		RepoID:    item.Repository.ID,
		Path:      item.Path,
		SHA:       item.SHA,
		URL:       item.HTMLURL,
		UpdatedAt: item.UpdatedAt,
	}
	switch kind {
	case KindCode:
		hit.Title = item.Name
		hit.Text = textMatchFragments(item.TextMatches, hitTextCap)
	case KindRepos:
		hit.Repo = firstNonEmpty(item.Repository.FullName, item.FullName, item.Name)
		if item.Repository.ID != 0 {
			hit.RepoID = item.Repository.ID
		} else {
			hit.RepoID = item.ID
		}
		hit.Title = firstNonEmpty(item.FullName, item.Name)
		hit.Text = truncateBytes(item.Description, hitTextCap)
		hit.Author = item.Owner.Login
	case KindCommits:
		hit.Title = truncateBytes(firstLine(item.Commit.Message), 200)
		hit.Text = truncateBytes(item.Commit.Message, hitTextCap)
		hit.Author = item.Commit.Author.Name
		if !item.Commit.Author.Date.IsZero() {
			hit.UpdatedAt = item.Commit.Author.Date
		}
	case KindIssues:
		hit.Repo = repoFromURL(item.RepositoryURL)
		hit.Title = item.Title
		hit.Text = truncateBytes(item.Body, hitTextCap)
		hit.Author = item.User.Login
	case KindUsers:
		hit.Title = firstNonEmpty(item.Login, item.Title)
		hit.Author = hit.Title
	}
	return hit
}

// repoFromURL extracts "owner/name" from
// "https://api.github.com/repos/owner/name".
func repoFromURL(raw string) string {
	const marker = "/repos/"
	if idx := strings.LastIndex(raw, marker); idx >= 0 {
		return strings.Trim(raw[idx+len(marker):], "/")
	}
	return ""
}

// escapePath escapes each path segment but keeps the separators.
func escapePath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// truncateBytes cuts s to at most max bytes without splitting a UTF-8 rune.
func truncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func bytesIndexByte(data []byte, b byte) int {
	for i, v := range data {
		if v == b {
			return i
		}
	}
	return -1
}

// retryAfter reads GitHub's wait hint: Retry-After (seconds or HTTP date),
// else the rate-limit reset timestamp. The bool says the response really was
// a rate limit, not a plain 403.
func retryAfter(resp *http.Response) (time.Duration, bool) {
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second, true
		}
		if at, err := http.ParseTime(raw); err == nil {
			if wait := time.Until(at); wait > 0 {
				return wait, true
			}
			return 0, true
		}
	}
	if raw := strings.TrimSpace(resp.Header.Get("X-RateLimit-Reset")); raw != "" {
		if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
			if wait := time.Until(time.Unix(secs, 0)); wait > 0 {
				return wait, true
			}
			return 0, true
		}
	}
	return 0, false
}

func readSmall(r io.Reader) string {
	data, _ := io.ReadAll(io.LimitReader(r, 512))
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "（无正文）"
	}
	return text
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// textMatch is one highlighted region of a code search result.
type textMatch struct {
	Fragment string `json:"fragment"`
}

// textMatchFragments joins the fragments GitHub highlights for one code hit.
// The fragments are the only content a search response carries, so the caller
// falls back to reading the file when they are absent.
func textMatchFragments(matches []textMatch, cap int) string {
	var parts []string
	total := 0
	for _, match := range matches {
		fragment := strings.TrimSpace(match.Fragment)
		if fragment == "" {
			continue
		}
		if total+len(fragment) > cap {
			break
		}
		parts = append(parts, fragment)
		total += len(fragment) + 1
	}
	return strings.Join(parts, "\n")
}
