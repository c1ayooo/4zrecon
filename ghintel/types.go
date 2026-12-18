package ghintel

import "time"

// Kind is the GitHub search endpoint a query runs against. The values are the
// stable wire names the console and the ledger store.
type Kind string

const (
	KindCode    Kind = "code"
	KindRepos   Kind = "repositories"
	KindCommits Kind = "commits"
	KindIssues  Kind = "issues"
	KindUsers   Kind = "users"
)

// Finding categories. The category set is closed; a finding is a credential
// hit, an asset hit or a keyword hit.
const (
	CategoryCredential = "credential"
	CategoryAsset      = "asset"
	CategoryKeyword    = "keyword"
)

// Finding statuses. The set is closed; only "new" is produced by the monitor,
// the rest are set by the operator workflow downstream.
const (
	StatusNew           = "new"
	StatusBaseline      = "baseline"
	StatusAccepted      = "accepted"
	StatusFalsePositive = "false_positive"
)

// Query is one saved GitHub search. Syntax is the search expression verbatim;
// Limit is the page size (0 means the default of 20, capped at 100).
type Query struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Syntax string `json:"syntax"`
	Kind   Kind   `json:"kind"`
	Limit  int    `json:"limit"`
	Notify bool   `json:"notify"`
}

// Hit is one normalized search result: the fields the monitor and the console
// share regardless of the endpoint that produced it.
type Hit struct {
	Repo      string    `json:"repo"`
	RepoID    int64     `json:"repo_id"`
	Path      string    `json:"path"`
	Ref       string    `json:"ref"`
	SHA       string    `json:"sha"`
	URL       string    `json:"url"`
	Title     string    `json:"title"`
	Text      string    `json:"text"`
	Author    string    `json:"author"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Secret is one rule hit inside a piece of text. Match is the matched text
// verbatim (it is the credential when the rule is a credential rule);
// Context is the line it sits on, truncated.
type Secret struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Match    string `json:"match"`
	Context  string `json:"context"`
	Line     int    `json:"line"`
}

// Finding is one monitored result. ID is derived from the dedup key, so the
// same key keeps the same ID across runs.
type Finding struct {
	ID        string    `json:"id"`
	QueryID   string    `json:"query_id"`
	Kind      Kind      `json:"kind"`
	Category  string    `json:"category"`
	RuleID    string    `json:"rule_id"`
	RuleName  string    `json:"rule_name"`
	Severity  string    `json:"severity"`
	Repo      string    `json:"repo"`
	Path      string    `json:"path"`
	Ref       string    `json:"ref"`
	SHA       string    `json:"sha"`
	URL       string    `json:"url"`
	Secret    string    `json:"secret"`
	Context   string    `json:"context"`
	Line      int       `json:"line"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Status    string    `json:"status"`
}

// QueryError names the query that failed; one failed query does not stop the
// others because the caller runs them one by one.
type QueryError struct {
	QueryID string `json:"query_id"`
	Err     string `json:"error"`
}

// RunResult is one monitor pass. New is empty on the baseline pass; Baseline
// then carries the number of hits that were taken as the starting point.
type RunResult struct {
	New      []Finding    `json:"new"`
	Baseline int          `json:"baseline"`
	Checked  int          `json:"checked"`
	Errors   []QueryError `json:"errors"`
}

// Rule is one detection rule as data. Entropy is a minimum Shannon entropy
// over the matched text; zero disables the check.
type Rule struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Severity string  `json:"severity"`
	Pattern  string  `json:"pattern"`
	Entropy  float64 `json:"entropy"`
}

// Token is one GitHub access token and the operator-facing label it is known
// by.
type Token struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// TokenStatus is the masked health of one token. Masked never carries the
// token; State is "ready", "cooldown" or "invalid".
type TokenStatus struct {
	Label         string    `json:"label"`
	Masked        string    `json:"masked"`
	State         string    `json:"state"`
	LastUsed      time.Time `json:"last_used"`
	CooldownUntil time.Time `json:"cooldown_until"`
}
