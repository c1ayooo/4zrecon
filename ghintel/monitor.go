package ghintel

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// DefaultMaxSeen bounds the seen set one query may keep; the oldest entries by
// confirmation time are evicted first.
const DefaultMaxSeen = 100000

// Monitor turns repeated searches into findings. It mutates State in memory
// only; the caller decides when to Save. One failed query records LastError
// and returns its error without touching the other queries.
type Monitor struct {
	Client  *Client
	Rules   []Rule
	State   *State
	Now     func() time.Time
	MaxSeen int
	// MaxFetch bounds how many code hits per pass are read in full when the
	// search response carried no fragment. Zero means the default.
	MaxFetch int
}

// Run performs one monitor pass for one query. The first pass is a baseline:
// every hit is recorded as seen and nothing is reported. Later passes report
// only keys that were not seen before.
func (m *Monitor) Run(ctx context.Context, q Query) (RunResult, error) {
	if m.Client == nil {
		return RunResult{}, errors.New("GitHub 客户端为空")
	}
	if m.State == nil {
		return RunResult{}, errors.New("GitHub 监控状态为空")
	}
	now := m.now()
	if m.State.Queries == nil {
		m.State.Queries = map[string]QueryState{}
	}
	qs := m.State.Queries[q.ID]
	if qs.Seen == nil {
		qs.Seen = map[string]time.Time{}
	}

	hits, err := m.Client.Search(ctx, q)
	if err != nil {
		qs.LastRun = now
		qs.LastError = err.Error()
		m.State.Queries[q.ID] = qs
		return RunResult{Errors: []QueryError{{QueryID: q.ID, Err: err.Error()}}}, err
	}

	res := RunResult{Checked: len(hits)}
	budget := m.fetchBudget()
	// Text is resolved once per hit: the baseline records the same keys the
	// later passes compare against, so both sides must see the same content.
	texts := make([]string, len(hits))
	for i, hit := range hits {
		texts[i] = m.hitText(ctx, q.Kind, hit, &budget)
	}
	if !qs.Baseline {
		for i, hit := range hits {
			keyed := hit
			keyed.Text = texts[i]
			for _, key := range hitKeys(q.Kind, keyed, m.Rules) {
				if _, ok := qs.Seen[key]; !ok {
					qs.Seen[key] = now
				}
			}
		}
		qs.Baseline = true
		qs.LastRun = now
		qs.LastError = ""
		m.State.Queries[q.ID] = qs
		res.Baseline = len(hits)
		m.evict()
		return res, nil
	}

	for i, hit := range hits {
		secrets := Detect(m.Rules, texts[i])
		switch q.Kind {
		case KindCode, KindCommits:
			for _, secret := range secrets {
				key := hitKey(q.Kind, hit, secret.RuleID)
				if _, seen := qs.Seen[key]; seen {
					qs.Seen[key] = now
					continue
				}
				qs.Seen[key] = now
				s := secret
				res.New = append(res.New, findingFor(q, hit, key, &s, now))
			}
		default:
			key := hitKey(q.Kind, hit, "")
			if _, seen := qs.Seen[key]; seen {
				qs.Seen[key] = now
				continue
			}
			qs.Seen[key] = now
			var secret *Secret
			if q.Kind != KindUsers && len(secrets) > 0 {
				s := secrets[0]
				secret = &s
			}
			res.New = append(res.New, findingFor(q, hit, key, secret, now))
		}
	}

	qs.LastRun = now
	qs.LastError = ""
	m.State.Queries[q.ID] = qs
	m.evict()
	return res, nil
}

// defaultFetchPerPass keeps a pass that hits only fragment-less results from
// turning into 100 sequential file reads.
const defaultFetchPerPass = 50

func (m *Monitor) fetchBudget() int {
	if m.MaxFetch > 0 {
		return m.MaxFetch
	}
	return defaultFetchPerPass
}

// hitText returns the content a rule can match. Code search responses carry
// only highlighted fragments; a hit without them (a path-only syntax such as
// filename:.env) is read through the contents endpoint, within budget. A failed
// read leaves the hit textless instead of failing the whole pass.
func (m *Monitor) hitText(ctx context.Context, kind Kind, hit Hit, budget *int) string {
	if hit.Text != "" {
		return hit.Text
	}
	if kind != KindCode || m.Client == nil {
		return ""
	}
	if *budget <= 0 {
		return ""
	}
	*budget--
	data, err := m.Client.File(ctx, hit.Repo, hit.Path, hit.Ref)
	if err != nil {
		return ""
	}
	return truncateBytes(string(data), hitTextCap)
}

func (m *Monitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// evict drops the oldest seen keys of every query past MaxSeen.
func (m *Monitor) evict() {
	maxSeen := m.MaxSeen
	if maxSeen <= 0 {
		maxSeen = DefaultMaxSeen
	}
	for id, qs := range m.State.Queries {
		if len(qs.Seen) <= maxSeen {
			continue
		}
		type entry struct {
			key string
			at  time.Time
		}
		entries := make([]entry, 0, len(qs.Seen))
		for key, at := range qs.Seen {
			entries = append(entries, entry{key: key, at: at})
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].at.Equal(entries[j].at) {
				return entries[i].key < entries[j].key
			}
			return entries[i].at.Before(entries[j].at)
		})
		drop := len(entries) - maxSeen
		for _, e := range entries[:drop] {
			delete(qs.Seen, e.key)
		}
		m.State.Queries[id] = qs
	}
}

// hitKeys returns the dedup keys a hit contributes during the baseline pass.
// Repository, issue and user hits always contribute one key; code and commit
// hits contribute one key per detected rule.
func hitKeys(kind Kind, hit Hit, rules []Rule) []string {
	switch kind {
	case KindCode, KindCommits:
		var keys []string
		seen := map[string]struct{}{}
		for _, secret := range Detect(rules, hit.Text) {
			key := hitKey(kind, hit, secret.RuleID)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
		return keys
	default:
		return []string{hitKey(kind, hit, "")}
	}
}

// hitKey is the stable identity of one result: a code or commit hit is tied to
// the repository, path/commit and rule; a repository hit to its id; an issue
// or user hit to its URL.
func hitKey(kind Kind, hit Hit, ruleID string) string {
	switch kind {
	case KindCode:
		return fmt.Sprintf("%d|%s|%s|%s", hit.RepoID, hit.Path, hit.SHA, ruleID)
	case KindCommits:
		return fmt.Sprintf("%d|%s|%s", hit.RepoID, hit.SHA, ruleID)
	case KindRepos:
		if hit.RepoID != 0 {
			return strconv.FormatInt(hit.RepoID, 10)
		}
		return hit.Repo
	case KindIssues, KindUsers:
		if hit.URL != "" {
			return hit.URL
		}
		return hit.Repo + "|" + hit.Title
	default:
		return hit.URL
	}
}

// findingFor builds one finding. With a secret the finding is a credential and
// carries the rule; without one a user hit is an asset and everything else is
// a keyword, both low severity.
func findingFor(q Query, hit Hit, key string, secret *Secret, now time.Time) Finding {
	finding := Finding{
		ID:        findingID(key),
		QueryID:   q.ID,
		Kind:      q.Kind,
		Category:  CategoryKeyword,
		Severity:  "low",
		Repo:      hit.Repo,
		Path:      hit.Path,
		Ref:       hit.Ref,
		SHA:       hit.SHA,
		URL:       hit.URL,
		Context:   truncateBytes(firstNonEmpty(hit.Text, hit.Title), secretContextCap),
		FirstSeen: now,
		LastSeen:  now,
		Status:    StatusNew,
	}
	if secret != nil {
		finding.Category = CategoryCredential
		finding.RuleID = secret.RuleID
		finding.RuleName = secret.RuleName
		finding.Severity = secret.Severity
		finding.Secret = secret.Match
		finding.Context = secret.Context
		finding.Line = secret.Line
	} else if q.Kind == KindUsers {
		finding.Category = CategoryAsset
	}
	return finding
}

// findingID derives the display id from the dedup key. SHA-1 is used as a
// stable short fingerprint, not as a security primitive.
func findingID(key string) string {
	sum := sha1.Sum([]byte(key))
	return hex.EncodeToString(sum[:])[:16]
}
