// Package kb 加载并检索 4zrecon-template 的知识条目（entries/*.json）。
// 宿主已有的知识库（如 4zreco 的 PostgreSQL KB）通过接口并入检索结果，
// 本包只负责本地文件层。
package kb

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Entry 是一条知识条目（模板仓 docs/entries.md）。
type Entry struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	Detail        string   `json:"detail"`
	Commands      []string `json:"commands,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Products      []string `json:"products,omitempty"`
	CVEIDs        []string `json:"cve_ids,omitempty"`
	VulnClasses   []string `json:"vuln_classes,omitempty"`
	Platforms     []string `json:"platforms,omitempty"`
	Source        string   `json:"source,omitempty"`
	Applicability string   `json:"applicability,omitempty"`
	SourceRefs    []string `json:"source_refs,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

// LoadDir 加载 entries 目录；JSON 解析失败是 error。
func LoadDir(root string) ([]*Entry, error) {
	dir := root
	if base := filepath.Base(root); base != "entries" {
		dir = filepath.Join(root, "entries")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		// 知识层可选：没有 entries 目录不算错误。
		return nil, nil
	}
	var out []*Entry
	seen := map[string]string{}
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.ToLower(filepath.Ext(p)) != ".json" {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var e Entry
		if err := json.Unmarshal(data, &e); err != nil {
			return fmt.Errorf("%s: %w", filepath.ToSlash(p), err)
		}
		if e.ID == "" {
			return fmt.Errorf("%s: 缺少 id", filepath.ToSlash(p))
		}
		if e.Title == "" || e.Description == "" || e.Detail == "" {
			return fmt.Errorf("%s: title/description/detail 必填", filepath.ToSlash(p))
		}
		if prev, ok := seen[e.ID]; ok {
			return fmt.Errorf("知识条目 id 重复: %s（%s 与 %s）", e.ID, prev, filepath.ToSlash(p))
		}
		seen[e.ID] = filepath.ToSlash(p)
		out = append(out, &e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Query 是一次检索。
type Query struct {
	Q        string   `json:"q,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Products []string `json:"products,omitempty"`
	CVEIDs   []string `json:"cve_ids,omitempty"`
	Limit    int      `json:"limit,omitempty"`
}

// Hit 是带打分的检索结果。
type Hit struct {
	Entry *Entry  `json:"entry"`
	Score float64 `json:"score"`
}

// Search 对本地条目做朴素打分检索：标题/描述/正文 token 包含 +
// 标签/产品/CVE 精确命中。没有任何过滤条件时返回空。
func Search(entries []*Entry, q Query) []Hit {
	if len(entries) == 0 {
		return nil
	}
	if q.Limit <= 0 {
		q.Limit = 8
	}
	tokens := tokenize(q.Q)
	tagSet := lowerSet(q.Tags)
	productSet := lowerSet(q.Products)
	cveSet := upperSet(q.CVEIDs)
	if len(tokens) == 0 && len(tagSet) == 0 && len(productSet) == 0 && len(cveSet) == 0 {
		return nil
	}
	var hits []Hit
	for _, e := range entries {
		score := 0.0
		matched := false
		for _, t := range tokens {
			if strings.Contains(strings.ToLower(e.Title), t) {
				score += 3
				matched = true
			}
			if strings.Contains(strings.ToLower(e.Description), t) {
				score += 2
				matched = true
			}
			if strings.Contains(strings.ToLower(e.Detail), t) {
				score++
				matched = true
			}
		}
		for _, t := range e.Tags {
			if tagSet[strings.ToLower(t)] {
				score += 2
				matched = true
			}
		}
		for _, p := range e.Products {
			if productSet[strings.ToLower(p)] {
				score += 2
				matched = true
			}
		}
		for _, c := range e.CVEIDs {
			if cveSet[strings.ToUpper(strings.TrimSpace(c))] {
				score += 3
				matched = true
			}
		}
		if !matched {
			continue
		}
		hits = append(hits, Hit{Entry: e, Score: score})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Entry.ID < hits[j].Entry.ID
	})
	if len(hits) > q.Limit {
		hits = hits[:q.Limit]
	}
	return hits
}

func tokenize(q string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(q, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '，' || r == '、'
	}) {
		if s := strings.ToLower(strings.TrimSpace(f)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func lowerSet(in []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range in {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			out[s] = true
		}
	}
	return out
}

func upperSet(in []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range in {
		if s = strings.ToUpper(strings.TrimSpace(s)); s != "" {
			out[s] = true
		}
	}
	return out
}
