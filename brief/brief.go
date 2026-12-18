// Package brief 把指纹匹配、漏洞情报（intel）、POC 选择与知识检索串成
// 一次「狩猎简报」：识别组件 → 相关 CVE → 推荐模板 → 打法/知识 → 下一步。
// 宿主（4zreco）把 intel.Store / 自家 KB / skill 索引注入 Engine 即可。
package brief

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/c1ayooo/4zrecon/finger"
	"github.com/c1ayooo/4zrecon/intel"
	"github.com/c1ayooo/4zrecon/kb"
	"github.com/c1ayooo/4zrecon/poc"
)

// Intel 是漏洞情报的最小接口；*intel.Store 直接满足。
type Intel interface {
	SearchVulns(ctx context.Context, vendor, product, version string, limit int) ([]intel.VulnHit, error)
}

// KBSearch 是宿主知识库的最小接口（4zreco db.KBStore 可适配）。
type KBSearch interface {
	Search(ctx context.Context, q kb.Query) ([]kb.Hit, error)
}

// SkillIndex 是方法论 skill 的按 CWE 检索接口。
type SkillIndex interface {
	ByCWE(cwes []string) []string
}

// Engine 组合模板数据（指纹/POC/本地知识）与宿主依赖（情报/知识库/skill）。
type Engine struct {
	Fingers *finger.Set
	Aliases *finger.AliasIndex
	POCs    *poc.Index
	LocalKB []*kb.Entry

	Intel  Intel
	HostKB KBSearch
	Skills SkillIndex
	// IntelLimit 是单组件的情报检索条数上限（默认 10）。
	IntelLimit int
}

// Load 从模板仓根目录加载 fingers/ + aliases/ + pocs/ + entries/。
// Intel/HostKB/Skills 由宿主按需注入（nil 时对应部分降级为空）。
func Load(root string) (*Engine, error) {
	fs, err := finger.LoadDir(root)
	if err != nil {
		return nil, fmt.Errorf("加载指纹: %w", err)
	}
	aliases, err := finger.LoadAliases(root)
	if err != nil {
		return nil, fmt.Errorf("加载别名: %w", err)
	}
	ix, err := poc.LoadDir(root)
	if err != nil {
		return nil, fmt.Errorf("加载 POC: %w", err)
	}
	ix.AddAliases(aliases)
	entries, err := kb.LoadDir(root)
	if err != nil {
		return nil, fmt.Errorf("加载知识条目: %w", err)
	}
	return &Engine{Fingers: fs, Aliases: aliases, POCs: ix, LocalKB: entries, IntelLimit: 10}, nil
}

// Fingerprint 对一次观测做被动指纹匹配。
func (e *Engine) Fingerprint(obs *finger.Observation) []finger.Match {
	return e.Fingers.Match(obs)
}

// SelectPOCs 直接暴露 POC 选择（宿主已自备指纹命中时用）。
func (e *Engine) SelectPOCs(q poc.Query) ([]poc.Selection, error) {
	return e.POCs.Select(q)
}

// SelectWithIntel 用宿主情报补全 CVE 排序元数据（KEV/EPSS/版本区间）后选择 POC。
// select_poc 工具走这里；q.Intel 已有值时保留调用方给的元数据。
func (e *Engine) SelectWithIntel(ctx context.Context, q poc.Query) ([]poc.Selection, error) {
	if e == nil || e.POCs == nil {
		return nil, fmt.Errorf("engine 未初始化")
	}
	meta := map[string]poc.VulnMeta{}
	for k, v := range q.Intel {
		meta[k] = v
	}
	if e.Intel != nil && len(q.Products) > 0 {
		limit := e.IntelLimit
		if limit <= 0 {
			limit = 10
		}
		products := dedupeProducts(q.Products)
		if len(products) > 8 {
			products = products[:8]
		}
		for _, p := range products {
			hits, err := e.Intel.SearchVulns(ctx, p.Vendor, p.Product, p.Version, limit)
			if err != nil {
				continue
			}
			for _, h := range hits {
				if _, ok := meta[h.CVEID]; !ok {
					meta[h.CVEID] = poc.VulnMeta{
						CVEID:          h.CVEID,
						KEV:            h.KEV,
						EPSS:           h.EPSS,
						CVSS:           h.Score,
						VersionInRange: h.VersionInRange,
					}
				}
			}
		}
	}
	q.Intel = meta
	return e.POCs.Select(q)
}

// Input 是一次简报的输入：观测或指纹/组件二选一（都给则合并）。
type Input struct {
	Observation *finger.Observation
	Fingers     []poc.FingerHit
	Products    []poc.ProductHit
	// Mode 传给 POC 选择（detect/exploit/all）。
	Mode string
	// Limit 是 POC 候选上限。
	Limit int
}

// Result 是一次简报的输出。
type Result struct {
	FingerMatches []finger.Match   `json:"finger_matches,omitempty"`
	FingerHits    []poc.FingerHit  `json:"finger_hits,omitempty"`
	Products      []poc.ProductHit `json:"products,omitempty"`
	Vulns         []intel.VulnHit  `json:"vulns,omitempty"`
	POCs          []poc.Selection  `json:"pocs,omitempty"`
	KB            []kb.Hit         `json:"kb,omitempty"`
	Skills        []string         `json:"skills,omitempty"`
	Notes         []string         `json:"notes,omitempty"`
}

// Brief 串起整条链路。各环节独立降级：情报不可用只影响排序，不阻断输出。
func (e *Engine) Brief(ctx context.Context, in Input) (*Result, error) {
	if e == nil || e.POCs == nil {
		return nil, fmt.Errorf("engine 未初始化")
	}
	res := &Result{}

	// 1) 指纹匹配
	if in.Observation != nil {
		res.FingerMatches = e.Fingers.Match(in.Observation)
		seen := map[string]bool{}
		for _, m := range res.FingerMatches {
			key := strings.ToLower(m.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			res.FingerHits = append(res.FingerHits, poc.FingerHit{Name: m.Name, Version: m.Version})
		}
	}
	// 合并调用方直接给的指纹/组件
	for _, fh := range in.Fingers {
		key := strings.ToLower(fh.Name)
		dup := false
		for _, x := range res.FingerHits {
			if strings.ToLower(x.Name) == key {
				dup = true
				if x.Version == "" {
					x.Version = fh.Version
				}
			}
		}
		if !dup {
			res.FingerHits = append(res.FingerHits, fh)
		}
	}
	res.Products = append(res.Products, in.Products...)
	// 指纹 → CPE（别名表）→ 组件，版本沿用指纹捕获值
	for _, fh := range res.FingerHits {
		for _, c := range e.Aliases.CPEs(fh.Name) {
			res.Products = append(res.Products, poc.ProductHit{Vendor: c.Vendor, Product: c.Product, Version: fh.Version})
		}
	}

	// 2) 情报检索（KEV/EPSS/CVSS/版本区间 → POC 排序权重）
	intelLimit := e.IntelLimit
	if intelLimit <= 0 {
		intelLimit = 10
	}
	meta := map[string]poc.VulnMeta{}
	seenCVE := map[string]bool{}
	products := dedupeProducts(res.Products)
	if len(products) > 8 {
		products = products[:8]
	}
	if e.Intel != nil {
		for _, p := range products {
			hits, err := e.Intel.SearchVulns(ctx, p.Vendor, p.Product, p.Version, intelLimit)
			if err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("情报检索失败(%s): %v", p.Product, err))
				continue
			}
			for _, h := range hits {
				if seenCVE[h.CVEID] {
					continue
				}
				seenCVE[h.CVEID] = true
				res.Vulns = append(res.Vulns, h)
				meta[h.CVEID] = poc.VulnMeta{
					CVEID:          h.CVEID,
					KEV:            h.KEV,
					EPSS:           h.EPSS,
					CVSS:           h.Score,
					VersionInRange: h.VersionInRange,
				}
			}
		}
	} else {
		res.Notes = append(res.Notes, "漏洞情报未注入：POC 排序退化为绑定优先 + 模板自带元数据")
	}

	// 3) POC 选择
	sel, err := e.POCs.Select(poc.Query{
		Fingers:  res.FingerHits,
		Products: res.Products,
		CVEIDs:   cveIDs(res.Vulns),
		Intel:    meta,
		Mode:     in.Mode,
		Limit:    in.Limit,
	})
	if err != nil {
		return nil, err
	}
	res.POCs = sel

	// 4) 知识检索（本地层 + 宿主层）
	q := kb.Query{Products: productNames(products), Limit: 5}
	if len(res.FingerHits) > 0 {
		q.Q = res.FingerHits[0].Name
	}
	res.KB = kb.Search(e.LocalKB, q)
	if e.HostKB != nil {
		hostHits, err := e.HostKB.Search(ctx, q)
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("宿主知识库检索失败: %v", err))
		} else {
			res.KB = dedupeKB(append(res.KB, hostHits...), 10)
		}
	}

	// 5) skill 联动（CWE）
	if e.Skills != nil {
		var cwes []string
		for _, v := range res.Vulns {
			cwes = append(cwes, v.Cwes...)
		}
		if skills := e.Skills.ByCWE(cwes); len(skills) > 0 {
			res.Skills = skills
		}
	}
	return res, nil
}

func dedupeProducts(in []poc.ProductHit) []poc.ProductHit {
	seen := map[string]bool{}
	var out []poc.ProductHit
	for _, p := range in {
		key := strings.ToLower(p.Vendor + "/" + p.Product)
		if p.Product == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func productNames(in []poc.ProductHit) []string {
	var out []string
	for _, p := range in {
		if p.Product != "" {
			out = append(out, p.Product)
		}
	}
	return out
}

func cveIDs(vulns []intel.VulnHit) []string {
	out := make([]string, 0, len(vulns))
	for _, v := range vulns {
		out = append(out, v.CVEID)
	}
	return out
}

func dedupeKB(hits []kb.Hit, limit int) []kb.Hit {
	seen := map[string]bool{}
	var out []kb.Hit
	for _, h := range hits {
		if seen[h.Entry.ID] {
			continue
		}
		seen[h.Entry.ID] = true
		out = append(out, h)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Entry.ID < out[j].Entry.ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
