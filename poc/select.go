package poc

import (
	"fmt"
	"sort"
	"strings"
)

// Query 是一次 POC 选择的输入。
type Query struct {
	// Fingers 是指纹命中（显式绑定层）；Version 可空。
	Fingers []FingerHit
	// Products 是组件（CPE 绑定层）；Vendor 可空。
	Products []ProductHit
	// CVEIDs 是已知 CVE（反向兜底层）。
	CVEIDs []string
	// Intel 是宿主漏洞情报（4zreco vulnintel）提供的元数据，键 = CVE；
	// nil 时只用模板自带元数据排序。
	Intel map[string]VulnMeta

	// Mode: "detect"（默认，优先非 intrusive）/ "exploit"（优先 intrusive）/
	// "all"。未知值按 all。
	Mode string
	// Limit 总条数上限（默认 20）。
	Limit int
	// PerFinger 每个显式指纹的条数上限（默认 20）。
	PerFinger int
}

// FingerHit 是一次指纹命中。
type FingerHit struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// ProductHit 是一个已知组件。
type ProductHit struct {
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product"`
	Version string `json:"version,omitempty"`
}

// VulnMeta 是宿主情报为一条 CVE 提供的排序元数据。
type VulnMeta struct {
	CVEID          string   `json:"cve_id"`
	KEV            bool     `json:"kev,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	CVSS           *float64 `json:"cvss,omitempty"`
	VersionInRange *bool    `json:"version_in_range,omitempty"`
}

// Selection 是一条候选模板。
type Selection struct {
	Template   *Template `json:"template"`
	MatchedBy  string    `json:"matched_by"` // finger | cpe | cve
	Confidence string    `json:"confidence"` // high | medium | low
	Score      float64   `json:"score"`
	Reason     string    `json:"reason,omitempty"`
}

// Select 按「显式 finger > CPE 绑定 > CVE 命中」选择并排序候选模板。
// 同一模板多路命中时保留最高分路；显式指纹逐个计数上限。
func (ix *Index) Select(q Query) ([]Selection, error) {
	if ix == nil || len(ix.templates) == 0 {
		return nil, fmt.Errorf("POC 索引为空")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 20
	}
	perFinger := q.PerFinger
	if perFinger <= 0 {
		perFinger = 20
	}

	best := map[string]*Selection{}
	fingerCount := map[string]int{}

	consider := func(t *Template, matchedBy string, reason string) {
		sel := score(t, matchedBy, reason, q)
		prev, ok := best[t.ID]
		if !ok || sel.Score > prev.Score {
			best[t.ID] = sel
		}
	}

	for _, fh := range q.Fingers {
		hits := ix.byFingerLookup(fh.Name)
		for _, t := range hits {
			if fingerCount[strings.ToLower(fh.Name)] >= perFinger {
				continue
			}
			fingerCount[strings.ToLower(fh.Name)]++
			reason := fmt.Sprintf("finger:%s", fh.Name)
			if fh.Version != "" {
				reason += "@" + fh.Version
			}
			consider(t, "finger", reason)
		}
	}
	for _, ph := range q.Products {
		var hits []*Template
		if ph.Vendor != "" && ph.Product != "" {
			hits = ix.byCPELookup(ph.Vendor, ph.Product)
		}
		if len(hits) == 0 && ph.Product != "" {
			// product 兜底：别名表可能只登记了 product。
			hits = ix.byCPELookup("*", ph.Product)
			if len(hits) == 0 {
				hits = ix.byFingerLookup(ph.Product)
			}
		}
		for _, t := range hits {
			reason := "cpe:" + strings.TrimSpace(ph.Vendor+"/"+ph.Product)
			if ph.Version != "" {
				reason += "@" + ph.Version
			}
			consider(t, "cpe", reason)
		}
	}
	for _, cve := range q.CVEIDs {
		for _, t := range ix.byCVE[strings.ToUpper(strings.TrimSpace(cve))] {
			consider(t, "cve", "cve:"+strings.ToUpper(strings.TrimSpace(cve)))
		}
	}

	out := make([]Selection, 0, len(best))
	for _, s := range best {
		out = append(out, *s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		ri, rj := severityRank[out[i].Template.Severity], severityRank[out[j].Template.Severity]
		if ri != rj {
			return ri > rj
		}
		return out[i].Template.ID < out[j].Template.ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// severityRank 用于同分排序：critical > high > medium > low > info > unknown。
var severityRank = map[string]int{
	"critical": 6, "high": 5, "medium": 4, "low": 3, "info": 2, "unknown": 1,
}

// score 计算单路命中的分数与置信度。
//
// 基础分：finger 100 / cpe 70 / cve 50；情报加权：
// version_in_range=true +80、false -80、KEV +50、EPSS*30、CVSS*5、verified +10；
// 模式加权：detect 模式 intrusive -60，exploit 模式 intrusive +20、非 intrusive -40。
func score(t *Template, matchedBy, reason string, q Query) *Selection {
	base := 50.0
	switch matchedBy {
	case "finger":
		base = 100
	case "cpe":
		base = 70
	}
	score := base

	// 情报加权（KEV/EPSS/CVSS/版本区间）单列，detect 模式对利用型整体剥离：
	// 快速验证要让低风险识别排最前，KEV/版本命中都不该把它顶上去。
	intelBonus := 0.0
	meta := lookupMeta(t, q.Intel)
	if meta != nil {
		if meta.VersionInRange != nil {
			if *meta.VersionInRange {
				intelBonus += 80
			} else {
				intelBonus -= 80
			}
		}
		if meta.KEV {
			intelBonus += 50
		}
		if meta.EPSS != nil {
			intelBonus += *meta.EPSS * 30
		}
		if meta.CVSS != nil {
			intelBonus += *meta.CVSS * 5
		}
	}
	verified := 0.0
	if t.Verified {
		verified = 10
	}
	mode := strings.ToLower(q.Mode)
	switch mode {
	case "detect":
		if t.Intrusive {
			// 利用型：忽略全部情报加分，压到任何检测型之下。
			score = base + verified - 100
		} else {
			score += intelBonus + verified
		}
	case "exploit":
		score += intelBonus + verified
		if t.Intrusive {
			score += 20
		} else {
			score -= 40
		}
	default: // all
		score += intelBonus + verified
	}

	confidence := "medium"
	switch {
	case matchedBy == "finger" && (meta == nil || meta.VersionInRange == nil || *meta.VersionInRange):
		confidence = "high"
	case matchedBy == "cpe":
		confidence = "medium"
	default:
		confidence = "low"
	}
	if meta != nil && meta.VersionInRange != nil && !*meta.VersionInRange {
		confidence = "low"
	}

	return &Selection{Template: t, MatchedBy: matchedBy, Confidence: confidence, Score: score, Reason: reason}
}

func lookupMeta(t *Template, intel map[string]VulnMeta) *VulnMeta {
	if len(intel) == 0 || len(t.CVEs) == 0 {
		return nil
	}
	for _, cve := range t.CVEs {
		if m, ok := intel[cve]; ok {
			cp := m
			return &cp
		}
	}
	return nil
}

// RunHint 返回该模板的执行提示（4zrecon 只组命令，执行由宿主 Bash 完成）。
func (t *Template) RunHint(target string) string {
	return fmt.Sprintf("nuclei -t %s -target %s", t.Path, target)
}
