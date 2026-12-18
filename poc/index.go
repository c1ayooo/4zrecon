package poc

import (
	"sort"
	"strings"

	"github.com/c1ayooo/4zrecon/finger"
)

// Index 是 POC 的三层绑定索引（显式 finger / CPE 自动绑定 / CVE 反向）。
type Index struct {
	templates []*Template

	byID     map[string]*Template
	byFinger map[string][]*Template // lower(finger) -> templates
	byCPE    map[string][]*Template // "vendor/product" -> templates
	byCVE    map[string][]*Template // upper CVE -> templates

	aliasToTemplates map[string][]*Template // lower(alias) -> templates
	cpeAliasTo       map[string][]*Template // aliases/cpe.yaml 的 vendor/product -> templates
}

func (ix *Index) add(t *Template) {
	ix.templates = append(ix.templates, t)
	ix.byID[t.ID] = t
	for _, f := range t.Fingers {
		key := strings.ToLower(strings.TrimSpace(f))
		ix.byFinger[key] = append(ix.byFinger[key], t)
	}
	for _, c := range t.CPEs {
		key := c.Vendor + "/" + c.Product
		ix.byCPE[key] = append(ix.byCPE[key], t)
	}
	for _, cve := range t.CVEs {
		ix.byCVE[cve] = append(ix.byCVE[cve], t)
	}
}

// AddAliases 把 aliases/cpe.yaml 的映射并进索引：别名 -> 模板、
// 别名文件的 CPE -> 模板。重复调用安全（幂等）。
func (ix *Index) AddAliases(a *finger.AliasIndex) {
	if a == nil {
		return
	}
	if ix.aliasToTemplates == nil {
		ix.aliasToTemplates = map[string][]*Template{}
	}
	if ix.cpeAliasTo == nil {
		ix.cpeAliasTo = map[string][]*Template{}
	}
	for name, entry := range a.Entries() {
		bound := ix.byFinger[strings.ToLower(strings.TrimSpace(name))]
		for _, alias := range entry.Aliases {
			key := strings.ToLower(strings.TrimSpace(alias))
			if key == "" {
				continue
			}
			ix.aliasToTemplates[key] = appendUniqueTpl(ix.aliasToTemplates[key], bound...)
		}
		for _, c := range entry.CPE {
			key := strings.ToLower(c.Vendor) + "/" + strings.ToLower(c.Product)
			ix.cpeAliasTo[key] = appendUniqueTpl(ix.cpeAliasTo[key], bound...)
		}
	}
}

// All 返回全部模板（按 id 排序）。
func (ix *Index) All() []*Template {
	out := append([]*Template(nil), ix.templates...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get 按 id 取模板。
func (ix *Index) Get(id string) *Template { return ix.byID[id] }

// Count 返回模板数。
func (ix *Index) Count() int { return len(ix.templates) }

// byFingerLookup 返回显式绑定 + 别名绑定命中的模板（去重）。
func (ix *Index) byFingerLookup(name string) []*Template {
	key := strings.ToLower(strings.TrimSpace(name))
	out := append([]*Template(nil), ix.byFinger[key]...)
	out = appendUniqueTpl(out, ix.aliasToTemplates[key]...)
	return out
}

// byCPELookup 返回模板自带 CPE + 别名文件 CPE 命中的模板（去重）。
func (ix *Index) byCPELookup(vendor, product string) []*Template {
	key := strings.ToLower(vendor) + "/" + strings.ToLower(product)
	// 同一模板可能经 classification.cpe 与 metadata.vendor/product 注册两次
	// （同键），先去重再并入别名文件的 CPE 绑定。
	out := appendUniqueTpl(nil, ix.byCPE[key]...)
	out = appendUniqueTpl(out, ix.cpeAliasTo[key]...)
	return out
}

// FingerNames 返回出现过的全部 finger 绑定名（去重排序），校验用。
func (ix *Index) FingerNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range ix.templates {
		for _, f := range t.Fingers {
			k := strings.ToLower(strings.TrimSpace(f))
			if !seen[k] {
				seen[k] = true
				out = append(out, f)
			}
		}
	}
	sort.Strings(out)
	return out
}

// CVEs 返回出现过的全部 CVE（去重排序），校验用。
func (ix *Index) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range ix.templates {
		for _, c := range t.CVEs {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}

func appendUniqueTpl(list []*Template, items ...*Template) []*Template {
	seen := map[string]bool{}
	for _, x := range list {
		seen[x.ID] = true
	}
	for _, t := range items {
		if t == nil || seen[t.ID] {
			continue
		}
		seen[t.ID] = true
		list = append(list, t)
	}
	return list
}
