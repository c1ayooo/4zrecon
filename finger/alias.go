package finger

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// AliasIndex 是 aliases/cpe.yaml 的运行时索引：指纹名 ↔ 别名 ↔ CPE。
// 供 POC 自动绑定与组件归一使用（绑定契约见模板仓 docs/bindings.md）。
type AliasIndex struct {
	entries map[string]AliasEntry // 键 = 指纹名（原文）

	aliasLower map[string][]string // lower(alias) -> 指纹名列表
	cpeKey     map[string][]string // "vendor/product" -> 指纹名列表
}

// AliasEntry 是一个指纹的别名与 CPE 绑定。
type AliasEntry struct {
	Aliases []string  `yaml:"aliases" json:"aliases,omitempty"`
	CPE     []CPEPair `yaml:"cpe" json:"cpe,omitempty"`
}

// CPEPair 是一对 vendor/product。
type CPEPair struct {
	Vendor  string `yaml:"vendor" json:"vendor"`
	Product string `yaml:"product" json:"product"`
}

type aliasFile struct {
	Version     int                   `yaml:"version"`
	Description string                `yaml:"description"`
	Fingers     map[string]AliasEntry `yaml:"fingers"`
}

// LoadAliases 加载 aliases/cpe.yaml；文件不存在时返回空索引（可选数据）。
func LoadAliases(root string) (*AliasIndex, error) {
	path := root
	if !strings.HasSuffix(root, "cpe.yaml") {
		path = root + "/aliases/cpe.yaml"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &AliasIndex{
				entries:    map[string]AliasEntry{},
				aliasLower: map[string][]string{},
				cpeKey:     map[string][]string{},
			}, nil
		}
		return nil, fmt.Errorf("读别名文件 %s: %w", path, err)
	}
	var f aliasFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("解析别名文件 %s: %w", path, err)
	}
	idx := &AliasIndex{
		entries:    map[string]AliasEntry{},
		aliasLower: map[string][]string{},
		cpeKey:     map[string][]string{},
	}
	for name, e := range f.Fingers {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		idx.entries[name] = e
		lname := strings.ToLower(name)
		idx.aliasLower[lname] = appendUnique(idx.aliasLower[lname], name)
		for _, a := range e.Aliases {
			a = strings.ToLower(strings.TrimSpace(a))
			if a == "" {
				continue
			}
			idx.aliasLower[a] = appendUnique(idx.aliasLower[a], name)
		}
		for _, c := range e.CPE {
			v, p := strings.ToLower(strings.TrimSpace(c.Vendor)), strings.ToLower(strings.TrimSpace(c.Product))
			if v == "" || p == "" {
				continue
			}
			key := v + "/" + p
			idx.cpeKey[key] = appendUnique(idx.cpeKey[key], name)
		}
	}
	return idx, nil
}

// Entries 返回全部条目（指纹名 -> 别名/CPE）。
func (a *AliasIndex) Entries() map[string]AliasEntry { return a.entries }

// NamesForAlias 返回别名对应的指纹名列表。
func (a *AliasIndex) NamesForAlias(alias string) []string {
	return a.aliasLower[strings.ToLower(strings.TrimSpace(alias))]
}

// NamesForCPE 返回 vendor/product 对应的指纹名列表。
func (a *AliasIndex) NamesForCPE(vendor, product string) []string {
	key := strings.ToLower(vendor) + "/" + strings.ToLower(product)
	return a.cpeKey[key]
}

// CPEs 返回某指纹名绑定的全部 CPE。
func (a *AliasIndex) CPEs(name string) []CPEPair {
	e, ok := a.entries[strings.TrimSpace(name)]
	if !ok {
		return nil
	}
	return e.CPE
}

// Count 返回条目数。
func (a *AliasIndex) Count() int { return len(a.entries) }

// Names 返回全部指纹名（排序）。
func (a *AliasIndex) Names() []string {
	out := make([]string, 0, len(a.entries))
	for n := range a.entries {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
