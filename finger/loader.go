package finger

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Set 是加载后的指纹规则集。同名规则合并生效（历史数据存在少量重名，
// validate 报 warning），无效正则/表达式按 warning 跳过单条 pattern，
// 不阻断整仓加载（与 4zrcin 引擎的「跳过编译失败规则」一致）。
type Set struct {
	Rules []*Rule

	byName   map[string][]*Rule // lower(name) -> rules
	warnings []string

	dslNames map[string]bool
}

// LoadDir 加载模板仓根目录下的 fingers/ 子树。
func LoadDir(root string) (*Set, error) {
	dir := filepath.Join(root, "fingers")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("fingers 目录不存在: %s", dir)
	}
	s := &Set{byName: map[string][]*Rule{}, dslNames: map[string]bool{}}
	seen := map[string]string{}
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isYAML(p) {
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, p := range files {
		rel, _ := filepath.Rel(dir, p)
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("读指纹文件 %s: %w", rel, err)
		}
		category := categoryOf(rel)
		if rules, ok := parseRegexps(data); ok {
			for i := range rules {
				r := &rules[i]
				r.category = category
				r.file = rel
				if r.Name == "" {
					return nil, fmt.Errorf("%s 第 %d 条指纹缺少 name", rel, i+1)
				}
				if len(r.Rules) == 0 {
					s.warnf("%s: 指纹 %s 没有 rule", rel, r.Name)
					continue
				}
				s.compileRegexps(r)
				s.add(r, seen)
			}
			continue
		}
		if err := s.parseDSLFile(p, rel, category, data); err != nil {
			return nil, fmt.Errorf("解析指纹文件 %s: %w", rel, err)
		}
	}
	return s, nil
}

func (s *Set) add(r *Rule, seen map[string]string) {
	key := strings.ToLower(strings.TrimSpace(r.Name))
	if prevFile, ok := seen[key]; ok {
		if prevFile != r.file {
			s.warnf("指纹重名: %s（%s 与 %s），运行时合并生效", r.Name, prevFile, r.file)
		} else {
			s.warnf("指纹重名: %s（%s 文件内重复），运行时合并生效", r.Name, r.file)
		}
	} else {
		seen[key] = r.file
	}
	s.Rules = append(s.Rules, r)
	s.byName[key] = append(s.byName[key], r)
	if r.CPE != nil && r.CPE.Vendor != "" && r.CPE.Product != "" {
		// 规则级 CPE 记录在 dslNames 之外的独立空间没有意义；别名索引由
		// aliases/cpe.yaml 承担。这里只为 Get/Names 提供一致视图。
		_ = r.CPE
	}
}

// compileRegexps 编译每条 clause 的匹配 pattern；无效正则按 warning 跳过单条，
// 不阻断整仓加载（与 4zrcin 引擎「跳过编译失败规则」的行为一致）。
func (s *Set) compileRegexps(r *Rule) {
	for ci := range r.Rules {
		c := &r.Rules[ci]
		if c.Regexps == nil {
			continue
		}
		pats := map[string][]*pattern{}
		add := func(field string, items []string) {
			for _, raw := range items {
				p, err := compilePattern(raw)
				if err != nil {
					s.warnf("%s: 指纹 %s 正则无法编译，已跳过(%s): %v", r.file, r.Name, field, err)
					continue
				}
				pats[field] = append(pats[field], p)
			}
		}
		add("header", c.Regexps.Header)
		add("body", c.Regexps.Body)
		add("regexp", c.Regexps.Regexp)
		add("vuln", c.Regexps.Vuln)
		add("version", c.Regexps.Version)
		if c.Regexps.Favicon != nil {
			add("favicon-md5", c.Regexps.Favicon.MD5)
			add("favicon-mmh3", c.Regexps.Favicon.MMH3)
		}
		if len(pats) == 0 {
			s.warnf("%s: 指纹 %s 有 clause 编译后无可用正则", r.file, r.Name)
			continue
		}
		c.patterns = pats
	}
}

// parseRegexps 尝试按 regexps 格式解析；返回 ok=false 时交给 DSL 解析。
func parseRegexps(data []byte) ([]Rule, bool) {
	var rules []Rule
	if err := yaml.Unmarshal(data, &rules); err != nil {
		return nil, false
	}
	if len(rules) == 0 {
		return nil, false
	}
	return rules, true
}

// parseDSLFile 解析表达式映射：name -> [expr, ...]（dddd/seed 格式）。
func (s *Set) parseDSLFile(path, rel, category string, data []byte) error {
	var m map[string]any
	if err := yaml.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("既不是 regexps 列表也不是 DSL 映射: %w", err)
	}
	for name, raw := range m {
		var exprs []string
		switch v := raw.(type) {
		case []any:
			for _, item := range v {
				if s2, ok := item.(string); ok {
					exprs = append(exprs, s2)
				}
			}
		case string:
			exprs = append(exprs, v)
		default:
			s.warnf("%s: 指纹 %s 的表达式格式不支持", rel, name)
			continue
		}
		r := &Rule{Name: name, category: category, file: rel}
		for _, e := range exprs {
			parsed, err := ParseExpression(e)
			if err != nil {
				s.warnf("%s: 指纹 %s 表达式无法编译，已跳过: %v", rel, name, err)
				continue
			}
			r.Rules = append(r.Rules, Clause{expr: parsed, raw: e})
		}
		if len(r.Rules) == 0 {
			s.warnf("%s: 指纹 %s 没有可用的表达式", rel, name)
			continue
		}
		s.Rules = append(s.Rules, r)
		s.byName[strings.ToLower(strings.TrimSpace(name))] = append(s.byName[strings.ToLower(strings.TrimSpace(name))], r)
		s.dslNames[strings.ToLower(strings.TrimSpace(name))] = true
	}
	return nil
}

func (s *Set) warnf(format string, args ...any) {
	s.warnings = append(s.warnings, fmt.Sprintf(format, args...))
}

// Warnings 返回加载期 warning（重名、无效正则/表达式等）。
func (s *Set) Warnings() []string { return s.warnings }

// Names 返回全部指纹名（去重、保持加载顺序）。
func (s *Set) Names() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range s.Rules {
		k := strings.ToLower(strings.TrimSpace(r.Name))
		if !seen[k] {
			seen[k] = true
			out = append(out, r.Name)
		}
	}
	return out
}

// Has 报告指纹名是否存在（大小写不敏感）。
func (s *Set) Has(name string) bool {
	_, ok := s.byName[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// Get 返回同名指纹的全部规则。
func (s *Set) Get(name string) []*Rule {
	return s.byName[strings.ToLower(strings.TrimSpace(name))]
}

// Counts 返回 (regexps 规则数, dsl 名字数)。
func (s *Set) Counts() (rules, dsl int) {
	for _, r := range s.Rules {
		if len(r.Rules) > 0 && r.Rules[0].expr != nil {
			dsl++
			continue
		}
		rules++
	}
	return rules, dsl
}

func categoryOf(rel string) string {
	rel = filepath.ToSlash(rel)
	rel = strings.TrimSuffix(rel, filepath.Ext(rel))
	parts := strings.Split(rel, "/")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "/" + parts[len(parts)-1]
	}
	return rel
}

func isYAML(p string) bool {
	e := strings.ToLower(filepath.Ext(p))
	return e == ".yaml" || e == ".yml"
}
