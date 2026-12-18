// Package template 校验 4zrecon-template 仓库：结构、绑定关系与覆盖缺口。
// 同步器在原子替换前调用 Validate（all-or-nothing）；CI 也用它守门。
// 规则见模板仓 docs/validation.md。
package template

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/c1ayooo/4zrecon/finger"
	"github.com/c1ayooo/4zrecon/kb"
	"github.com/c1ayooo/4zrecon/poc"
)

// Options 控制校验深度。
type Options struct {
	// Bindings 输出未解析的 POC finger 引用与覆盖缺口（默认开启）。
	Bindings bool
	// MaxWarnings 报告里保留的 warning 条数上限（其余折叠为计数）。
	MaxWarnings int
}

// Report 是一次校验的结果。
type Report struct {
	Root string `json:"root"`

	FingerRules  int `json:"finger_rules"` // regexps 规则数
	FingerNames  int `json:"finger_names"` // 去重后的指纹名数
	DSLFinger    int `json:"dsl_finger"`   // dsl 表达式指纹名数
	DuplicateFit int `json:"duplicate_finger_names"`
	POCs         int `json:"pocs"`
	POCsWithFing int `json:"pocs_with_finger"`
	POCsWithCVE  int `json:"pocs_with_cve"`
	Entries      int `json:"entries"`
	Aliases      int `json:"aliases"`

	// 绑定覆盖
	UnresolvedFingers  []string `json:"unresolved_fingers,omitempty"`  // POC 引用但指纹库里没有
	FingersWithoutPOC  []string `json:"fingers_without_poc,omitempty"` // 指纹存在但没有任何 POC 绑定
	POCsWithoutBinding []string `json:"pocs_without_binding,omitempty"`

	Warnings     []string `json:"warnings,omitempty"`
	WarningTotal int      `json:"warning_total,omitempty"`
	Errors       []string `json:"errors,omitempty"`
}

// Validate 校验模板仓根目录。返回 error 表示致命错误（目录缺失/解析失败）；
// 结构问题进 Report.Errors（调用方决定是否阻断——同步器阻断，CI 阻断）。
func Validate(root string, opts Options) (*Report, error) {
	rep := &Report{Root: root}
	if opts.MaxWarnings <= 0 {
		opts.MaxWarnings = 200
	}
	if opts.Bindings == false {
		// 显式关掉时仍做基础统计；绑定报告留空。
		opts.Bindings = true
	}
	addWarn := func(format string, args ...any) {
		rep.WarningTotal++
		if len(rep.Warnings) < opts.MaxWarnings {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf(format, args...))
		}
	}
	addErr := func(format string, args ...any) {
		rep.Errors = append(rep.Errors, fmt.Sprintf(format, args...))
	}

	// fingers
	fs, err := finger.LoadDir(root)
	if err != nil {
		return nil, err
	}
	rep.FingerRules, rep.DSLFinger = fs.Counts()
	names := fs.Names()
	rep.FingerNames = len(names)
	nameSet := map[string]bool{}
	for _, n := range names {
		nameSet[strings.ToLower(n)] = true
	}
	// 重名统计：Set.Warnings 里包含「指纹重名」行。
	dups := 0
	for _, w := range fs.Warnings() {
		if strings.Contains(w, "指纹重名") {
			dups++
		}
	}
	rep.DuplicateFit = dups
	for _, w := range fs.Warnings() {
		addWarn("%s", w)
	}

	// pocs
	ix, err := poc.LoadDir(root)
	if err != nil {
		return nil, err
	}
	rep.POCs = ix.Count()
	used := map[string]bool{}
	for _, t := range ix.All() {
		if len(t.Fingers) > 0 {
			rep.POCsWithFing++
		}
		if len(t.CVEs) > 0 {
			rep.POCsWithCVE++
		}
		for _, f := range t.Fingers {
			used[strings.ToLower(f)] = true
			if !nameSet[strings.ToLower(f)] {
				addWarn("POC %s 引用的指纹未解析: %s（补指纹规则或 alias）", t.ID, f)
				rep.UnresolvedFingers = append(rep.UnresolvedFingers, f)
			}
			if t.Vendor == "" && t.Product == "" && len(t.CPEs) == 0 {
				// 有 finger 引用即视为已绑定；无引用且无 CPE 才算缺绑定。
			}
		}
		if len(t.Fingers) == 0 && len(t.CPEs) == 0 {
			addWarn("POC %s 无 finger 且无 CPE 绑定（快速验证选不中它）", t.ID)
			rep.POCsWithoutBinding = append(rep.POCsWithoutBinding, t.ID)
		}
	}
	// 指纹无 POC 绑定（覆盖缺口，信息性）
	for _, n := range names {
		if !used[strings.ToLower(n)] {
			rep.FingersWithoutPOC = append(rep.FingersWithoutPOC, n)
		}
	}
	rep.UnresolvedFingers = dedupe(rep.UnresolvedFingers)
	sort.Strings(rep.UnresolvedFingers)
	sort.Strings(rep.FingersWithoutPOC)
	sort.Strings(rep.POCsWithoutBinding)

	// entries
	entries, err := kb.LoadDir(root)
	if err != nil {
		return nil, err
	}
	rep.Entries = len(entries)

	// aliases
	aliases, err := finger.LoadAliases(root)
	if err != nil {
		return nil, err
	}
	rep.Aliases = aliases.Count()
	for name := range aliases.Entries() {
		if !nameSet[strings.ToLower(name)] {
			addWarn("别名表键 %s 在指纹库中不存在（悬空别名）", name)
		}
	}

	if _, err := os.Stat(filepath.Join(root, "README.md")); err != nil {
		addWarn("缺少 README.md")
	}
	if rep.FingerNames == 0 {
		addErr("指纹库为空（fingers/ 无可用规则）")
	}
	if rep.POCs == 0 {
		addErr("POC 库为空（pocs/ 无模板）")
	}
	return rep, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Blocking 汇总 Report 是否应阻断同步/CI：有 Errors 即阻断。
func (r *Report) Blocking() bool { return len(r.Errors) > 0 }

// Summary 返回一行人读摘要。
func (r *Report) Summary() string {
	return fmt.Sprintf("指纹 %d(重名%d)/dsl %d · POC %d(绑%d/CVE%d) · 知识 %d · 别名 %d · warning %d · error %d",
		r.FingerNames, r.DuplicateFit, r.DSLFinger, r.POCs, r.POCsWithFing, r.POCsWithCVE,
		r.Entries, r.Aliases, r.WarningTotal, len(r.Errors))
}
