// The builtin detection rules are data in rules.json. They are adapted from
// gitleaks (https://github.com/gitleaks/gitleaks, MIT); the rule set here is
// rewritten for this repository and distributed with 4zrcin under AGPL-3.0.
//
// Patterns are Go RE2 and are compiled once at startup; a broken pattern
// panics, because it is a programming error in the embedded data, not a
// runtime condition.
package ghintel

import (
	"embed"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
)

//go:embed rules.json
var rulesFS embed.FS

const (
	// maxSecretsPerText bounds how many rule hits Detect returns for one text.
	maxSecretsPerText = 200
	// secretContextCap bounds the line excerpt stored with one secret.
	secretContextCap = 500
)

var (
	builtinOnce  sync.Once
	builtinRules []Rule
	builtinErr   error

	reCache sync.Map // pattern string -> *regexp.Regexp
)

// init compiles the embedded rules when the package loads, so broken data
// fails at startup rather than on the first query.
func init() {
	BuiltinRules()
}

// BuiltinRules returns the embedded rule set, compiled. It panics if the
// embedded JSON or one of its patterns is broken; callers can rely on a
// non-empty, valid slice for the life of the process.
func BuiltinRules() []Rule {
	builtinOnce.Do(func() {
		data, err := rulesFS.ReadFile("rules.json")
		if err != nil {
			builtinErr = err
			return
		}
		var rules []Rule
		if err := json.Unmarshal(data, &rules); err != nil {
			builtinErr = fmt.Errorf("内置规则无法解析：%w", err)
			return
		}
		for _, rule := range rules {
			compilePattern(rule.Pattern)
		}
		builtinRules = rules
	})
	if builtinErr != nil {
		panic(builtinErr)
	}
	out := make([]Rule, len(builtinRules))
	copy(out, builtinRules)
	return out
}

func compilePattern(pattern string) *regexp.Regexp {
	if cached, ok := reCache.Load(pattern); ok {
		return cached.(*regexp.Regexp)
	}
	re := regexp.MustCompile(pattern)
	reCache.Store(pattern, re)
	return re
}

// Detect matches rules line by line and returns the hits in rule order. The
// same span is reported once even when several rules match it. Context is the
// line, truncated; Match is the matched text verbatim.
func Detect(rules []Rule, text string) []Secret {
	if len(rules) == 0 || text == "" {
		return nil
	}
	var out []Secret
	seen := make(map[string]struct{})
	for lineNo, line := range strings.Split(text, "\n") {
		for _, rule := range rules {
			if len(out) >= maxSecretsPerText {
				return out
			}
			re := compilePattern(rule.Pattern)
			for _, span := range re.FindAllStringIndex(line, -1) {
				start, end := span[0], span[1]
				key := fmt.Sprintf("%d|%d|%d", lineNo, start, end)
				if _, dup := seen[key]; dup {
					continue
				}
				match := line[start:end]
				if rule.Entropy > 0 && matchEntropy(match) < rule.Entropy {
					continue
				}
				seen[key] = struct{}{}
				out = append(out, Secret{
					RuleID:   rule.ID,
					RuleName: rule.Name,
					Category: rule.Category,
					Severity: rule.Severity,
					Match:    match,
					Context:  truncateBytes(line, secretContextCap),
					Line:     lineNo + 1,
				})
				if len(out) >= maxSecretsPerText {
					return out
				}
			}
		}
	}
	return out
}

// matchEntropy is the highest entropy among the value-like runs in a match.
// The whole match includes the assignment key (for example "password ="),
// whose letters would lift a weak value over the threshold, so the entropy is
// measured on the runs a value could be.
func matchEntropy(match string) float64 {
	best := 0.0
	for _, run := range reValueRun.FindAllString(match, -1) {
		if e := shannonEntropy(run); e > best {
			best = e
		}
	}
	return best
}

var reValueRun = regexp.MustCompile(`[A-Za-z0-9_\-/+=]{8,}`)

// shannonEntropy is the per-character entropy of s in bits.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ValidatePattern 编译校验一条规则正则。控制台保存规则前调用它：
// 一个坏 pattern 若存进库，下一轮巡检会在远离保存入口的地方失败。
func ValidatePattern(pattern string) error {
	_, err := regexp.Compile(pattern)
	return err
}
