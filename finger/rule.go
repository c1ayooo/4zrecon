package finger

import (
	"regexp"
	"strings"
)

// regexps 格式的 YAML 结构（模板仓 docs/fingers.md）。
type Rule struct {
	Name        string   `yaml:"name"`
	Protocol    string   `yaml:"protocol"`
	Focus       bool     `yaml:"focus"`
	Tag         []string `yaml:"tag"`
	DefaultPort []any    `yaml:"default_port"`
	SendData    string   `yaml:"send_data"`
	Vuln        string   `yaml:"vuln"`
	Info        string   `yaml:"info"`
	Opsec       bool     `yaml:"opsec"`
	Aliases     []string `yaml:"aliases"`
	CPE         *CPE     `yaml:"cpe"`
	Rules       []Clause `yaml:"rule"`

	// 运行期填充
	category string
	file     string
}

type Clause struct {
	Regexps  *Regexps `yaml:"regexps"`
	SendData string   `yaml:"send_data"`
	Vuln     string   `yaml:"vuln"`
	Info     string   `yaml:"info"`

	// 运行期：regexps 编译结果 / DSL 表达式（二选一）。
	patterns map[string][]*pattern
	expr     Expression
	raw      string
}

type Regexps struct {
	Header  []string `yaml:"header"`
	Body    []string `yaml:"body"`
	Regexp  []string `yaml:"regexp"`
	Vuln    []string `yaml:"vuln"`
	Version []string `yaml:"version"`
	Favicon *Favicon `yaml:"favicon"`
}

type Favicon struct {
	MD5  []string `yaml:"md5"`
	MMH3 []string `yaml:"mmh3"`
}

// CPE 是指纹级别的 vendor/product 绑定。
type CPE struct {
	Vendor  string `yaml:"vendor" json:"vendor,omitempty"`
	Product string `yaml:"product" json:"product,omitempty"`
}

// Category 返回规则来源品类（如 http/component、dsl/dddd）。
func (r *Rule) Category() string { return r.category }

// Match 是一次指纹命中的结果。
type Match struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol,omitempty"`
	Category string   `json:"category,omitempty"` // 来源文件品类（http/component 等）
	Focus    bool     `json:"focus,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Version  string   `json:"version,omitempty"` // 捕获组提取
	Vuln     string   `json:"vuln,omitempty"`
	Info     string   `json:"info,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Source   string   `json:"source,omitempty"` // regexps | dsl
}

// compiledClause 是一条编译好的 clause：字段匹配器 + 原始字段，供匹配与探测计划使用。
type compiledClause struct {
	clause Clause
	// patterns 按字段分组；字段内任一命中即该字段命中。
	patterns map[string][]*pattern
	hasRule  bool
}

// pattern 是一条编译好的匹配器：字面量走小写包含，其余走 (?i) 正则。
type pattern struct {
	raw string
	lit string         // 无正则元字符时的字面量（已小写）
	re  *regexp.Regexp // nil = 字面量
}

// compilePattern 编译一条 pattern；无效正则返回 err（调用方按 warning 跳过）。
func compilePattern(raw string) (*pattern, error) {
	p := &pattern{raw: raw}
	if !hasRegexMeta(raw) {
		p.lit = strings.ToLower(raw)
		return p, nil
	}
	re, err := regexp.Compile("(?i)" + raw)
	if err != nil {
		return nil, err
	}
	p.re = re
	return p, nil
}

// hasRegexMeta 粗判是否包含正则元字符；带转义的 \\ 等一律按正则处理。
func hasRegexMeta(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
			return true
		}
	}
	return false
}
