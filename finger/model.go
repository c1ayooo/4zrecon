// Package finger 加载并匹配 4zrecon-template 的指纹规则。
//
// 两种规则格式（见模板仓 docs/fingers.md）：
//   - regexps YAML：fingers/http、fingers/socket，条目间 OR、条目内字段 AND、
//     同字段多值 OR；正则里的第一个捕获组提取版本号。
//   - 表达式 DSL：fingers/dsl（dddd/seed 快照），`name: [expr, ...]`，
//     支持 = != == ~= >= <= 与 && || ! ()。
//
// 匹配是纯被动的：send_data 这类主动探测只进 Plan（probe 包），本包不发请求。
package finger

import "strings"

// Observation 是一次可匹配的观测（HTTP 响应或 TCP banner 的归一结果）。
// 字段与 4zreark 引擎的 Observation 对齐，便于规则互译。
type Observation struct {
	URL         string            `json:"url,omitempty"`
	Host        string            `json:"host,omitempty"`
	Port        int               `json:"port,omitempty"`
	Protocol    string            `json:"protocol,omitempty"` // http / https / tcp
	Path        string            `json:"path,omitempty"`
	Status      int               `json:"status,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"` // 键小写
	HeaderText  string            `json:"header_text,omitempty"`
	Cookie      string            `json:"cookie,omitempty"`
	Body        string            `json:"body,omitempty"`
	Title       string            `json:"title,omitempty"`
	Server      string            `json:"server,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Banner      string            `json:"banner,omitempty"`
	Cert        string            `json:"cert,omitempty"`
	BodyHash    string            `json:"body_hash,omitempty"` // md5 hex
	IconMD5     string            `json:"icon_md5,omitempty"`
	IconHash    string            `json:"icon_hash,omitempty"` // fofa 风格带符号 mmh3
}

// headerText 返回用于 header 匹配的文本：优先显式拼接，缺失时从 map 重建。
func (o *Observation) headerText() string {
	if o.HeaderText != "" {
		return o.HeaderText
	}
	if len(o.Headers) == 0 {
		return ""
	}
	parts := make([]string, 0, len(o.Headers))
	for k, v := range o.Headers {
		parts = append(parts, k+": "+v)
	}
	return strings.Join(parts, "\r\n")
}

// statusLine 拼状态行+头，供 regexp 字段匹配（X-Powered-By / Server 等）。
func (o *Observation) statusLine() string {
	if o.Banner != "" {
		return o.Banner
	}
	line := ""
	if o.Status != 0 {
		line = itoa(o.Status)
	}
	if ht := o.headerText(); ht != "" {
		if line != "" {
			return line + "\r\n" + ht
		}
		return ht
	}
	return line
}

// vulnText 供 vuln 字段匹配：banner 优先，其次正文。
func (o *Observation) vulnText() string {
	if o.Banner != "" {
		return o.Banner
	}
	return o.Body
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
