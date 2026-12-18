// Package poc 解析并索引 4zrecon-template 的 POC 模板（nuclei/neutron 兼容），
// 实现「指纹 → POC」选择（绑定契约见模板仓 docs/bindings.md）。
package poc

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Template 是一个 POC 模板的元数据视图（不保留请求体细节）。
type Template struct {
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Fingers  []string `json:"fingers,omitempty"`

	CVEs  []string  `json:"cves,omitempty"`
	CVSS  *float64  `json:"cvss,omitempty"`
	EPSS  *float64  `json:"epss,omitempty"`
	CWE   string    `json:"cwe,omitempty"`
	CPEs  []CPEInfo `json:"cpes,omitempty"`
	EPSSP *float64  `json:"epss_percentile,omitempty"`

	Vendor    string `json:"vendor,omitempty"`
	Product   string `json:"product,omitempty"`
	Verified  bool   `json:"verified,omitempty"`
	Intrusive bool   `json:"intrusive,omitempty"`

	Path string `json:"path"` // 相对模板仓根的路径
	File string `json:"file"` // 文件名
}

// CPEInfo 是一条解析后的 CPE。
type CPEInfo struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Version string `json:"version,omitempty"` // "*" 表示不限
}

var validSeverities = map[string]bool{
	"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true,
}

// LoadDir 加载模板仓根目录下的 pocs/ 子树；id 重复是 error（阻断同步）。
func LoadDir(root string) (*Index, error) {
	dir := filepath.Join(root, "pocs")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("pocs 目录不存在: %s", dir)
	}
	ix := &Index{
		byID:     map[string]*Template{},
		byFinger: map[string][]*Template{},
		byCPE:    map[string][]*Template{},
		byCVE:    map[string][]*Template{},
	}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		ts, err := ParseFile(root, p)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		for _, t := range ts {
			if prev, ok := ix.byID[t.ID]; ok {
				return fmt.Errorf("POC id 重复: %s（%s 与 %s）", t.ID, prev.Path, t.Path)
			}
			ix.add(t)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ix, nil
}

// ParseFile 解析单个 POC YAML（支持单文档或文档列表）。
func ParseFile(root, path string) ([]*Template, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := newDecoder(data)
	var out []*Template
	for {
		var raw rawTemplate
		if err := dec.Decode(&raw); err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		t, err := build(root, path, &raw)
		if err != nil {
			return nil, err
		}
		if t == nil {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

type rawTemplate struct {
	ID     string `yaml:"id"`
	Finger any    `yaml:"finger"`
	Info   struct {
		Name           string         `yaml:"name"`
		Author         string         `yaml:"author"`
		Severity       string         `yaml:"severity"`
		Description    string         `yaml:"description"`
		Tags           any            `yaml:"tags"`
		Classification map[string]any `yaml:"classification"`
		Metadata       map[string]any `yaml:"metadata"`
	} `yaml:"info"`
}

func build(root, path string, raw *rawTemplate) (*Template, error) {
	if raw.ID == "" {
		return nil, fmt.Errorf("缺少 id")
	}
	t := &Template{
		ID:   raw.ID,
		Name: raw.Info.Name,
		Path: relPath(root, path),
		File: filepath.Base(path),
	}
	sev := strings.ToLower(strings.TrimSpace(raw.Info.Severity))
	if sev == "" {
		sev = "unknown"
	}
	if !validSeverities[sev] {
		return nil, fmt.Errorf("POC %s 的 severity 非法: %q", raw.ID, raw.Info.Severity)
	}
	t.Severity = sev
	t.Tags = stringList(raw.Info.Tags)
	for _, tag := range t.Tags {
		switch strings.ToLower(tag) {
		case "intrusive", "exploit":
			t.Intrusive = true
		}
	}
	switch v := raw.Finger.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			t.Fingers = append(t.Fingers, s)
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					t.Fingers = append(t.Fingers, s)
				}
			}
		}
	}
	if cls := raw.Info.Classification; cls != nil {
		t.CVEs = normalizeCVEs(stringList(cls["cve-id"]))
		t.CVSS = floatOf(cls["cvss-score"])
		t.EPSS = floatOf(cls["epss-score"])
		t.EPSSP = floatOf(cls["epss-percentile"])
		if s, ok := cls["cwe-id"].(string); ok {
			t.CWE = strings.TrimSpace(s)
		}
		if cpeStr, ok := cls["cpe"].(string); ok {
			if c, ok := parseCPE(cpeStr); ok {
				t.CPEs = append(t.CPEs, c)
			}
		}
	}
	if md := raw.Info.Metadata; md != nil {
		if s, ok := md["vendor"].(string); ok {
			t.Vendor = strings.ToLower(strings.TrimSpace(s))
		}
		if s, ok := md["product"].(string); ok {
			t.Product = strings.ToLower(strings.TrimSpace(s))
		}
		t.Verified = boolOf(md["verified"])
		if t.Vendor != "" && t.Product != "" {
			t.CPEs = append(t.CPEs, CPEInfo{Vendor: t.Vendor, Product: t.Product})
		}
	}
	return t, nil
}

func relPath(root, path string) string {
	if rel, err := filepath.Rel(root, path); err == nil {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

func stringList(v any) []string {
	switch x := v.(type) {
	case string:
		var out []string
		for _, part := range strings.Split(x, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}

func normalizeCVEs(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func floatOf(v any) *float64 {
	switch x := v.(type) {
	case float64:
		return &x
	case int:
		f := float64(x)
		return &f
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil {
			return &f
		}
	}
	return nil
}

func boolOf(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true")
	}
	return false
}

// parseCPE 解析 cpe:2.3:<part>:<vendor>:<product>:<version>:... 形态。
func parseCPE(s string) (CPEInfo, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) < 5 || !strings.EqualFold(parts[0], "cpe") {
		return CPEInfo{}, false
	}
	vendor := strings.ToLower(parts[3])
	product := strings.ToLower(parts[4])
	if vendor == "" || product == "" {
		return CPEInfo{}, false
	}
	version := "*"
	if len(parts) > 5 {
		version = parts[5]
	}
	return CPEInfo{Vendor: vendor, Product: product, Version: version}, true
}

func newDecoder(data []byte) *yaml.Decoder {
	return yaml.NewDecoder(bytes.NewReader(data))
}
