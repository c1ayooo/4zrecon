package finger

import "strings"

// Match 对观测做被动指纹匹配，返回全部命中（不做截断，调用方按需取前 N）。
// 语义：rule 内 clause 之间 OR；regexps clause 内字段 AND、同字段多值 OR；
// DSL clause 直接求值。匹配命中即返回，不做二次探测。
func (s *Set) Match(obs *Observation) []Match {
	if obs == nil {
		return nil
	}
	var out []Match
	for _, r := range s.Rules {
		for _, c := range r.Rules {
			m, ok := s.matchClause(r, &c, obs)
			if ok {
				out = append(out, m)
				break // 同名规则的其余 clause 不再评估
			}
		}
	}
	return out
}

func (s *Set) matchClause(r *Rule, c *Clause, obs *Observation) (Match, bool) {
	m := Match{
		Name:     r.Name,
		Protocol: defaultProtocol(r),
		Category: r.category,
		Focus:    r.Focus,
		Tags:     r.Tag,
		Source:   "regexps",
	}

	if c.expr != nil {
		ok, capture := c.expr.Eval(obs)
		if !ok {
			return Match{}, false
		}
		m.Version = capture
		m.Vuln = firstNonEmpty(c.Vuln, r.Vuln)
		m.Info = firstNonEmpty(c.Info, r.Info)
		m.Source = "dsl"
		m.Evidence = truncate(c.raw, 120)
		return m, true
	}

	if len(c.patterns) == 0 {
		return Match{}, false
	}

	version := ""
	evidence := ""
	for field, pats := range c.patterns {
		text, ok := clauseText(obs, field)
		if !ok {
			return Match{}, false
		}
		hit := false
		for _, p := range pats {
			matched, capture, snippet := p.match(text)
			if !matched {
				continue
			}
			hit = true
			if capture != "" && version == "" {
				version = capture
			}
			if evidence == "" {
				evidence = snippet
			}
			break
		}
		if !hit {
			return Match{}, false
		}
	}

	m.Version = version
	m.Vuln = firstNonEmpty(c.Vuln, r.Vuln)
	m.Info = firstNonEmpty(c.Info, r.Info)
	m.Evidence = evidence
	return m, true
}

// clauseText 返回字段对应的匹配文本；ok=false 表示该观测没有可匹配的内容。
func clauseText(obs *Observation, field string) (string, bool) {
	switch field {
	case "header":
		t := obs.headerText()
		return t, t != ""
	case "body":
		return obs.Body, obs.Body != ""
	case "regexp", "version":
		t := obs.statusLine()
		return t, t != ""
	case "vuln":
		t := obs.vulnText()
		return t, t != ""
	case "favicon-md5":
		return obs.IconMD5, obs.IconMD5 != ""
	case "favicon-mmh3":
		return obs.IconHash, obs.IconHash != ""
	}
	return "", false
}

// match 执行一条 pattern；capture 是第一个捕获组，snippet 是命中文本摘要。
func (p *pattern) match(text string) (matched bool, capture, snippet string) {
	if text == "" {
		return false, "", ""
	}
	if p.re == nil {
		if strings.Contains(strings.ToLower(text), p.lit) {
			return true, "", truncate(p.raw+" @ "+snippetOf(text, p.lit), 120)
		}
		return false, "", ""
	}
	m := p.re.FindStringSubmatch(text)
	if m == nil {
		return false, "", ""
	}
	for _, g := range m[1:] {
		if g != "" {
			return true, g, truncate(p.raw+" @ "+g, 120)
		}
	}
	return true, "", truncate(p.raw, 120)
}

func defaultProtocol(r *Rule) string {
	if r.Protocol != "" {
		return r.Protocol
	}
	if strings.HasPrefix(r.category, "socket") {
		return "tcp"
	}
	return "http"
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func snippetOf(text, lit string) string {
	i := strings.Index(strings.ToLower(text), lit)
	if i < 0 {
		return ""
	}
	start := i
	if start > 20 {
		start = i - 20
	}
	end := i + len(lit) + 20
	if end > len(text) {
		end = len(text)
	}
	return text[start:end]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
