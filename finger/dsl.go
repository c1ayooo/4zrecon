package finger

// 表达式 DSL（dddd/seed 快照格式）的解析与求值。
//
// 语法（与 4zreark 引擎一致）：
//
//	expr    := and ('||' and)*
//	and     := unary ('&&' unary)*
//	unary   := '!' unary | primary
//	primary := '(' expr ')' | field op string
//	op      := '=' '!=' '==' '~=' '>=' '<='
//
// 字段：header cookie body server title cert status content_type path
// banner port protocol body_hash icon_md5 icon_hash。
// 值比较统一忽略大小写；`~=` 走正则，第一个捕获组作为版本提取。

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var knownFields = map[string]bool{
	"header": true, "cookie": true, "body": true, "server": true, "title": true,
	"cert": true, "status": true, "content_type": true, "path": true,
	"banner": true, "port": true, "protocol": true,
	"body_hash": true, "icon_md5": true, "icon_hash": true,
}

var numericFields = map[string]bool{"status": true, "port": true}

// Expression 是编译后的 AST 节点。
type Expression interface {
	Eval(o *Observation) (matched bool, capture string)
}

type orExpr struct{ parts []Expression }

func (e *orExpr) Eval(o *Observation) (bool, string) {
	for _, p := range e.parts {
		if m, c := p.Eval(o); m {
			return true, c
		}
	}
	return false, ""
}

type andExpr struct{ parts []Expression }

func (e *andExpr) Eval(o *Observation) (bool, string) {
	for _, p := range e.parts {
		if m, _ := p.Eval(o); !m {
			return false, ""
		}
	}
	return true, ""
}

type notExpr struct{ inner Expression }

func (e *notExpr) Eval(o *Observation) (bool, string) {
	m, _ := e.inner.Eval(o)
	return !m, ""
}

type cmpExpr struct {
	field string
	op    string
	value string
	re    expressionRegex
}

func (e *cmpExpr) Eval(o *Observation) (bool, string) {
	raw, ok := o.fieldValue(e.field)
	if !ok {
		return false, ""
	}
	switch e.op {
	case "=":
		return strings.Contains(strings.ToLower(raw), strings.ToLower(e.value)), ""
	case "!=":
		return !strings.Contains(strings.ToLower(raw), strings.ToLower(e.value)), ""
	case "==":
		return strings.EqualFold(raw, e.value), ""
	case "~=":
		return e.re.match(raw)
	case ">=", "<=":
		a, err1 := strconv.Atoi(strings.TrimSpace(raw))
		b, err2 := strconv.Atoi(strings.TrimSpace(e.value))
		if err1 != nil || err2 != nil {
			return false, ""
		}
		if e.op == ">=" {
			return a >= b, ""
		}
		return a <= b, ""
	}
	return false, ""
}

// ParseExpression 编译一条 DSL 表达式；语法/字段错误返回 error。
func ParseExpression(s string) (Expression, error) {
	p := &exprParser{src: s}
	e, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if !p.done() {
		return nil, fmt.Errorf("表达式存在未消费的尾部: %q", p.rest())
	}
	return e, nil
}

type exprParser struct {
	src string
	pos int
}

func (p *exprParser) done() bool   { return p.pos >= len(p.src) }
func (p *exprParser) rest() string { return p.src[p.pos:] }

func (p *exprParser) parseOr() (Expression, error) {
	first, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	parts := []Expression{first}
	for {
		p.skipSpace()
		if strings.HasPrefix(p.rest(), "||") {
			p.pos += 2
			next, err := p.parseAnd()
			if err != nil {
				return nil, err
			}
			parts = append(parts, next)
			continue
		}
		break
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return &orExpr{parts: parts}, nil
}

func (p *exprParser) parseAnd() (Expression, error) {
	first, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	parts := []Expression{first}
	for {
		p.skipSpace()
		if strings.HasPrefix(p.rest(), "&&") {
			p.pos += 2
			next, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			parts = append(parts, next)
			continue
		}
		break
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return &andExpr{parts: parts}, nil
}

func (p *exprParser) parseUnary() (Expression, error) {
	p.skipSpace()
	if strings.HasPrefix(p.rest(), "!") && !strings.HasPrefix(p.rest(), "!=") {
		p.pos++
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &notExpr{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *exprParser) parsePrimary() (Expression, error) {
	p.skipSpace()
	if strings.HasPrefix(p.rest(), "(") {
		p.pos++
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if !strings.HasPrefix(p.rest(), ")") {
			return nil, fmt.Errorf("缺少右括号: %q", p.rest())
		}
		p.pos++
		return inner, nil
	}
	// comparison
	p.skipSpace()
	start := p.pos
	for p.pos < len(p.src) && (isFieldChar(p.src[p.pos])) {
		p.pos++
	}
	field := p.src[start:p.pos]
	if field == "" {
		return nil, fmt.Errorf("缺少字段名: %q", p.rest())
	}
	if !knownFields[field] {
		return nil, fmt.Errorf("未知字段 %q", field)
	}
	p.skipSpace()
	op := ""
	for _, cand := range []string{"~=", "==", "!=", ">=", "<=", "="} {
		if strings.HasPrefix(p.rest(), cand) {
			op = cand
			p.pos += len(cand)
			break
		}
	}
	if op == "" {
		return nil, fmt.Errorf("缺少操作符: %q", p.rest())
	}
	val, err := p.parseString()
	if err != nil {
		return nil, err
	}
	if numericFields[field] && op != ">=" && op != "<=" && op != "==" {
		// 数字字段允许 == 与比较；= / != 当作字符串包含仍可用。
		_ = val
	}
	if op == "~=" {
		if _, err := compileRegexForDSL(val); err != nil {
			return nil, fmt.Errorf("字段 %s 的正则无法编译: %v", field, err)
		}
	}
	return &cmpExpr{field: field, op: op, value: val, re: newExpressionRegex(val)}, nil
}

func (p *exprParser) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *exprParser) parseString() (string, error) {
	p.skipSpace()
	if p.done() || p.src[p.pos] != '"' {
		return "", fmt.Errorf("值必须以双引号开始: %q", p.rest())
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == '\\' && p.pos+1 < len(p.src) {
			b.WriteByte(p.src[p.pos+1])
			p.pos += 2
			continue
		}
		if ch == '"' {
			p.pos++
			return b.String(), nil
		}
		b.WriteByte(ch)
		p.pos++
	}
	return "", fmt.Errorf("字符串未闭合")
}

func isFieldChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// expressionRegex 包装 DSL 的 ~= 正则（忽略大小写，第一个捕获组作为版本）。
type expressionRegex struct {
	re *regexp.Regexp
}

func newExpressionRegex(pattern string) expressionRegex {
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return expressionRegex{}
	}
	return expressionRegex{re: re}
}

func compileRegexForDSL(pattern string) (*regexp.Regexp, error) {
	return regexp.Compile("(?i)" + pattern)
}

func (e expressionRegex) match(s string) (bool, string) {
	if e.re == nil {
		return false, ""
	}
	m := e.re.FindStringSubmatch(s)
	if m == nil {
		return false, ""
	}
	cap := ""
	for _, g := range m[1:] {
		if g != "" {
			cap = g
			break
		}
	}
	return true, cap
}

// fieldValue 取观测字段文本；ok=false 表示字段缺失（视为不命中）。
func (o *Observation) fieldValue(field string) (string, bool) {
	switch field {
	case "header":
		t := o.headerText()
		return t, t != ""
	case "cookie":
		return o.Cookie, o.Cookie != ""
	case "body":
		return o.Body, o.Body != ""
	case "server":
		return o.Server, o.Server != ""
	case "title":
		return o.Title, o.Title != ""
	case "cert":
		return o.Cert, o.Cert != ""
	case "status":
		return itoa(o.Status), o.Status != 0
	case "content_type":
		return o.ContentType, o.ContentType != ""
	case "path":
		return o.Path, o.Path != ""
	case "banner":
		return o.Banner, o.Banner != ""
	case "port":
		return itoa(o.Port), o.Port != 0
	case "protocol":
		return o.Protocol, o.Protocol != ""
	case "body_hash":
		return o.BodyHash, o.BodyHash != ""
	case "icon_md5":
		return o.IconMD5, o.IconMD5 != ""
	case "icon_hash":
		return o.IconHash, o.IconHash != ""
	}
	return "", false
}
