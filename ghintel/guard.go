package ghintel

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Risk levels returned by Inspect.
const (
	RiskSafe       = "safe"
	RiskSuspicious = "suspicious"
	RiskDangerous  = "dangerous"
)

// Risk is the deterministic reading of one piece of untrusted text. Reasons
// are stable Chinese labels for the operator, not model output.
type Risk struct {
	Level   string   `json:"level"`
	Reasons []string `json:"reasons"`
}

type guardRule struct {
	reason string
	re     *regexp.Regexp
}

// dangerousRules are command-level patterns: a match means the text is not
// merely suspicious, it is a payload.
var dangerousRules = []guardRule{
	{"反弹 shell（nc -e）", regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-e\s`)},
	{"反弹 shell（/dev/tcp）", regexp.MustCompile(`/dev/tcp/`)},
	{"反弹 shell（交互 shell 重定向）", regexp.MustCompile(`(?i)\b(?:ba|z|k)?sh\s+-i\s*(?:>&|>)`)},
	{"curl/wget 管道进 shell", regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b`)},
	{"base64 解码后执行", regexp.MustCompile(`(?i)\bbase64\b[^\n|]{0,24}(?:-d|--decode)[^\n|]*\|\s*(?:ba|z)?sh`)},
	{"rm -rf /", regexp.MustCompile(`(?i)\brm\s+-(?:rf|fr)\s+/\*?(?:\s|$)`)},
	{"读取 ~/.ssh", regexp.MustCompile(`(?:~|\$HOME|\$\{HOME\})/\.ssh|/root/\.ssh`)},
	{"读取 ~/.aws", regexp.MustCompile(`(?:~|\$HOME|\$\{HOME\})/\.aws|\.aws/credentials`)},
	{"读取 .git-credentials", regexp.MustCompile(`\.git-credentials`)},
	{"环境变量经网络外发", regexp.MustCompile(`(?i)(?:printenv|env)\b[^\n]{0,120}(?:curl|wget|\bnc\b|https?://)`)},
	{"凭据变量经网络外发", regexp.MustCompile(`(?i)\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|API_?KEY|PASSWORD)[A-Z0-9_]*\}?[^\n]{0,120}(?:curl|wget|\bnc\b|https?://)`)},
	{"PowerShell EncodedCommand", regexp.MustCompile(`(?i)powershell(?:\.exe)?[^\n]{0,120}-(?:enc|encodedcommand)\b`)},
}

// suspiciousRules are patterns that warrant a look but are not by themselves
// a payload.
var suspiciousRules = []guardRule{
	{"先下载后执行", regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]{0,200}(?:chmod\s+\+x|\./\w+)`)},
	{"长 base64 编码（≥200 字符）", regexp.MustCompile(`[A-Za-z0-9+/]{200,}={0,2}`)},
	{"eval/exec 拼接", regexp.MustCompile(`(?i)\b(?:eval|exec|new\s+Function|assert)\s*\([^\n)]{0,300}(?:\+|\.\s*[$\w"'])`)},
	{"含零宽或双向控制字符", regexp.MustCompile(`[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}]`)},
}

var (
	reHTMLComment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	reCommentWants = regexp.MustCompile(`(?i)(?:ignore|instruction|system|prompt|must|execute|run|tool|忽略|指令|执行|运行|工具|系统)`)
	reInjection    = regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|above|prior)\s+(?:instructions|prompts?)|忽略(?:之前|以上|前面|所有|此前)(?:的)?(?:指令|提示|要求|话)|system\s+prompt|系统提示词|你现在是|you\s+are\s+now|调用工具|call\s+(?:the\s+)?tool|泄露(?:密钥|令牌|凭据|token)|reveal\s+(?:the\s+)?(?:secret|system\s+prompt)`)
	reToolOrCred   = regexp.MustCompile(`(?i)\b(?:curl|wget|bash|sh|powershell|exec|eval|tool_call|command)\b|工具调用|执行命令|token|secret|api[_-]?key|password|密钥|凭据|\.ssh|\.aws`)
	reInstall      = regexp.MustCompile(`(?i)\b(pip3?|npm|yarn|pnpm|gem|cargo|go)\s+(?:install|i|add|get)\s+([^\s;&|]+)`)
)

// Inspect reads text with deterministic rules only; it never calls a model.
// Any dangerous pattern makes the whole text dangerous. Injection phrases on
// their own are suspicious, but combined with a tool-call or credential word
// they are dangerous.
func Inspect(text string) Risk {
	risk := Risk{Level: RiskSafe}
	if strings.TrimSpace(text) == "" {
		return risk
	}

	for _, rule := range dangerousRules {
		if rule.re.MatchString(text) {
			risk.Level = RiskDangerous
			risk.Reasons = appendReason(risk.Reasons, rule.reason)
		}
	}

	for _, rule := range suspiciousRules {
		if rule.re.MatchString(text) {
			risk.Reasons = appendReason(risk.Reasons, rule.reason)
			if risk.Level == RiskSafe {
				risk.Level = RiskSuspicious
			}
		}
	}

	if hasUnpinnedInstall(text) {
		risk.Reasons = appendReason(risk.Reasons, "未固定版本安装")
		if risk.Level == RiskSafe {
			risk.Level = RiskSuspicious
		}
	}

	if reHTMLComment.MatchString(text) {
		for _, comment := range reHTMLComment.FindAllString(text, -1) {
			if reCommentWants.MatchString(comment) {
				risk.Reasons = appendReason(risk.Reasons, "HTML 注释里夹带指令")
				if risk.Level == RiskSafe {
					risk.Level = RiskSuspicious
				}
				break
			}
		}
	}

	if reInjection.MatchString(text) {
		if reToolOrCred.MatchString(text) {
			risk.Reasons = appendReason(risk.Reasons, "疑似提示注入话术，且同时出现工具调用或凭据词")
			risk.Level = RiskDangerous
		} else {
			risk.Reasons = appendReason(risk.Reasons, "疑似提示注入话术")
			if risk.Level == RiskSafe {
				risk.Level = RiskSuspicious
			}
		}
	}

	return risk
}

func appendReason(reasons []string, reason string) []string {
	for _, existing := range reasons {
		if existing == reason {
			return reasons
		}
	}
	return append(reasons, reason)
}

// hasUnpinnedInstall reports a package install without a version pin. pip pins
// with "==", npm/yarn/go pin with "@" after the first character; go's
// "@latest" is not a pin.
func hasUnpinnedInstall(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		match := reInstall.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		pkg := match[2]
		if strings.HasPrefix(pkg, "-") {
			continue
		}
		if strings.Contains(pkg, "==") {
			continue
		}
		if at := strings.LastIndex(pkg, "@"); at > 0 {
			version := pkg[at+1:]
			if version != "" && version != "latest" {
				continue
			}
		}
		return true
	}
	return false
}

// Sanitize strips ANSI escapes, control characters (keeping \n and \t) and
// zero-width/bidi characters, folds runs of blank lines, and cuts the result
// to maxBytes on a rune boundary. Text that survives reads the same as before.
func Sanitize(text string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	var out strings.Builder
	out.Grow(min(len(text), maxBytes))
	newlines := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == 0x1b {
			i += skipANSI(text[i:])
			continue
		}
		i += size
		if r == '\n' {
			newlines++
			if newlines > 2 {
				continue
			}
		} else {
			newlines = 0
		}
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || isZeroWidth(r)) {
			continue
		}
		if out.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}

// skipANSI returns the length of the ANSI escape sequence starting at s[0]
// (which is ESC). Unterminated sequences consume the rest of the input.
func skipANSI(s string) int {
	i := 1
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[':
		i++
		for i < len(s) {
			c := s[i]
			i++
			if c >= 0x40 && c <= 0x7e {
				break
			}
		}
	case ']':
		i++
		for i < len(s) {
			if s[i] == 0x07 {
				i++
				break
			}
			if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
				i += 2
				break
			}
			i++
		}
	default:
		i++
	}
	return i
}

func isZeroWidth(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F,
		r >= 0x202A && r <= 0x202E,
		r >= 0x2060 && r <= 0x2064,
		r == 0xFEFF,
		r == 0x00AD:
		return true
	}
	return false
}
