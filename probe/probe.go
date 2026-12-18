// Package probe 把指纹规则里的主动探测描述（send_data / vuln 标记）整理成
// 可执行的探测计划。4zrecon 只生成计划与命令提示，执行由宿主的 Bash /
// 审批链完成——与「平台自己不发请求」的纪律一致。
package probe

import (
	"fmt"
	"strings"

	"github.com/c1ayooo/4zrecon/finger"
)

// Plan 是一条主动探测计划。
type Plan struct {
	Finger   string `json:"finger"`
	Protocol string `json:"protocol,omitempty"` // tcp
	Category string `json:"category,omitempty"`
	SendData string `json:"send_data,omitempty"`
	Vuln     string `json:"vuln,omitempty"` // 命中即标记的暴露类型
	Note     string `json:"note,omitempty"`
}

// Plans 从指纹集里收集全部主动探测描述（tcp send_data 为主）。
func Plans(set *finger.Set) []Plan {
	var out []Plan
	for _, r := range set.Rules {
		for _, c := range r.Rules {
			sd := firstNonEmpty(c.SendData, r.SendData)
			vuln := firstNonEmpty(c.Vuln, r.Vuln)
			if sd == "" && vuln == "" {
				continue
			}
			p := Plan{
				Finger:   r.Name,
				Protocol: defaultProtocol(r),
				Category: r.Category(),
				SendData: sd,
				Vuln:     vuln,
			}
			p.Note = noteFor(p)
			out = append(out, p)
			break // 同名指纹只出一条计划
		}
	}
	return out
}

// Command 返回该计划的 bash 命令提示（nc 发送 + 读回 banner；不执行）。
// 端口未知时由调用方补 `-p <port>` 或改用服务名。
func (p Plan) Command(host string, port int) string {
	if p.Protocol != "tcp" || p.SendData == "" {
		return fmt.Sprintf("# %s: 无主动探测数据（被动匹配 banner 即可）", p.Finger)
	}
	payload := strings.ReplaceAll(p.SendData, "'", `'\''`)
	nc := fmt.Sprintf("printf '%%b' '%s' | timeout 5 nc %s %d", payload, host, port)
	if port <= 0 {
		nc = fmt.Sprintf("printf '%%b' '%s' | timeout 5 nc %s <port>", payload, host)
	}
	if p.Vuln != "" {
		nc += fmt.Sprintf("  # 命中特征即标记 %s", p.Vuln)
	}
	return nc
}

func noteFor(p Plan) string {
	if p.SendData != "" {
		return "主动探测：发送数据后读 banner，按指纹 regexps/vuln 判定；执行走宿主 Bash（审批/录制照常）。"
	}
	if p.Vuln != "" {
		return "被动暴露标记：banner 命中即记录 " + p.Vuln + "，无需主动发包。"
	}
	return ""
}

func defaultProtocol(r *finger.Rule) string {
	if r.Protocol != "" {
		return r.Protocol
	}
	return "tcp"
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
