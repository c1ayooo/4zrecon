package source

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// EnvToken 从环境变量取 GitHub token（GHP_TOKEN > GH_TOKEN > GITHUB_TOKEN）。
// 只用于 CLI/配置默认值；值不进日志、不进 state.json。
func EnvToken() string {
	for _, k := range []string{"GHP_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// ParseRepo 接受 owner/repo 或 https://github.com/owner/repo(.git)，返回规范 owner/repo。
func ParseRepo(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("repo 不能为空")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("repo URL 无法解析: %w", err)
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) < 2 {
			return "", fmt.Errorf("repo URL 缺少 owner/name: %s", s)
		}
		s = parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("repo 需为 owner/name 形态: %q", s)
	}
	return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git"), nil
}
