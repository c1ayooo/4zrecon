package intel

import (
	"os"
	"strings"
)

// git 消毒助手（自 4zreco/honeyguard/git.go 抽出，语义一致）：
// git 仓库 config 可声明 filter/ext/fsmonitor/hooks 等外部程序，在
// clone/checkout 时执行。EnsureTemplates 面对的是固定可信源，但仍做全套
// 消毒——关掉 repo config 执行面，防御供应链投毒与配置注入。

// GitSafeEnv 返回消毒用环境变量。keepGlobal=false 时屏蔽用户全局 git config。
func GitSafeEnv(keepGlobal bool) []string {
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_TERMINAL_PROMPT=0",
	}
	if !keepGlobal {
		env = append(env, "GIT_CONFIG_GLOBAL="+os.DevNull)
	}
	return env
}

// GitSafeConfigFlags 返回插在子命令前的 -c 覆盖参数（全局选项位）。
func GitSafeConfigFlags() []string {
	return []string{
		"-c", "protocol.ext.allow=never",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.fsmonitor=false",
	}
}

// GitSafePrefix 返回一段可直接贴进 Bash 的 git 消毒前缀（提示词/文档引用用）。
func GitSafePrefix() string {
	parts := []string{"env"}
	parts = append(parts, GitSafeEnv(false)...)
	parts = append(parts, "git")
	parts = append(parts, GitSafeConfigFlags()...)
	return strings.Join(parts, " ")
}
