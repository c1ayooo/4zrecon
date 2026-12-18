package ghintel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StateVersion is the schema version written by Save. Version 1 is the first
// format; a reader keeps the number it finds and does not rewrite it.
const StateVersion = 1

// QueryState is what one monitor keeps for one query: whether the baseline
// pass has run, when it last ran, the last failure, and the seen keys with the
// time they were last confirmed.
type QueryState struct {
	Baseline  bool                 `json:"baseline"`
	LastRun   time.Time            `json:"last_run"`
	LastError string               `json:"last_error,omitempty"`
	Seen      map[string]time.Time `json:"seen,omitempty"`
}

// State is the whole monitoring state. The monitor mutates it in memory; the
// caller decides when to Save.
type State struct {
	Version int                   `json:"version"`
	Queries map[string]QueryState `json:"queries"`
}

// LoadState reads a state file. A missing file is an empty state; a file that
// cannot be parsed is an error, never a silent reset.
func LoadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emptyState(), nil
		}
		return nil, fmt.Errorf("读取 GitHub 监控状态失败：%w", err)
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("GitHub 监控状态文件损坏：%w", err)
	}
	if state.Queries == nil {
		state.Queries = map[string]QueryState{}
	}
	return &state, nil
}

// Save writes the state atomically: a 0600 temp file in the same directory is
// renamed over the target, so a crash never leaves a half-written state.
func (s *State) Save(path string) error {
	if s == nil {
		return errors.New("GitHub 监控状态为空")
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 GitHub 监控状态失败：%w", err)
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".github-state-*")
	if err != nil {
		return fmt.Errorf("创建 GitHub 监控状态临时文件失败：%w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("设置 GitHub 监控状态权限失败：%w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("写入 GitHub 监控状态失败：%w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("关闭 GitHub 监控状态临时文件失败：%w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("替换 GitHub 监控状态失败：%w", err)
	}
	return nil
}

func emptyState() *State {
	return &State{Version: StateVersion, Queries: map[string]QueryState{}}
}
