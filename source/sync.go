// Package source 从 GitHub 仓库（公开或私有）按 commit 同步模板仓。
//
// 整体移植自 4zrcin internal/rulesource（同一个作者、同一套状态机）：
// 一趟同步 = 取远端最新提交 → 与清单比对 → 下载 tarball → 全量校验 →
// 原子换入 → 写清单与审计；自动检查按间隔轮询，失败按 1/2/5/10/15 分钟
// 退避；取消协作式；回退到上一次成功提交。
//
// 与 4zrcin 的差异：4zrcin 把远端规则合并进实例规则库（operator 手写文件
// 有所有权保护）；4zrecon-template 是唯一事实源，本地 tree/ 是整树镜像，
// 没有逐文件归属合并——校验通过才整体替换。
package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zrecon/ghintel"
)

const (
	// Action 是审计回调里的动作名。
	Action = "template_source_sync"
	// stateFileName 是清单与上次结果，放 tree/ 外（不会被当模板加载）。
	stateFileName = "state.json"
	treeDirName   = "tree"

	initialDelay = 20 * time.Second
	// tickInterval 是 Run 看表与读配置的节拍（间隔可短至 1 分钟，退避可短至 1 分钟）。
	tickInterval = 10 * time.Second
)

// ErrRunning 表示已有一趟在跑；调用方按「已受理/等待」处理。
var ErrRunning = errors.New("正在同步")

// ErrNoRollback 表示没有上一次成功提交可回退。
var ErrNoRollback = errors.New("没有可回退的提交：先成功同步两次")

// 一趟的结果状态（与 4zrcin rulesource 对齐，另有 rolled-back）。
const (
	StatusSynced     = "synced"
	StatusUnchanged  = "unchanged"
	StatusFailed     = "failed"
	StatusCanceled   = "canceled"
	StatusRolledBack = "rolled-back"
)

// Config 是一趟同步的输入（每趟重新读取，改配置即下一趟生效）。
type Config struct {
	Repo  string // owner/repo 或 https://github.com/owner/repo(.git)
	Ref   string // 分支/tag/SHA；空 = 仓库默认分支
	Token string // 只进 HTTP Header，不进 URL/日志
	Proxy string // 出网代理（空 = 直连）
	// Interval 是自动检查间隔；0 = 关闭定时（手动 Sync 忽略它）。
	Interval time.Duration
	// Force 忽略「head 相同」的短路，强制重拉（手动修复用）。
	Force bool
	// Client 覆盖默认客户端（测试注入 httptest；复用 ghintel.Client）。
	Client *ghintel.Client
}

// Result 是一趟同步的结果。
type Result struct {
	At         time.Time `json:"at"`
	Commit     string    `json:"commit,omitempty"`
	Rollback   string    `json:"rollback,omitempty"`
	Status     string    `json:"status"`
	Added      int       `json:"added"`
	Updated    int       `json:"updated"`
	Deleted    int       `json:"deleted"`
	Files      int       `json:"files"`
	Revision   string    `json:"revision,omitempty"`
	Error      string    `json:"error,omitempty"`
	AuditError string    `json:"audit_error,omitempty"`
	Note       string    `json:"note,omitempty"`
}

// State 是清单与上次结果（state.json）。它是「上次同步成功到哪个 commit」
// 的唯一记录，因此损坏时同步拒绝执行而不是把已拥有文件当新文件重拉。
type State struct {
	Repo           string       `json:"repo,omitempty"`
	Ref            string       `json:"ref,omitempty"`
	Commit         string       `json:"commit,omitempty"`
	PreviousCommit string       `json:"previous_commit,omitempty"`
	Head           string       `json:"head,omitempty"` // 上次看到的远端最新 commit
	SyncedAt       time.Time    `json:"synced_at,omitempty"`
	LastCheckAt    time.Time    `json:"last_check_at,omitempty"`
	Files          []FileRecord `json:"files,omitempty"`
	Revision       string       `json:"revision,omitempty"`
	LastResult     *Result      `json:"last_result,omitempty"`
	// ConsecutiveFailures 计连续失败趟数；自动检查按它退避。
	ConsecutiveFailures int `json:"consecutive_failures,omitempty"`
}

// Status 是管理器的实时读视图。
type Status struct {
	Running    bool       `json:"running"`
	Phase      string     `json:"phase,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	State      State      `json:"state"`
	StateError string     `json:"state_error,omitempty"`
}

// Manager 管一个模板源：同一时刻只跑一趟、协作式取消、持久化清单。
// validate 在整树替换前收到解包目录（如 template.Validate 的包装），
// 返回 error 则整趟失败、旧树保持可用。
type Manager struct {
	ctx      context.Context
	root     string
	validate func(dir string) error
	audit    func(action, note string) error
	now      func() time.Time
	// sleep 是限速等待缝：生产 nil（客户端在 ctx 上等）；测试令其立即返回。
	sleep func(context.Context, time.Duration) error

	mu        sync.Mutex
	running   bool
	phase     string
	startedAt time.Time
	cancel    context.CancelFunc
	done      chan struct{}
	state     State
	stateErr  error

	persistMu sync.Mutex
}

// New 加载清单。root/state.json 损坏时返回 error，但管理器仍可用——
// 每趟都带同一错误拒绝，直到文件修复或删除（4zrcin rulesource 同语义）。
func New(ctx context.Context, root string, validate func(dir string) error, audit func(action, note string) error) (*Manager, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("source: root 不能为空")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	m := &Manager{ctx: ctx, root: root, validate: validate, audit: audit, now: time.Now}
	data, err := os.ReadFile(filepath.Join(root, stateFileName))
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &m.state); err != nil {
			m.stateErr = fmt.Errorf("同步清单无法读取：%v（%s）", err, filepath.Join(root, stateFileName))
			return m, m.stateErr
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		m.stateErr = fmt.Errorf("同步清单无法读取：%v", err)
		return m, m.stateErr
	}
	return m, nil
}

// TreeDir 返回当前生效模板树目录（首同步前可能不存在）。
func (m *Manager) TreeDir() string { return filepath.Join(m.root, treeDirName) }

// Run 驱动自动检查：每次节拍重读配置，间隔改了无需重启；失败按退避重试。
// 首拍延迟以让宿主启动。ctx 取消即退出（进行中的一趟由 Sync 的 ctx 取消）。
func (m *Manager) Run(ctx context.Context, cfg func() Config) {
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		current := cfg()
		if due(m.Status().State, current.Interval, m.now()) {
			if err := m.Sync(current, ""); err != nil && !errors.Is(err, ErrRunning) {
				log.Printf("template-source: 自动检查没有启动：%v", err)
			}
		}
		timer.Reset(tickInterval)
	}
}

// Sync 启动一趟。rollback 为要回退到的 commit SHA（空 = 配置 ref 的最新提交）。
// 已有趟在跑返回 ErrRunning（调用方回 409/在跑状态）。
func (m *Manager) Sync(cfg Config, rollback string) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return ErrRunning
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.running = true
	m.phase = "检查远端提交"
	m.startedAt = m.now()
	m.cancel = cancel
	m.done = make(chan struct{})
	done := m.done
	m.mu.Unlock()

	go func() {
		defer close(done)
		defer func() {
			cancel()
			m.mu.Lock()
			m.running, m.phase, m.cancel = false, "", nil
			m.mu.Unlock()
		}()
		m.run(ctx, cfg, rollback)
	}()
	return nil
}

// Rollback 回退到上一次成功提交。没有可回退的返回 ErrNoRollback；在跑返回 ErrRunning。
func (m *Manager) Rollback(cfg Config) (string, error) {
	state := m.snapshot()
	previous := state.PreviousCommit
	if previous == "" || previous == state.Commit {
		return "", ErrNoRollback
	}
	return previous, m.Sync(cfg, previous)
}

// Cancel 取消当前趟（协作式）：状态在收尾时置 canceled，不自动重试。
func (m *Manager) Cancel() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running || m.cancel == nil {
		return false
	}
	m.phase = "取消中"
	m.cancel()
	return true
}

// Wait 等当前趟结束（测试用；控制台轮询 Status）。
func (m *Manager) Wait() {
	m.mu.Lock()
	done := m.done
	m.mu.Unlock()
	if done != nil {
		<-done
	}
}

// SyncWait 跑一趟并等它结束，返回该趟结果（CLI/测试用；事件循环用 Sync+Status）。
func (m *Manager) SyncWait(cfg Config, rollback string) (*Result, error) {
	if err := m.Sync(cfg, rollback); err != nil {
		return nil, err
	}
	m.Wait()
	st := m.Status()
	if st.State.LastResult == nil {
		return nil, fmt.Errorf("同步未产生结果")
	}
	return st.State.LastResult, nil
}

// Status 返回实时状态与持久化清单。
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Running: m.running, Phase: m.phase, State: m.state}
	st.State.Files = append([]FileRecord(nil), m.state.Files...)
	if m.stateErr != nil {
		st.StateError = m.stateErr.Error()
	}
	if m.running {
		started := m.startedAt
		st.StartedAt = &started
	}
	return st
}

func (m *Manager) run(ctx context.Context, cfg Config, rollback string) {
	res, next := m.syncOnce(ctx, cfg, rollback)

	m.mu.Lock()
	next.LastCheckAt = m.now()
	next.LastResult = res
	if res.Status == StatusFailed {
		next.ConsecutiveFailures++
	} else {
		next.ConsecutiveFailures = 0
	}
	m.state = next
	snapshot := m.state
	m.mu.Unlock()

	// 损坏的清单不覆盖：保持「修复或删除 state.json 之前每趟拒绝」的语义。
	if m.stateErr == nil {
		if err := m.persist(snapshot); err != nil {
			res.Error = joinMessage(res.Error, "同步状态保存失败："+err.Error())
			if res.Status == StatusSynced || res.Status == StatusRolledBack {
				// 模板落盘了但清单没写成：如实报失败；下一趟按清单旧值重来。
				res.Status = StatusFailed
			}
		}
	}
	if m.audit != nil {
		if err := m.audit(Action, auditNote(cfg, res)); err != nil {
			res.AuditError = "操作员审计写入失败：" + err.Error()
			m.mu.Lock()
			m.state.LastResult = res
			snapshot = m.state
			m.mu.Unlock()
			_ = m.persist(snapshot)
		}
	}
}

// syncOnce 是一趟（不含落盘/审计）：返回结果与下一状态；只有成功趟改清单。
func (m *Manager) syncOnce(ctx context.Context, cfg Config, rollback string) (*Result, State) {
	res := &Result{At: m.now(), Status: StatusFailed, Rollback: rollback}
	state := m.snapshot()
	if m.stateErr != nil {
		res.Error = m.stateErr.Error()
		return res, state
	}
	repo, err := ParseRepo(cfg.Repo)
	if err != nil {
		res.Error = err.Error()
		return res, state
	}
	client := cfg.Client
	if client == nil {
		client, err = ghintel.New(ghintel.Config{Token: cfg.Token, Proxy: cfg.Proxy})
		if err != nil {
			res.Error = err.Error()
			return res, state
		}
		// 模板仓（含 nuclei/ 官方模板镜像）tarball 可达数十~上百 MB，
		// ghintel 默认 90s 客户端超时不够，放宽到 10 分钟。
		if client.HTTP != nil && client.HTTP.Timeout < 10*time.Minute {
			client.HTTP.Timeout = 10 * time.Minute
		}
	}
	if m.sleep != nil {
		client.Sleep = m.sleep
	}

	commit := strings.TrimSpace(rollback)
	if commit == "" {
		commit, err = client.LatestCommit(ctx, repo, cfg.Ref)
		if err != nil {
			m.fail(ctx, res, err)
			res.Note = client.RateLimitNote()
			return res, state
		}
	}
	res.Commit = commit

	sameRepo := state.Repo != "" && state.Repo == repo
	head := state.Head
	if head == "" {
		head = state.Commit
	}
	if rollback == "" && !cfg.Force && sameRepo && commit == head {
		res.Status = StatusUnchanged
		res.Note = client.RateLimitNote()
		return res, state
	}

	m.setPhase("下载模板包")
	archive, err := client.Tarball(ctx, repo, commit)
	if err != nil {
		m.fail(ctx, res, err)
		res.Note = client.RateLimitNote()
		return res, state
	}

	if ctx.Err() != nil {
		m.fail(ctx, res, ctx.Err())
		return res, state
	}
	m.setPhase("校验模板")
	tmp, err := os.MkdirTemp(m.root, ".tmp-")
	if err != nil {
		m.fail(ctx, res, err)
		return res, state
	}
	defer os.RemoveAll(tmp)
	if err := ExtractTarball(archive, tmp); err != nil {
		m.fail(ctx, res, err)
		return res, state
	}
	if m.validate != nil {
		if err := m.validate(tmp); err != nil {
			m.fail(ctx, res, fmt.Errorf("校验失败：%w", err))
			return res, state
		}
	}
	files, revision, err := manifest(tmp)
	if err != nil {
		m.fail(ctx, res, err)
		return res, state
	}
	if ctx.Err() != nil {
		m.fail(ctx, res, ctx.Err())
		return res, state
	}

	m.setPhase("写入模板树")
	if err := m.swapTree(tmp); err != nil {
		m.fail(ctx, res, err)
		return res, state
	}
	added, updated, deleted := diffManifest(state.Files, files)
	res.Status = StatusSynced
	if rollback != "" {
		res.Status = StatusRolledBack
	}
	res.Added, res.Updated, res.Deleted = added, updated, deleted
	res.Files = len(files)
	res.Revision = revision
	res.Note = joinMessage(res.Note, client.RateLimitNote())

	oldHead := state.Head
	if oldHead == "" {
		oldHead = state.Commit
	}
	if sameRepo {
		state.PreviousCommit = state.Commit
	} else {
		state.PreviousCommit = ""
	}
	state.Repo, state.Ref, state.Commit = repo, cfg.Ref, commit
	if rollback == "" {
		state.Head = commit
	} else {
		// 回退套用一个旧提交：Head 保持上次看到的最新值，同一 head 不重复套用。
		state.Head = oldHead
	}
	state.Files = files
	state.Revision = revision
	state.SyncedAt = m.now()
	if state.PreviousCommit == state.Commit {
		state.PreviousCommit = ""
	}
	return res, state
}

// swapTree 原子替换 tree/：旧树挪到 tree.old，临时目录改名为 tree，
// 成功后再删旧树；改名失败则把旧树挪回（旧树可用性优先）。
func (m *Manager) swapTree(tmp string) error {
	tree := m.TreeDir()
	old := tree + ".old"
	_ = os.RemoveAll(old)
	hadOld := false
	if _, err := os.Stat(tree); err == nil {
		if err := os.Rename(tree, old); err != nil {
			return err
		}
		hadOld = true
	}
	if err := os.Rename(tmp, tree); err != nil {
		if hadOld {
			_ = os.Rename(old, tree)
		}
		return err
	}
	_ = os.RemoveAll(old)
	return nil
}

func (m *Manager) snapshot() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.state
	state.Files = append([]FileRecord(nil), m.state.Files...)
	return state
}

func (m *Manager) setPhase(phase string) {
	m.mu.Lock()
	if m.running {
		m.phase = phase
	}
	m.mu.Unlock()
}

// fail 记录失败；ctx 被取消时标 canceled（取消不是 GitHub 故障）。
func (m *Manager) fail(ctx context.Context, res *Result, err error) {
	if ctx.Err() != nil {
		res.Status = StatusCanceled
		res.Error = "已取消"
		return
	}
	res.Error = err.Error()
}

func (m *Manager) persist(state State) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	if err := os.MkdirAll(m.root, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.root, ".state-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(m.root, stateFileName))
}

// retryDelays 是失败后的自动重试退避：1/2/5/10 分钟，之后每 15 分钟。
var retryDelays = []time.Duration{
	time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute,
}

// retryDelay 返回连续失败 failures 趟后的等待（1-based）。
func retryDelay(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	i := failures - 1
	if i >= len(retryDelays) {
		i = len(retryDelays) - 1
	}
	return retryDelays[i]
}

// due 判断自动检查是否该跑：间隔 0 永不跑；失败后按退避；否则距上次检查超过间隔。
func due(state State, interval time.Duration, now time.Time) bool {
	if interval <= 0 {
		return false
	}
	last := state.LastCheckAt
	if last.IsZero() {
		return true
	}
	wait := interval
	if state.LastResult != nil && state.LastResult.Status == StatusFailed && state.ConsecutiveFailures > 0 {
		wait = retryDelay(state.ConsecutiveFailures)
	}
	return !now.Before(last.Add(wait))
}

func auditNote(cfg Config, res *Result) string {
	commit := shortCommit(res.Commit)
	switch res.Status {
	case StatusSynced, StatusRolledBack:
		note := fmt.Sprintf("%s@%s：新增 %d，更新 %d，删除 %d", cfg.Repo, commit, res.Added, res.Updated, res.Deleted)
		if res.Rollback != "" {
			note = fmt.Sprintf("%s@%s（回退）：新增 %d，更新 %d，删除 %d", cfg.Repo, commit, res.Added, res.Updated, res.Deleted)
		}
		if res.Note != "" {
			note += "；" + res.Note
		}
		return note
	case StatusUnchanged:
		return fmt.Sprintf("%s@%s：无变化", cfg.Repo, commit)
	case StatusCanceled:
		return fmt.Sprintf("%s：同步已取消", cfg.Repo)
	default:
		return fmt.Sprintf("%s：同步失败：%s", cfg.Repo, res.Error)
	}
}

func shortCommit(commit string) string {
	if len(commit) > 8 {
		return commit[:8]
	}
	return commit
}

func joinMessage(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "；" + b
	}
}
