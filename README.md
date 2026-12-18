# 4zrecon

4z 生态的「指纹 → POC → 情报 → 知识」狩猎内核 + GitHub 检索/敏感信息监控引擎。
**只放代码**；规则、POC 模板、知识条目在数据仓
[4zrecon-template](https://github.com/c1ayooo/4zrecon-template)。

```text
4zrecon-template（数据：fingers/ pocs/ entries/ aliases/）
        │  source：GitHub tarball 按 commit 同步（私有仓 token、原子换入、退避、回退）
        ▼
4zrecon（本仓）
  finger   指纹匹配（regexps + dddd/seed DSL，版本捕获）
  poc      POC 索引与选择（finger 显式绑定 > CPE 自动绑定 > CVE 兜底）
  kb       知识条目加载与检索
  intel    漏洞情报（NVD/KEV/GHSA/EPSS/PoC 同步 + 检索 + 资产联动 + nuclei 模板树）
  brief    一次调用出「狩猎简报」（指纹 + CVE + POC + 知识 + skills）
  ghintel  GitHub 检索（code/repos/commits/issues/users）+ 敏感信息监控（内置规则/熵/隔离区/令牌池）
  source   模板仓同步状态机
  probe    主动探测计划（只组命令，不自发请求）
        │
        ▼
宿主（4zreco：Agent 工具 fingerprint_match / select_poc / hunt_brief / gh_* + 前端；
      4zrcin 可复用 source/ghintel）
```

## 绑定契约

指纹↔POC 的绑定关系是本仓与模板仓的**共同契约**：模板仓声明数据（`finger:`
显式绑定 + `aliases/cpe.yaml` CPE 映射），本仓负责索引与运行时选择——
见 [docs/bindings.md](docs/bindings.md) 与模板仓 `docs/bindings.md`（两侧同步维护）。

快速验证语义：`mode=detect` 优先低风险识别模板（利用型剥离 KEV/EPSS/版本加分），
确认组件后切 `mode=exploit` 拿利用模板。

## CLI

```bash
go build -o 4zrecon ./cmd/4zrecon

# 模板仓校验（CI/同步守门）
./4zrecon validate /path/to/4zrecon-template

# 同步到本地存储（支持私有仓 token；自动间隔 + 失败退避 + 回退）
./4zrecon sync --root ./data/recon --repo c1ayooo/4zrecon-template --ref main \
  --token "$GITHUB_TOKEN" --interval 360m
./4zrecon status --root ./data/recon
./4zrecon sync --root ./data/recon --repo c1ayooo/4zrecon-template --rollback

# 指纹匹配 / POC 选择 / 简报
./4zrecon fingerprint --data ./data/recon/tree --header 'Server: nginx/1.24.0' --status 200
./4zrecon pocs  --data ./data/recon/tree --finger tomcat --version 7.0.79 --mode detect
./4zrecon brief --data ./data/recon/tree --finger tomcat --mode detect --limit 10 --json

# GitHub 检索（手工入口；前端/Agent 的宿主接线用同一套 ghintel 库）
./4zrecon ghsearch --query '"api_key" filename:.env' --kind code --limit 20 --token "$GITHUB_TOKEN"

# 敏感信息监控一趟（内置规则检测；首趟为基线，状态去重落盘）
./4zrecon ghmonitor --queries queries.yaml --state ./data/ghmonitor/state.json --token "$GITHUB_TOKEN"
```

`queries.yaml` 形如：

```yaml
queries:
  - id: org-keys
    name: 组织域名密钥
    syntax: '"hunt.example.com" password'
    kind: code
    limit: 50
```

## 库用法（宿主接入）

```go
eng, _ := brief.Load(treeDir)          // fingers + aliases + pocs + entries
eng.Intel = intelStore                 // *intel.Store（或宿主适配）
eng.HostKB = kbStore                   // 宿主知识库（可选）
eng.Skills = skillIndex                // CWE→skill（可选）

res, _ := eng.Brief(ctx, brief.Input{
    Observation: &finger.Observation{HeaderText: hdr, Body: body, Status: 200},
    Mode: "detect",
})
```

漏洞情报（4zreco 侧）：

```go
store := intel.New(sqlDB)              // *sql.DB / 4zreco *db.DB 均可
_ = intel.Run(ctx, store, intel.Config{...})          // NVD/KEV/GHSA/EPSS/PoC 一轮
res, _ := store.SearchVulns(ctx, "apache", "tomcat", "7.0.79", 10)
snap := store.StatusSnapshot(ctx)      // 状态页数据
```

模板同步（宿主接线，状态机同 4zrcin rulesource）：

```go
mgr, _ := source.New(ctx, dataRoot, func(dir string) error {
    rep, err := template.Validate(dir, template.Options{Bindings: true})
    if err != nil { return err }
    if rep.Blocking() { return fmt.Errorf("%d errors", len(rep.Errors)) }
    return nil
}, auditFunc)
mgr.Run(ctx, func() source.Config { return loadCfg() }) // 自动轮询（间隔/退避内置）
_ = mgr.Sync(cfg, "")        // 手动一趟（ErrRunning = 已在跑）
_ = mgr.Cancel(); st := mgr.Status(); mgr.Rollback(cfg)
```

## 漏洞情报部署

宿主启动迁移需执行 `intel/schema.sql`（幂等 DDL：vuln_cves / vuln_cpe_products /
vuln_pocs / vuln_sync_state，与 4zreco 主库同形，切换零迁移）。

## 构建与测试

```sh
go build ./...
go vet ./...
go test ./...        # intel 的存储层测试在 4zreco 侧（需 PG），本仓其余全离线
```

## 文档

- [docs/bindings.md](docs/bindings.md)：绑定契约（与模板仓同文维护）
- [AGENTS.md](AGENTS.md)：给编码 agent 的硬规则
- 模板编写规范见模板仓 `docs/`（fingers / pocs / entries / categories / aliases / validation）

许可 AGPL-3.0，来源见 [NOTICE](NOTICE)。仅供**已授权**测试使用。
