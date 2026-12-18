# AGENTS.md

## 这个仓是什么

4z 生态的狩猎内核：指纹匹配、POC 选择、漏洞情报（NVD/KEV/GHSA/EPSS/PoC）、
知识检索、模板仓同步、GitHub 检索与敏感信息监控。**只放代码**，数据在
4zrecon-template 仓。

## 硬规则

- **纯库 + CLI，零宿主依赖。** 不 import 4zreco/4zrcin/4zops/4zreark；
  宿主数据通过接口注入（`intel.DB`、`brief.Intel/KBSearch/SkillIndex`）。
  唯一三方依赖 `gopkg.in/yaml.v3`。
- **绑定契约三处同笔。** 指纹↔POC 的字段/权重/模式改动必须同步更新
  `poc/select.go`、本仓 `docs/bindings.md`、模板仓 `docs/bindings.md`。
- **校验守门不可绕过。** `source` 换入前必须跑注入的 validate；`template.Validate`
  的 error 语义改动要同步模板仓 `docs/validation.md`。
- **主动探测只组计划不执行。** `probe` / `scan` 类能力只返回命令/描述，
  执行永远在宿主 Bash（审批/录制链照常生效）。
- **凭据不落盘不回显。** GitHub token 只进 HTTP Header；CLI 默认读
  `GITHUB_TOKEN`；state.json 不含 token。
- **搬代码注明来源与许可。** 自 4zreco/4zrcin/4zops/4zreark 移植的代码在
  包注释与 NOTICE 里写来源；本仓随生态以 AGPL-3.0 发布。
- **测试先行。** 每个对外行为配测试（source 用 httptest 假 GitHub；
  不写短 sleep 等定时器的测试，同步等待用 `Manager.Wait`）。

## 包地图与来源

| 包 | 内容 | 来源 |
| --- | --- | --- |
| `finger` | regexps + DSL 指纹加载/匹配/版本捕获 | 语义对齐 4zrcin fingers 引擎与 4zreark 解析器 |
| `poc` | 模板解析、三层绑定索引、选择排序 | 新写 |
| `kb` | 知识条目加载/检索 | 新写 |
| `intel` | NVD/KEV/GHSA/EPSS/PoC 同步+检索+资产联动+nuclei 树 | 自 4zreco/vulnintel 整体抽出 |
| `ghintel` | GitHub Search/文件读取/敏感信息监控/令牌池/隔离区 | 自 4zops/github（=4zreco/ghintel）整包 |
| `source` | 模板仓同步状态机（Run/Sync/Cancel/Rollback/退避/审计） | 自 4zrcin rulesource 移植（整树镜像差异） |
| `brief` | 简报编排 | 新写 |
| `probe` | 主动探测计划 | 新写 |
| `template` | 模板仓校验 | 新写 |
| `cmd/4zrecon` | CLI | 新写 |

## 交付纪律

验证：`gofmt -l .` 为空、`go build ./...`、`go vet ./...`、`go test ./...` 全绿；
涉及模板仓行为时另跑 `go run ./cmd/4zrecon validate <模板仓检出>`。

文档只写当前实现；删除的能力不留描述。
