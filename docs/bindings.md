# 指纹 ↔ POC 绑定契约（运行时侧）

> 本文件与模板仓 `docs/bindings.md` 是**同一契约的两面**：模板仓声明数据，
> 本仓实现索引与选择。改任一侧必须同步另一侧。

## 数据来源（模板仓）

1. POC 的 `finger:` 显式绑定（最高优先）
2. `aliases/cpe.yaml`：指纹名 ↔ 别名 ↔ CPE vendor/product（POC 自动绑定）
3. POC 自带 `info.classification.cpe` / `info.metadata.vendor|product`
4. CVE 反向：`cve → POC`（`vulnintel` 查出的 CVE 落到模板索引）

## 本仓实现

| 层 | 包/文件 | 说明 |
| --- | --- | --- |
| 指纹命中 | `finger`（Set.Match） | regexps 条目 OR/字段 AND/同字段 OR；DSL 表达式；捕获组提版本 |
| 别名/CPE 索引 | `finger.AliasIndex` + `poc.Index.AddAliases` | alias→指纹名→模板、vendor/product→模板 |
| 选择与排序 | `poc.Index.Select` | 候选 = 显式 finger ∪ 别名 ∪ CPE ∪ CVE；同模板多路命中取最高分路 |
| 简报编排 | `brief.Engine.Brief` | 指纹 → 组件（别名 CPE 展开）→ intel 检索 → 排序元数据 → POC/知识/skill |

## 排序权重（poc/select.go）

- 基础分：显式 finger 100 / CPE 绑定 70 / CVE 命中 50
- 情报加权：`version_in_range=true` +80、false −80、KEV +50、EPSS×30、CVSS×5、`verified` +10
- **mode=detect**：利用型（tags 含 intrusive/exploit）剥离全部情报加分并压
  −100——快速验证永远先给低风险识别模板；非利用型保留全部加分
- **mode=exploit**：利用型 +20、非利用型 −40（情报加分照常）
- 置信度：finger 命中且版本区间非 false → high；cpe → medium；其余 low
- 上限：总条数 `Limit`（默认 20）；每个显式指纹 `PerFinger`（默认 20）

## 校验守门（template.Validate）

同步器原子换入前与 CI 都跑 `4zrecon validate`：

- error（阻断）：结构非法、正则/表达式编译失败按单条 warning 跳过（不阻断）、
  POC id 重复、指纹库/POC 库为空
- warning（报告）：POC `finger` 未解析、指纹无绑定 POC、POC 无任何绑定、
  指纹重名（运行时合并）、悬空别名

## 变更流程

改绑定语义（字段/权重/模式）→ 本仓实现 + 本文件 + 模板仓 `docs/bindings.md`
三处同笔更新，`go test ./...` 与 `4zrecon validate <模板仓>` 全绿才算完成。
