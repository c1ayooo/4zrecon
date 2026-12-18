// 4zrecon 命令行：模板仓校验/同步、指纹匹配、POC 选择、狩猎简报，
// 以及 GitHub 检索与敏感信息监控的手动入口（前端/Agent 的宿主接线的同一套库）。
//
//	4zrecon validate <template-dir>            校验模板仓（CI/同步守门）
//	4zrecon sync    --root <store> --repo ...  同步模板仓（可回退/取消）
//	4zrecon status  --root <store>             同步状态
//	4zrecon fingerprint --data <tree> ...      被动指纹匹配
//	4zrecon pocs    --data <tree> ...          指纹/组件 → POC 选择
//	4zrecon brief   --data <tree> ...          指纹 + CVE + POC + 知识一次出
//	4zrecon ghsearch --query ... --kind code   GitHub 检索（手工）
//	4zrecon ghmonitor --queries f.yaml --state s.json   敏感信息监控一趟
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/c1ayooo/4zrecon/brief"
	"github.com/c1ayooo/4zrecon/finger"
	"github.com/c1ayooo/4zrecon/ghintel"
	"github.com/c1ayooo/4zrecon/poc"
	"github.com/c1ayooo/4zrecon/source"
	"github.com/c1ayooo/4zrecon/template"
	"gopkg.in/yaml.v3"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "validate":
		err = cmdValidate(os.Args[2:])
	case "sync":
		err = cmdSync(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "fingerprint":
		err = cmdFingerprint(os.Args[2:])
	case "pocs":
		err = cmdPOCs(os.Args[2:])
	case "brief":
		err = cmdBrief(os.Args[2:])
	case "ghsearch":
		err = cmdGHSearch(os.Args[2:])
	case "ghmonitor":
		err = cmdGHMonitor(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `4zrecon — 指纹 / POC / 情报 / GitHub 检索与敏感信息监控

用法:
  4zrecon validate <template-dir>
  4zrecon sync --root <store-root> --repo owner/repo [--ref main] [--token T] [--proxy P]
               [--interval 360m] [--force] [--rollback] [--json]
  4zrecon status --root <store-root>
  4zrecon fingerprint --data <tree-dir> [--file obs.json | --url U --header H --body B
                      --server S --title T --banner B --icon-md5 M --icon-hash H
                      --status N --host H --port N]
  4zrecon pocs  --data <tree-dir> [--finger N --version V --product P --vendor V2
                --cve CVE-ID --mode detect|exploit|all --limit N]
  4zrecon brief --data <tree-dir> [同 fingerprint 输入] [--mode M --limit N]
  4zrecon ghsearch --query "syntax" [--kind code|repositories|commits|issues|users]
                   [--limit N] [--token T] [--proxy P]
  4zrecon ghmonitor --queries queries.yaml --state state.json [--token T] [--proxy P]
`)
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "输出 JSON")
	_ = fs.Bool("bindings", true, "输出绑定覆盖报告（默认开启）")
	// 允许 flag 出现在位置参数之后（validate <dir> --json）。
	var flagArgs, posArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			posArgs = append(posArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("用法: 4zrecon validate <template-dir>")
	}
	rep, err := template.Validate(posArgs[0], template.Options{Bindings: true})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(rep)
	}
	fmt.Println(rep.Summary())
	for _, w := range rep.Warnings {
		fmt.Println("warning:", w)
	}
	if rep.WarningTotal > len(rep.Warnings) {
		fmt.Printf("warning: …另有 %d 条未展开\n", rep.WarningTotal-len(rep.Warnings))
	}
	for _, e := range rep.Errors {
		fmt.Println("error:", e)
	}
	if rep.Blocking() {
		return fmt.Errorf("校验未通过（%d 个 error）", len(rep.Errors))
	}
	return nil
}

func cmdSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	root := fs.String("root", "", "同步存储根目录（tree/ 与 state.json 所在）")
	repo := fs.String("repo", "", "模板仓 owner/repo")
	ref := fs.String("ref", "", "分支/tag/SHA（空=默认分支）")
	token := fs.String("token", source.EnvToken(), "GitHub token（默认读 GHP_TOKEN/GH_TOKEN/GITHUB_TOKEN）")
	proxy := fs.String("proxy", "", "出网代理")
	force := fs.Bool("force", false, "head 相同也强制重拉")
	rollback := fs.Bool("rollback", false, "回退到上一次成功的 commit")
	interval := fs.Duration("interval", 0, "自动检查间隔（如 360m；0=仅手动）")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *root == "" || *repo == "" {
		return fmt.Errorf("--root 与 --repo 必填")
	}
	mgr, err := source.New(context.Background(), *root, validateTree, nil)
	if err != nil {
		return err
	}
	cfg := source.Config{Repo: *repo, Ref: *ref, Token: *token, Proxy: *proxy, Interval: *interval, Force: *force}
	var res *source.Result
	if *rollback {
		st := mgr.Status()
		if st.State.PreviousCommit == "" {
			return fmt.Errorf("没有可回退的提交：先成功同步两次")
		}
		res, err = mgr.SyncWait(cfg, st.State.PreviousCommit)
	} else {
		res, err = mgr.SyncWait(cfg, "")
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Printf("%s @%s files=%d revision=%s added=%d updated=%d deleted=%d %s\n",
		res.Status, shortSHA(res.Commit), res.Files, res.Revision, res.Added, res.Updated, res.Deleted, res.Note)
	if res.Error != "" {
		return fmt.Errorf("%s", res.Error)
	}
	return nil
}

func validateTree(dir string) error {
	rep, err := template.Validate(dir, template.Options{Bindings: true})
	if err != nil {
		return err
	}
	fmt.Println("validate:", rep.Summary())
	if rep.Blocking() {
		return fmt.Errorf("%d 个 error", len(rep.Errors))
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	root := fs.String("root", "", "同步存储根目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *root == "" {
		return fmt.Errorf("--root 必填")
	}
	mgr, err := source.New(context.Background(), *root, nil, nil)
	if err != nil {
		return err
	}
	st := mgr.Status()
	if st.StateError != "" {
		fmt.Println("state_error:", st.StateError)
	}
	s := st.State
	fmt.Printf("running=%v phase=%q repo=%s ref=%s commit=%s head=%s prev=%s synced=%s files=%d failures=%d\n",
		st.Running, st.Phase, s.Repo, s.Ref, shortSHA(s.Commit), shortSHA(s.Head), shortSHA(s.PreviousCommit),
		humanTime(s.SyncedAt), len(s.Files), s.ConsecutiveFailures)
	if s.LastResult != nil {
		fmt.Printf("last: %s @%s %s\n", s.LastResult.Status, shortSHA(s.LastResult.Commit), s.LastResult.Error)
	}
	return nil
}

func humanTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}

func shortSHA(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// obsFlags 汇集 fingerprint/brief 共用的观测输入。
type obsFlags struct {
	file                                    string
	url, header, body, server, title        string
	banner, iconMD5, iconHash, cert, cookie string
	status, port                            int
}

func addObsFlags(fs *flag.FlagSet, o *obsFlags) {
	fs.StringVar(&o.file, "file", "", "观测 JSON 文件（finger.Observation）")
	fs.StringVar(&o.url, "url", "", "")
	fs.StringVar(&o.header, "header", "", "响应头全文（\\r\\n 分隔）")
	fs.StringVar(&o.body, "body", "", "响应体片段")
	fs.StringVar(&o.server, "server", "", "Server 头")
	fs.StringVar(&o.title, "title", "", "页面标题")
	fs.StringVar(&o.banner, "banner", "", "TCP banner / 状态行+头")
	fs.StringVar(&o.iconMD5, "icon-md5", "", "favicon md5 hex")
	fs.StringVar(&o.iconHash, "icon-hash", "", "favicon mmh3（带符号十进制）")
	fs.StringVar(&o.cert, "cert", "", "证书文本")
	fs.StringVar(&o.cookie, "cookie", "", "Set-Cookie 拼接")
	fs.IntVar(&o.status, "status", 0, "HTTP 状态码")
	fs.IntVar(&o.port, "port", 0, "端口")
}

func (o *obsFlags) observation() (*finger.Observation, error) {
	if o.file != "" {
		data, err := os.ReadFile(o.file)
		if err != nil {
			return nil, err
		}
		var obs finger.Observation
		if err := json.Unmarshal(data, &obs); err != nil {
			return nil, fmt.Errorf("观测文件解析失败: %w", err)
		}
		return &obs, nil
	}
	obs := &finger.Observation{
		URL: o.url, HeaderText: o.header, Body: o.body, Server: o.server,
		Title: o.title, Banner: o.banner, IconMD5: o.iconMD5, IconHash: o.iconHash,
		Cert: o.cert, Cookie: o.cookie, Status: o.status, Port: o.port,
	}
	if obs.Banner == "" && obs.HeaderText != "" && obs.Status != 0 {
		obs.Banner = fmt.Sprintf("%d OK\r\n%s", obs.Status, obs.HeaderText)
	}
	return obs, nil
}

func loadEngine(dataDir string) (*brief.Engine, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("--data 必填（模板树目录，含 fingers/ pocs/）")
	}
	return brief.Load(dataDir)
}

func cmdFingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	data := fs.String("data", "", "模板树目录")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	var o obsFlags
	addObsFlags(fs, &o)
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng, err := loadEngine(*data)
	if err != nil {
		return err
	}
	obs, err := o.observation()
	if err != nil {
		return err
	}
	matches := eng.Fingerprint(obs)
	if *jsonOut {
		return printJSON(matches)
	}
	for _, m := range matches {
		line := fmt.Sprintf("%-40s", m.Name)
		if m.Version != "" {
			line += " v" + m.Version
		}
		if m.Focus {
			line += " [focus]"
		}
		if m.Vuln != "" {
			line += " vuln=" + m.Vuln
		}
		fmt.Println(strings.TrimRight(line, " "))
	}
	fmt.Printf("命中 %d 条\n", len(matches))
	return nil
}

func cmdPOCs(args []string) error {
	fs := flag.NewFlagSet("pocs", flag.ContinueOnError)
	data := fs.String("data", "", "模板树目录")
	fingerName := fs.String("finger", "", "指纹名")
	version := fs.String("version", "", "组件版本")
	product := fs.String("product", "", "产品名")
	vendor := fs.String("vendor", "", "厂商名")
	cve := fs.String("cve", "", "CVE 编号")
	mode := fs.String("mode", "detect", "detect|exploit|all")
	limit := fs.Int("limit", 20, "上限")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng, err := loadEngine(*data)
	if err != nil {
		return err
	}
	q := poc.Query{Mode: *mode, Limit: *limit}
	if *fingerName != "" {
		q.Fingers = append(q.Fingers, poc.FingerHit{Name: *fingerName, Version: *version})
	}
	if *product != "" {
		q.Products = append(q.Products, poc.ProductHit{Vendor: *vendor, Product: *product, Version: *version})
	}
	if *cve != "" {
		q.CVEIDs = strings.Split(*cve, ",")
	}
	sel, err := eng.SelectPOCs(q)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(sel)
	}
	for _, s := range sel {
		t := s.Template
		fmt.Printf("%-8s %-7s %-32s %-40s %s\n", s.Confidence, t.Severity, t.ID, strings.Join(t.Fingers, ","), t.Path)
	}
	fmt.Printf("候选 %d 条（mode=%s）\n", len(sel), *mode)
	return nil
}

func cmdBrief(args []string) error {
	fs := flag.NewFlagSet("brief", flag.ContinueOnError)
	data := fs.String("data", "", "模板树目录")
	mode := fs.String("mode", "detect", "detect|exploit|all")
	limit := fs.Int("limit", 10, "POC 上限")
	fingerName := fs.String("finger", "", "直接指定指纹（跳过匹配）")
	product := fs.String("product", "", "直接指定产品")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	var o obsFlags
	addObsFlags(fs, &o)
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng, err := loadEngine(*data)
	if err != nil {
		return err
	}
	obs, err := o.observation()
	if err != nil {
		return err
	}
	in := brief.Input{Observation: obs, Mode: *mode, Limit: *limit}
	if *fingerName != "" {
		in.Fingers = append(in.Fingers, poc.FingerHit{Name: *fingerName})
	}
	if *product != "" {
		in.Products = append(in.Products, poc.ProductHit{Product: *product})
	}
	res, err := eng.Brief(context.Background(), in)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Printf("指纹命中 %d · 相关 CVE %d · POC 候选 %d · 知识 %d\n",
		len(res.FingerHits), len(res.Vulns), len(res.POCs), len(res.KB))
	for _, v := range res.Vulns {
		line := fmt.Sprintf("%s %-8s", v.CVEID, v.Severity)
		if v.KEV {
			line += " KEV"
		}
		if v.EPSS != nil {
			line += fmt.Sprintf(" epss=%.3f", *v.EPSS)
		}
		fmt.Println("CVE ", line, v.Title)
	}
	for _, s := range res.POCs {
		fmt.Printf("POC  %-8s %-7s %-32s %s\n", s.Confidence, s.Template.Severity, s.Template.ID, s.Template.Path)
	}
	for _, h := range res.KB {
		fmt.Println("KB  ", h.Entry.ID, h.Entry.Title)
	}
	for _, n := range res.Notes {
		fmt.Println("note:", n)
	}
	return nil
}

func ghClient(token, proxy string) (*ghintel.Client, error) {
	return ghintel.New(ghintel.Config{Token: token, Proxy: proxy})
}

func cmdGHSearch(args []string) error {
	fs := flag.NewFlagSet("ghsearch", flag.ContinueOnError)
	query := fs.String("query", "", "GitHub 检索语法")
	kind := fs.String("kind", "code", "code|repositories|commits|issues|users")
	limit := fs.Int("limit", 20, "条数上限")
	token := fs.String("token", source.EnvToken(), "GitHub token")
	proxy := fs.String("proxy", "", "出网代理")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *query == "" {
		return fmt.Errorf("--query 必填")
	}
	client, err := ghClient(*token, *proxy)
	if err != nil {
		return err
	}
	hits, err := client.Search(context.Background(), ghintel.Query{
		ID: "cli", Syntax: *query, Kind: ghintel.Kind(*kind), Limit: *limit,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(hits)
	}
	for _, h := range hits {
		fmt.Printf("%-45s %-30s %s\n", h.Repo, trunc(h.Path, 30), h.URL)
	}
	fmt.Printf("命中 %d 条\n", len(hits))
	return nil
}

// ghQueriesFile 是 ghmonitor 的规则文件格式：ghintel.Query 的列表。
type ghQueriesFile struct {
	Queries []ghintel.Query `json:"queries" yaml:"queries"`
}

func cmdGHMonitor(args []string) error {
	fs := flag.NewFlagSet("ghmonitor", flag.ContinueOnError)
	queriesFile := fs.String("queries", "", "监控查询 YAML/JSON（{queries:[{id,name,syntax,kind,limit}]}）")
	stateFile := fs.String("state", "", "监控状态文件（首趟为基线）")
	token := fs.String("token", source.EnvToken(), "GitHub token")
	proxy := fs.String("proxy", "", "出网代理")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *queriesFile == "" || *stateFile == "" {
		return fmt.Errorf("--queries 与 --state 必填")
	}
	data, err := os.ReadFile(*queriesFile)
	if err != nil {
		return err
	}
	var qf ghQueriesFile
	if err := json.Unmarshal(data, &qf); err != nil {
		if err := yaml.Unmarshal(data, &qf); err != nil {
			return fmt.Errorf("查询文件解析失败（JSON/YAML 均失败）: %v", err)
		}
	}
	state, err := ghintel.LoadState(*stateFile)
	if err != nil {
		state = &ghintel.State{}
	}
	client, err := ghClient(*token, *proxy)
	if err != nil {
		return err
	}
	monitor := &ghintel.Monitor{Client: client, Rules: ghintel.BuiltinRules(), State: state}
	ctx := context.Background()
	var allNew []ghintel.Finding
	for _, q := range qf.Queries {
		res, err := monitor.Run(ctx, q)
		if err != nil {
			fmt.Fprintf(os.Stderr, "query %s: %v\n", q.ID, err)
			continue
		}
		allNew = append(allNew, res.New...)
		fmt.Printf("query %s: checked=%d baseline=%d new=%d\n", q.ID, res.Checked, res.Baseline, len(res.New))
	}
	if err := state.Save(*stateFile); err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(allNew)
	}
	for _, f := range allNew {
		fmt.Printf("[%s] %s %s %s %s\n", f.Category, f.Severity, f.Repo, f.Path, f.URL)
	}
	fmt.Printf("新发现 %d 条（状态已写入 %s）\n", len(allNew), *stateFile)
	return nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
