package ghintel

import (
	"strings"
	"testing"
)

func TestBuiltinRulesCompile(t *testing.T) {
	rules := BuiltinRules()
	if len(rules) == 0 {
		t.Fatal("no builtin rules")
	}
	seen := map[string]bool{}
	for _, rule := range rules {
		if rule.ID == "" || rule.Name == "" || rule.Pattern == "" {
			t.Fatalf("incomplete rule: %+v", rule)
		}
		if rule.Category != CategoryCredential && rule.Category != CategoryAsset && rule.Category != CategoryKeyword {
			t.Fatalf("rule %s has category %q", rule.ID, rule.Category)
		}
		if seen[rule.ID] {
			t.Fatalf("duplicate rule id %q", rule.ID)
		}
		seen[rule.ID] = true
		compilePattern(rule.Pattern)
	}
}

// Every rule family needs one positive that fires its rule and one negative
// that stays quiet.
func TestRuleFamilies(t *testing.T) {
	groups := []struct {
		family   string
		ruleID   string
		positive string
		negative string
	}{
		{"云主机", "aws-access-key-id", "AKIAIOSFODNN7EXAMPLE", "AKIA1234"},
		{"云主机", "gcp-service-account", `{"type": "service_account"}`, `"type": "authorized_user"`},
		{"云主机", "aliyun-access-key", "LTAI5tAbCdEfGhIjKlMn", "LTAIshort"},
		{"云主机", "tencent-secret-id", "AKID" + strings.Repeat("g", 32), "AKID123"},
		{"云主机", "digitalocean-token", "dop_v1_" + strings.Repeat("a", 64), "dop_v1_short"},
		{"LLM", "openai-key", "sk-" + strings.Repeat("b", 35), "sk-abc"},
		{"LLM", "anthropic-key", "sk-ant-api03-" + strings.Repeat("a", 24), "sk-ant-abc"},
		{"LLM", "google-api-key", "AIza" + strings.Repeat("b", 35), "AIzaShort"},
		{"LLM", "huggingface-token", "hf_" + strings.Repeat("c", 24), "hf_short"},
		{"LLM", "replicate-token", "r8_" + strings.Repeat("d", 24), "r8_short"},
		{"代码托管", "github-token", "ghp_" + strings.Repeat("e", 36), "ghp_short"},
		{"代码托管", "gitlab-pat", "glpat-" + strings.Repeat("f", 20), "glpat-short"},
		{"其他", "slack-token", "xoxb-1234567890-abcdef", "xoxb-1"},
		{"其他", "stripe-key", "sk_live_" + strings.Repeat("g", 24), "sk_test_" + strings.Repeat("g", 24)},
		{"其他", "sendgrid-key", "SG." + strings.Repeat("h", 20) + "." + strings.Repeat("i", 20), "SG.short"},
		{"其他", "twilio-key", "SK" + strings.Repeat("1", 32), "SK123"},
		{"其他", "pem-private-key", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----"},
		{"其他", "jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "eyJhbGciOi.abc.def"},
		{"其他", "mysql-dsn", "mysql://root:pass@db:3306/app", "mysql://db:3306/app"},
		{"其他", "postgres-dsn", "postgres://root:pass@db:5432/app", "postgres://db/app"},
		{"其他", "internal-ip", "10.1.2.3", "11.1.2.3"},
		{"其他", "email", "alice@example.com", "not-an-email"},
	}
	for _, tc := range groups {
		t.Run(tc.family+"/"+tc.ruleID, func(t *testing.T) {
			if !firesRule(tc.positive, tc.ruleID) {
				secrets := Detect(BuiltinRules(), tc.positive)
				t.Fatalf("%q did not fire %s; got %+v", tc.positive, tc.ruleID, secrets)
			}
			if firesRule(tc.negative, tc.ruleID) {
				t.Fatalf("%q fired %s but should not", tc.negative, tc.ruleID)
			}
		})
	}
}

func firesRule(text, ruleID string) bool {
	for _, secret := range Detect(BuiltinRules(), text) {
		if secret.RuleID == ruleID {
			return true
		}
	}
	return false
}

// samples exercises every builtin rule; a new rule without a sample fails the
// test instead of shipping silently.
var ruleSamples = map[string]string{
	"aws-access-key-id":        "AKIAIOSFODNN7EXAMPLE",
	"aws-secret-access-key":    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"aws-session-token":        "aws_session_token = " + strings.Repeat("q", 40),
	"aws-presigned-url":        "X-Amz-Signature=" + strings.Repeat("m", 40),
	"gcp-service-account":      `{"type": "service_account"}`,
	"gcp-oauth-client-secret":  "GOCSPX-" + strings.Repeat("a", 28),
	"azure-storage-key":        "AccountKey=abcdefghijklmnopqrstuvwxyz0123456789ABCD==",
	"azure-connection-string":  "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=x",
	"azure-client-secret":      "azure_client_secret = abcdefghijklmnopqrstuvwxyz012345",
	"aliyun-access-key":        "LTAI5tAbCdEfGhIjKlMn",
	"aliyun-access-key-secret": "aliyun_access_key_secret = abcdefghijklmnopqrstuvwxyz",
	"tencent-secret-id":        "AKID" + strings.Repeat("g", 32),
	"tencent-secret-key":       "tencent_secret_key = abcdefghijklmnopqrstuvwxyz012345",
	"huawei-ak-sk":             "huawei_ak = ABCDEFGHIJKLMNOP",
	"digitalocean-token":       "dop_v1_" + strings.Repeat("a", 64),
	"linode-token":             "linode_token = " + strings.Repeat("b", 40),
	"vultr-api-key":            "vultr_api_key = " + strings.Repeat("c", 32),
	"heroku-api-key":           "heroku_api_key = " + strings.Repeat("d", 32),
	"ibm-cloud-api-key":        "ibm_cloud_api_key = " + strings.Repeat("e", 32),
	"baidu-cloud-key":          "baidu_cloud_api_key = " + strings.Repeat("f", 24),
	"cloudflare-token":         "cloudflare_token = " + strings.Repeat("A", 40),
	"databricks-token":         "dapi" + strings.Repeat("0", 32),
	"square-access-token":      "sq0atp-" + strings.Repeat("g", 24),
	"anthropic-key":            "sk-ant-api03-" + strings.Repeat("a", 24),
	"openai-key":               "sk-" + strings.Repeat("b", 35),
	"google-api-key":           "AIza" + strings.Repeat("b", 35),
	"azure-openai-key":         "azure_openai_key = abcdefghijklmnopqrstuvwxyz012345",
	"deepseek-key":             "deepseek_api_key = sk-" + strings.Repeat("c", 35),
	"moonshot-key":             "moonshot_api_key = sk-" + strings.Repeat("d", 35),
	"zhipu-key":                "zhipu_api_key = abcdefghijklmnopqrstuvwxyz.12345678",
	"dashscope-key":            "dashscope_api_key = sk-" + strings.Repeat("e", 32),
	"openrouter-key":           "sk-or-v1-" + strings.Repeat("c", 40),
	"huggingface-token":        "hf_" + strings.Repeat("d", 24),
	"replicate-token":          "r8_" + strings.Repeat("e", 24),
	"mistral-key":              "mistral_api_key = abcdefghijklmnopqrstuvwxyz012345",
	"cohere-key":               "cohere_api_key = " + strings.Repeat("f", 40),
	"groq-key":                 "gsk_" + strings.Repeat("h", 24),
	"perplexity-key":           "pplx-" + strings.Repeat("i", 24),
	"together-key":             "together_api_key = " + strings.Repeat("j", 32),
	"fireworks-key":            "fw-" + strings.Repeat("k", 24),
	"ai21-key":                 "ai21_api_key = " + strings.Repeat("l", 32),
	"baichuan-key":             "baichuan_api_key = " + strings.Repeat("m", 32),
	"minimax-key":              "minimax_api_key = " + strings.Repeat("n", 32),
	"spark-key":                "spark_api_key = " + strings.Repeat("o", 32),
	"pinecone-key":             "pcsk_" + strings.Repeat("p", 24),
	"tavily-key":               "tvly-" + strings.Repeat("q", 24),
	"serper-key":               "serper_api_key = " + strings.Repeat("r", 32),
	"voyage-key":               "voyage_api_key = " + strings.Repeat("s", 32),
	"langsmith-key":            "langsmith_api_key = " + strings.Repeat("t", 32),
	"github-token":             "ghp_" + strings.Repeat("g", 36),
	"github-pat":               "github_pat_" + strings.Repeat("h", 30),
	"github-refresh-token":     "ghr_" + strings.Repeat("u", 30),
	"gitlab-pat":               "glpat-" + strings.Repeat("i", 20),
	"gitlab-runner-token":      "glrt-" + strings.Repeat("v", 24),
	"bitbucket-token":          "bitbucket_access_token = " + strings.Repeat("w", 32),
	"npm-token":                "npm_" + strings.Repeat("x", 36),
	"pypi-token":               "pypi-AgEIcHlwaS5vcmc" + strings.Repeat("y", 40),
	"dockerhub-token":          "dckr_pat_" + strings.Repeat("z", 24),
	"terraform-token":          "atlasv1." + strings.Repeat("k", 40),
	"datadog-key":              "datadog_api_key = " + strings.Repeat("1", 32),
	"grafana-token":            "glsa_" + strings.Repeat("2", 24),
	"sentry-token":             "sntrys_" + strings.Repeat("3", 24),
	"vercel-token":             "vercel_api_token = " + strings.Repeat("4", 24),
	"netlify-token":            "netlify_api_token = " + strings.Repeat("5", 24),
	"circleci-token":           "circleci_api_token = " + strings.Repeat("6", 24),
	"jenkins-token":            "jenkins_api_token = " + strings.Repeat("7", 24),
	"slack-token":              "xoxb-1234567890-abcdef",
	"slack-webhook":            "https://hooks.slack.com/services/T000/B000/XXXX",
	"discord-webhook":          "https://discord.com/api/webhooks/123456789012345678/abcdefghij",
	"stripe-key":               "sk_live_" + strings.Repeat("j", 24),
	"sendgrid-key":             "SG." + strings.Repeat("k", 20) + "." + strings.Repeat("l", 20),
	"twilio-key":               "SK" + strings.Repeat("1", 32),
	"authorization-bearer":     "Authorization: Bearer " + strings.Repeat("a", 32),
	"authorization-basic":      "Authorization: Basic YWxpY2U6c2VjcmV0MTIzNDU2",
	"pem-private-key":          "-----BEGIN RSA PRIVATE KEY-----",
	"jwt":                      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
	"ssh-dsn":                  "ssh://root:pass@host:22",
	"mysql-dsn":                "mysql://root:pass@db:3306/app",
	"postgres-dsn":             "postgres://root:pass@db:5432/app",
	"mongodb-dsn":              "mongodb://root:pass@db:27017/app",
	"redis-dsn":                "redis://:pass@host:6379/0",
	"amqp-dsn":                 "amqp://guest:guest@host:5672/",
	"sqlserver-dsn":            "sqlserver://sa:pass@host:1433",
	"oracle-dsn":               "oracle://scott:tiger@host:1521",
	"clickhouse-dsn":           "clickhouse://default:pass@host:9000",
	"elasticsearch-dsn":        "elasticsearch://elastic:pass@host:9200",
	"ftp-dsn":                  "ftp://user:pass@host:21",
	"basic-auth-url":           "https://user:pass@example.com/path",
	"generic-secret":           `password = "Xk9mQ2vLp7Rw4Tz8Nc3B"`,
	"internal-ip":              "192.168.1.10",
	"email":                    "alice@example.com",
}

func TestEveryBuiltinRuleFires(t *testing.T) {
	for _, rule := range BuiltinRules() {
		sample, ok := ruleSamples[rule.ID]
		if !ok {
			t.Fatalf("rule %s has no positive sample", rule.ID)
		}
		if !firesRule(sample, rule.ID) {
			t.Fatalf("%q did not fire %s", sample, rule.ID)
		}
	}
	for id := range ruleSamples {
		found := false
		for _, rule := range BuiltinRules() {
			if rule.ID == id {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("sample for unknown rule %s", id)
		}
	}
}

func TestDetectReportsLineContextAndDeduplicates(t *testing.T) {
	text := "intro\napi key sk-ant-api03-abcdefghijklmnopqrstuvwxyz\noutro"
	secrets := Detect(BuiltinRules(), text)
	var anthropic []Secret
	for _, secret := range secrets {
		if secret.RuleID == "anthropic-key" {
			anthropic = append(anthropic, secret)
		}
	}
	if len(anthropic) != 1 {
		t.Fatalf("anthropic hits = %+v", secrets)
	}
	if anthropic[0].Line != 2 {
		t.Fatalf("line = %d", anthropic[0].Line)
	}
	if anthropic[0].Category != CategoryCredential || anthropic[0].Severity == "" {
		t.Fatalf("secret = %+v", anthropic[0])
	}
	if !strings.Contains(anthropic[0].Context, "sk-ant-") {
		t.Fatalf("context = %q", anthropic[0].Context)
	}
	// The openai rule matches the same span; it must be reported once.
	openai := 0
	for _, secret := range secrets {
		if secret.RuleID == "openai-key" {
			openai++
		}
	}
	if openai != 0 {
		t.Fatalf("the same span was reported twice: %+v", secrets)
	}
}

func TestDetectEntropyGate(t *testing.T) {
	if firesRule("password = 12345678", "generic-secret") {
		t.Fatal("low-entropy value passed the generic rule")
	}
	if !firesRule(`password = "Xk9mQ2vLp7Rw4Tz8Nc3B"`, "generic-secret") {
		t.Fatal("high-entropy value did not pass the generic rule")
	}
}

func TestDetectCapsTheNumberOfHits(t *testing.T) {
	line := "AKIAIOSFODNN7EXAMPLE"
	text := strings.Repeat(line+"\n", 300)
	if got := len(Detect(BuiltinRules(), text)); got != maxSecretsPerText {
		t.Fatalf("hits = %d, want %d", got, maxSecretsPerText)
	}
}
