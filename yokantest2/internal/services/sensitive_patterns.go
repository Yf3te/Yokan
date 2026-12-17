package services

import (
	"regexp"
	"strings"
)

// SensitivePattern 敏感信息正则模式
type SensitivePattern struct {
	Name     string         // 模式名称
	Pattern  *regexp.Regexp // 编译后的正则
	Category string         // 类别: cloud_key, token, personal, database, endpoint, credential, cloud_storage, webhook
	Risk     string         // 风险等级: critical, high, medium, low
	Hints    []string       // 快速预过滤关键词（小写）
}

// SensitiveMatch 匹配结果
type SensitiveMatch struct {
	InfoType  string
	InfoValue string
	Context   string
	RiskLevel string
	Category  string
}

// allSensitivePatterns 所有敏感信息正则模式（全局初始化一次）
var allSensitivePatterns []*SensitivePattern

func init() {
	allSensitivePatterns = buildAllPatterns()
}

// buildAllPatterns 构建所有敏感信息正则模式
// 移植自 Packer-InfoFinder/lib/JsFinder/JsFinderModule.py
func buildAllPatterns() []*SensitivePattern {
	patterns := make([]*SensitivePattern, 0, 60)
	patterns = append(patterns, buildCloudKeyPatterns()...)
	patterns = append(patterns, buildTokenPatterns()...)
	patterns = append(patterns, buildPersonalPatterns()...)
	patterns = append(patterns, buildDatabasePatterns()...)
	patterns = append(patterns, buildEndpointPatterns()...)
	patterns = append(patterns, buildCredentialPatterns()...)
	patterns = append(patterns, buildCloudStoragePatterns()...)
	patterns = append(patterns, buildWebhookPatterns()...)
	return patterns
}

// containsAnyHint 检查内容是否包含任一预过滤关键词
func containsAnyHint(lowerContent string, hints []string) bool {
	for _, hint := range hints {
		if strings.Contains(lowerContent, hint) {
			return true
		}
	}
	return false
}

// buildCloudKeyPatterns 云服务密钥模式
func buildCloudKeyPatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "Aliyun_AccessKeyId", Category: "cloud_key", Risk: "critical",
			Pattern: regexp.MustCompile(`(?:^|[^A-Za-z0-9])LTAI[A-Za-z\d]{12,30}`),
			Hints:   []string{"ltai"}},
		{Name: "Aliyun_AccessKeySecret", Category: "cloud_key", Risk: "critical",
			Pattern: regexp.MustCompile(`(?i)(?:access[-_]?key[-_]?(?:secret|id)?|secret[-_]?(?:access)?[-_]?key)\s*[:=]\s*['"]?([0-9a-zA-Z\-_=]{20,64})['"]?`),
			Hints:   []string{"accesskey", "secretkey", "access_key", "secret_key"}},
		{Name: "Tencent_SecretId", Category: "cloud_key", Risk: "critical",
			Pattern: regexp.MustCompile(`(?:^|[^A-Za-z0-9])AKID[A-Za-z\d]{13,40}`),
			Hints:   []string{"akid"}},
		{Name: "AWS_AccessKeyId", Category: "cloud_key", Risk: "critical",
			Pattern: regexp.MustCompile(`(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}`),
			Hints:   []string{"akia", "agpa", "aida", "aroa", "aipa", "anpa", "anva", "asia", "a3t"}},
		{Name: "Google_API_Key", Category: "cloud_key", Risk: "high",
			Pattern: regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),
			Hints:   []string{"aiza"}},
		{Name: "Huawei_AccessKeyId", Category: "cloud_key", Risk: "critical",
			Pattern: regexp.MustCompile(`(?:^|[^A-Za-z0-9])[A-Z0-9]{20}(?:AK)`),
			Hints:   []string{"ak"}},
	}
}

// buildTokenPatterns Token/认证模式
func buildTokenPatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "JSON_Web_Token", Category: "token", Risk: "high",
			Pattern: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_\-+/=]{10,}`),
			Hints:   []string{"eyj"}},
		{Name: "HTTP_Bearer_Token", Category: "token", Risk: "high",
			Pattern: regexp.MustCompile(`[Bb]earer\s+[a-zA-Z0-9\-=._+/\\]{20,500}`),
			Hints:   []string{"bearer"}},
		{Name: "HTTP_Basic_Auth", Category: "token", Risk: "high",
			Pattern: regexp.MustCompile(`[Bb]asic\s+[A-Za-z0-9+/=]{20,}`),
			Hints:   []string{"basic"}},
		{Name: "Slack_Token", Category: "token", Risk: "high",
			Pattern: regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z\-]{10,48}`),
			Hints:   []string{"xoxb", "xoxp", "xoxa", "xoxr", "xoxs"}},
		{Name: "GitHub_PAT", Category: "token", Risk: "critical",
			Pattern: regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{36,255}`),
			Hints:   []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat"}},
		{Name: "GitLab_PAT", Category: "token", Risk: "critical",
			Pattern: regexp.MustCompile(`glpat-[a-zA-Z0-9\-_]{20,}`),
			Hints:   []string{"glpat-"}},
		{Name: "Private_Key", Category: "token", Risk: "critical",
			Pattern: regexp.MustCompile(`-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----`),
			Hints:   []string{"private key"}},
	}
}

// buildPersonalPatterns 个人信息模式
func buildPersonalPatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "国内手机号码", Category: "personal", Risk: "medium",
			Pattern: regexp.MustCompile(`(?:^|[^0-9a-zA-Z_])(?:(?:\+|00)?86[-\s]?)?1[3-9]\d{9}(?:[^0-9a-zA-Z_]|$)`),
			Hints:   []string{"1"}},
		{Name: "身份证号码", Category: "personal", Risk: "high",
			Pattern: regexp.MustCompile(`(?:^|[^\d])[1-6]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?:[^\d]|$)`),
			Hints:   []string{"1", "2", "3", "4", "5", "6"}},
		{Name: "Email_Address", Category: "personal", Risk: "low",
			Pattern: regexp.MustCompile(`(?i)[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.(?:com|net|org|cn|io|edu|gov|mil|co)\b`),
			Hints:   []string{"@"}},
		{Name: "Internal_IP", Category: "personal", Risk: "medium",
			Pattern: regexp.MustCompile(`(?:^|[^0-9.])(?:127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?:[^0-9.]|$)`),
			Hints:   []string{"127.0.0", "10.", "172.", "192.168"}},
	}
}

// buildDatabasePatterns 数据库连接模式
func buildDatabasePatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "JDBC_Connection", Category: "database", Risk: "critical",
			Pattern: regexp.MustCompile(`jdbc:[a-z:]+(?://|@//)[a-zA-Z0-9.\-_:;=/@?,&]+`),
			Hints:   []string{"jdbc:"}},
		{Name: "MongoDB_URI", Category: "database", Risk: "critical",
			Pattern: regexp.MustCompile(`mongodb(?:\+srv)?://[^\s"'<>]+`),
			Hints:   []string{"mongodb"}},
		{Name: "MySQL_URI", Category: "database", Risk: "critical",
			Pattern: regexp.MustCompile(`mysql://[a-zA-Z0-9._%+\-]+:[^\s:@]+@[a-zA-Z0-9.\-]+(?::\d{2,5})?`),
			Hints:   []string{"mysql://"}},
		{Name: "PostgreSQL_URI", Category: "database", Risk: "critical",
			Pattern: regexp.MustCompile(`postgres(?:ql)?://[a-zA-Z0-9._%+\-]+:[^\s:@]+@[a-zA-Z0-9.\-]+(?::\d{2,5})?`),
			Hints:   []string{"postgres"}},
		{Name: "Redis_URI", Category: "database", Risk: "high",
			Pattern: regexp.MustCompile(`redis://[^\s"'<>]+`),
			Hints:   []string{"redis://"}},
	}
}

// buildEndpointPatterns 敏感端点模式
func buildEndpointPatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "GraphQL_Endpoint", Category: "endpoint", Risk: "medium",
			Pattern: regexp.MustCompile(`(?i)(?:/graphi?ql\b|__graphiql)`),
			Hints:   []string{"graphql", "graphiql"}},
		{Name: "Swagger_UI", Category: "endpoint", Risk: "medium",
			Pattern: regexp.MustCompile(`(?i)(?:swagger-ui\.html|swagger-resources|/api-docs)`),
			Hints:   []string{"swagger", "api-docs"}},
		{Name: "Spring_Actuator", Category: "endpoint", Risk: "high",
			Pattern: regexp.MustCompile(`(?i)/actuator(?:/[a-z]+)?`),
			Hints:   []string{"actuator"}},
		{Name: "Druid_Console", Category: "endpoint", Risk: "high",
			Pattern: regexp.MustCompile(`(?i)/druid(?:/index\.html)?`),
			Hints:   []string{"druid"}},
		{Name: "Debug_Endpoint", Category: "endpoint", Risk: "high",
			Pattern: regexp.MustCompile(`(?i)(?:/debug/pprof|/debug/vars|/__debug__)`),
			Hints:   []string{"debug"}},
	}
}

// buildCredentialPatterns 凭证模式
func buildCredentialPatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "Password_Assignment", Category: "credential", Risk: "high",
			Pattern: regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"]{6,64})['"]`),
			Hints:   []string{"password", "passwd", "pwd"}},
		{Name: "Secret_Assignment", Category: "credential", Risk: "high",
			Pattern: regexp.MustCompile(`(?i)(?:secret|app_?secret|client_?secret)\s*[:=]\s*['"]([^'"]{8,128})['"]`),
			Hints:   []string{"secret"}},
		{Name: "API_Key_Assignment", Category: "credential", Risk: "high",
			Pattern: regexp.MustCompile(`(?i)(?:api[-_]?key|apikey)\s*[:=]\s*['"]([a-zA-Z0-9\-_]{16,128})['"]`),
			Hints:   []string{"api_key", "apikey", "api-key"}},
		{Name: "Token_Assignment", Category: "credential", Risk: "medium",
			Pattern: regexp.MustCompile(`(?i)(?:auth[-_]?token|access[-_]?token)\s*[:=]\s*['"]([a-zA-Z0-9\-_.]{16,256})['"]`),
			Hints:   []string{"auth_token", "access_token", "authtoken", "accesstoken"}},
	}
}

// buildCloudStoragePatterns 云存储模式
func buildCloudStoragePatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "AWS_S3_Bucket", Category: "cloud_storage", Risk: "medium",
			Pattern: regexp.MustCompile(`(?:s3://[a-zA-Z0-9.\-_]+|[a-zA-Z0-9.\-_]+\.s3\.amazonaws\.com)`),
			Hints:   []string{"s3://", "s3.amazonaws"}},
		{Name: "Aliyun_OSS_Bucket", Category: "cloud_storage", Risk: "medium",
			Pattern: regexp.MustCompile(`[a-zA-Z0-9.\-_]+\.oss(?:-[a-z]+-?\d)?\.aliyuncs\.com`),
			Hints:   []string{"aliyuncs.com", "oss"}},
		{Name: "Tencent_COS_Bucket", Category: "cloud_storage", Risk: "medium",
			Pattern: regexp.MustCompile(`[a-zA-Z0-9.\-_]+\.cos\.[a-z]+-[a-z]+\.myqcloud\.com`),
			Hints:   []string{"myqcloud.com", "cos"}},
	}
}

// buildWebhookPatterns Webhook模式
func buildWebhookPatterns() []*SensitivePattern {
	return []*SensitivePattern{
		{Name: "Slack_Webhook", Category: "webhook", Risk: "high",
			Pattern: regexp.MustCompile(`https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+`),
			Hints:   []string{"hooks.slack.com"}},
		{Name: "DingTalk_Webhook", Category: "webhook", Risk: "high",
			Pattern: regexp.MustCompile(`https://oapi\.dingtalk\.com/robot/send\?access_token=[a-zA-Z0-9]+`),
			Hints:   []string{"oapi.dingtalk.com"}},
		{Name: "Feishu_Webhook", Category: "webhook", Risk: "high",
			Pattern: regexp.MustCompile(`https://open\.feishu\.cn/open-apis/bot/v2/hook/[a-zA-Z0-9\-]+`),
			Hints:   []string{"open.feishu.cn"}},
		{Name: "WeCom_Webhook", Category: "webhook", Risk: "high",
			Pattern: regexp.MustCompile(`https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[a-zA-Z0-9\-]+`),
			Hints:   []string{"qyapi.weixin.qq.com"}},
	}
}
