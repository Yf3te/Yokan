package api

import "testing"

func TestInitToolListInternalTimeoutDefaults(t *testing.T) {
	tools := initToolList()
	byName := map[string]int{}
	for _, tool := range tools {
		byName[tool.Name] = tool.Timeout
	}

	tests := map[string]int{
		"端口扫描":       3,
		"密码爆破":       5,
		"域名解析":       5,
		"子公司查询":      30,
		"URL测活":      10,
		"指纹识别":       8,
		"子域名收集":      180,
		"智能目标处理器":    10,
		"URL资产构造器":   10,
		"增强ICP备案查询":  45,
		"智能文件泄露扫描":   8,
		"Nuclei漏洞扫描": 300,
	}

	for name, want := range tests {
		if got := byName[name]; got != want {
			t.Fatalf("tool %s: got timeout=%d want=%d", name, got, want)
		}
	}
}
