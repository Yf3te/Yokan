package services

import (
	"regexp"
	"strings"
)

// 路径噪声过滤器 - 移植自 Packer-InfoFinder 的 _path_noise_patterns + _path_keep_keywords

// 预编译噪声正则
var pathNoiseRegexps = []*regexp.Regexp{
	regexp.MustCompile(`^\+`),                    // 以+开头
	regexp.MustCompile(`^\$?\{`),                 // 以${开头（模板变量）
	regexp.MustCompile(`^#`),                     // 以#开头（fragment）
	regexp.MustCompile(`^\?`),                    // 以?开头（查询参数）
	regexp.MustCompile(`^[A-Za-z]:\\`),           // Windows路径
	regexp.MustCompile(`\s`),                     // 包含空白字符
	regexp.MustCompile(`^\d+(?:\.\d+)?$`),        // 纯数字或版本号
	regexp.MustCompile(`_ngcontent`),             // Angular内部属性
	regexp.MustCompile(`^\(\?[!:=]`),             // 正则语法
	regexp.MustCompile(`[<>{}|` + "`" + `\[\]]`), // 特殊字符
	regexp.MustCompile(`^/[a-zA-Z0-9]$`),         // 单字符路径 /a
	regexp.MustCompile(`^undefined$|^null$`),      // JS关键字
	regexp.MustCompile(`^\d{4}/\d{2}/\d{2}`),     // 日期路径
	regexp.MustCompile(`^/\*`),                   // 注释
	regexp.MustCompile(`\\x[0-9a-fA-F]|\\u[0-9a-fA-F]`), // 转义序列
}

// 高价值路径关键词 - 来自 Packer-InfoFinder 的 _path_keep_keywords
var highValueKeywords = map[string]bool{
	"api": true, "rest": true, "graphql": true, "auth": true, "oauth": true,
	"login": true, "logout": true, "token": true, "admin": true, "dashboard": true,
	"internal": true, "config": true, "upload": true, "download": true, "rpc": true,
	"openapi": true, "v1": true, "v2": true, "v3": true,
	"ws": true, "wss": true, "socket": true, "stream": true,
	"webhook": true, "callback": true, "notify": true, "push": true,
	"payment": true, "order": true, "user": true, "account": true,
	"member": true, "register": true, "signup": true,
	"debug": true, "test": true, "dev": true, "staging": true,
	"secret": true, "private": true, "key": true, "credential": true,
	"backup": true, "export": true, "import": true, "migrate": true,
}

// isNoisePath 判断路径是否为噪声（应被过滤）
func isNoisePath(path string) bool {
	if path == "" || path == "/" {
		return true
	}
	// 过长路径
	if len(path) > 500 {
		return true
	}
	// 过短路径（排除根路径下的有效短路径如 /api）
	trimmed := strings.Trim(path, "/")
	if len(trimmed) < 2 {
		return true
	}
	for _, re := range pathNoiseRegexps {
		if re.MatchString(trimmed) {
			return true
		}
	}
	// 包含连续特殊字符（如 ../../../../../../）
	if strings.Count(path, "../") > 3 {
		return true
	}
	return false
}

// isHighValuePath 判断路径是否包含高价值关键词
func isHighValuePath(path string) bool {
	lowerPath := strings.ToLower(path)
	segments := strings.Split(strings.Trim(lowerPath, "/"), "/")
	for _, seg := range segments {
		// 去掉查询参数
		if idx := strings.Index(seg, "?"); idx != -1 {
			seg = seg[:idx]
		}
		if highValueKeywords[seg] {
			return true
		}
	}
	return false
}

// FilterPaths 过滤路径：去除噪声，返回清洗后的路径
// 高价值路径排在前面
func FilterPaths(paths map[string]bool) (highValue []string, normal []string) {
	for path := range paths {
		if isNoisePath(path) {
			continue
		}
		if isHighValuePath(path) {
			highValue = append(highValue, path)
		} else {
			normal = append(normal, path)
		}
	}
	return highValue, normal
}
