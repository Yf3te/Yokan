package services

import (
	"fmt"
	"strings"
	"sync"
)

// SensitiveInfoScanner 敏感信息扫描器
// 使用 Packer-InfoFinder 的 50+ 正则模式扫描 JS 内容
type SensitiveInfoScanner struct {
	patterns []*SensitivePattern
}

// NewSensitiveInfoScanner 创建敏感信息扫描器
func NewSensitiveInfoScanner() *SensitiveInfoScanner {
	return &SensitiveInfoScanner{
		patterns: allSensitivePatterns,
	}
}

// ScanContent 扫描单个内容，返回匹配结果
func (s *SensitiveInfoScanner) ScanContent(content string, sourceURL string) []SensitiveMatch {
	if len(content) == 0 {
		return nil
	}

	var matches []SensitiveMatch
	lowerContent := strings.ToLower(content)

	for _, p := range s.patterns {
		// 快速预过滤：内容不包含任何hint关键词则跳过
		if len(p.Hints) > 0 && !containsAnyHint(lowerContent, p.Hints) {
			continue
		}

		// 正则匹配
		found := p.Pattern.FindAllStringIndex(content, 20) // 每个模式最多20个匹配
		for _, loc := range found {
			matchValue := content[loc[0]:loc[1]]
			// 提取上下文（前后各50字符）
			ctxStart := loc[0] - 50
			if ctxStart < 0 {
				ctxStart = 0
			}
			ctxEnd := loc[1] + 50
			if ctxEnd > len(content) {
				ctxEnd = len(content)
			}
			context := content[ctxStart:ctxEnd]

			matches = append(matches, SensitiveMatch{
				InfoType:  p.Name,
				InfoValue: matchValue,
				Context:   context,
				RiskLevel: p.Risk,
				Category:  p.Category,
			})
		}
	}

	return matches
}

// ScanAllJSContents 并发扫描所有JS内容
func (s *SensitiveInfoScanner) ScanAllJSContents(
	contents map[string]string,
) map[string][]SensitiveMatch {
	result := make(map[string][]SensitiveMatch)
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 限制并发数
	sem := make(chan struct{}, 10)

	for sourceURL, content := range contents {
		wg.Add(1)
		go func(url, c string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			matches := s.ScanContent(c, url)
			if len(matches) > 0 {
				mu.Lock()
				result[url] = matches
				mu.Unlock()
			}
		}(sourceURL, content)
	}

	wg.Wait()

	totalMatches := 0
	for _, m := range result {
		totalMatches += len(m)
	}
	fmt.Printf("🔍 [敏感信息扫描] 扫描 %d 个JS文件，发现 %d 条敏感信息\n",
		len(contents), totalMatches)

	return result
}
