package fingerprint

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
)

// 预编译正则（避免热路径重复编译）
var (
	keywordExtractRe    = regexp.MustCompile(`[\w\p{Han}]+`)
	bodyKeywordPatterns = []struct {
		pattern *regexp.Regexp
		weight  int
	}{
		{regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`), 10},
		{regexp.MustCompile(`(?i)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']`), 10},
		{regexp.MustCompile(`(?i)<meta[^>]+name=["']application-name["'][^>]+content=["']([^"']+)["']`), 10},
		{regexp.MustCompile(`(?i)<title>([^<]+)</title>`), 8},
		{regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+\.js[^"']*)["']`), 5},
		{regexp.MustCompile(`(?i)<link[^>]+href=["']([^"']+\.css[^"']*)["']`), 3},
		{regexp.MustCompile(`(?i)id=["'](app|root|main|container|wrapper)["']`), 6},
		{regexp.MustCompile(`(?i)data-[a-z-]+="([^"]{3,30})"`), 4},
		{regexp.MustCompile(`(?i)powered by ([a-z0-9\s.]+)`), 7},
	}
)

// SmartRuleIndex 智能规则索引（用于快速预筛选）
type SmartRuleIndex struct {
	// Server头索引：Server关键词 -> 相关规则ID列表
	ServerIndex map[string][]uint
	// 关键词索引：Body关键词 -> 相关规则ID列表
	KeywordIndex map[string][]uint
	// 规则ID到规则的映射
	RuleMap map[uint]*models.FingerprintRule
	// 互斥锁
	mutex sync.RWMutex
	// 索引构建时间
	BuildTime time.Time
} // NewSmartRuleIndex 创建智能规则索引
func NewSmartRuleIndex() *SmartRuleIndex {
	return &SmartRuleIndex{
		ServerIndex:  make(map[string][]uint),
		KeywordIndex: make(map[string][]uint),
		RuleMap:      make(map[uint]*models.FingerprintRule),
	}
} // BuildIndex 构建规则索引（启动时执行一次）
func (idx *SmartRuleIndex) BuildIndex(rules []*models.FingerprintRule) {
	idx.mutex.Lock()
	defer idx.mutex.Unlock()

	startTime := time.Now()
	fmt.Printf("🔨 开始构建智能规则索引...\n")

	for _, rule := range rules {
		idx.RuleMap[rule.ID] = rule

		// 🔥 用 set 跟踪本条规则已索引的关键词，防止同一 ruleID 重复 append
		seenKw := make(map[string]bool)
		seenServer := make(map[string]bool)

		// 从规则名称中提取关键词
		keywords := extractKeywords(rule.Name, 0)
		for _, keyword := range keywords {
			if !seenKw[keyword] {
				seenKw[keyword] = true
				idx.KeywordIndex[keyword] = append(idx.KeywordIndex[keyword], rule.ID)
			}
		}
		// 从规则内容中提取关键词
		var ruleData []models.FingerprintRuleData
		if err := json.Unmarshal([]byte(rule.Rules), &ruleData); err == nil {
			for _, rd := range ruleData {
				// 为 header 类型规则建立 ServerIndex
				if rd.Type == "header" && rd.Content != "" {
					serverKeywords := extractKeywords(rd.Content, 0)
					for _, kw := range serverKeywords {
						if len(kw) >= 3 && !seenServer[kw] {
							seenServer[kw] = true
							idx.ServerIndex[kw] = append(idx.ServerIndex[kw], rule.ID)
						}
					}
				}
				if rd.Content != "" && len(rd.Content) < 100 {
					contentKeywords := extractKeywords(rd.Content, 0)
					for _, keyword := range contentKeywords {
						if len(keyword) >= 4 && !seenKw[keyword] {
							seenKw[keyword] = true
							idx.KeywordIndex[keyword] = append(idx.KeywordIndex[keyword], rule.ID)
						}
					}
				}
			}
		}
	}

	idx.BuildTime = time.Now()
	duration := time.Since(startTime)

	fmt.Printf("✅ 智能索引构建完成！耗时: %s\n", duration)
	fmt.Printf("📊 索引统计:\n")
	fmt.Printf("   - Server索引: %d 个\n", len(idx.ServerIndex))
	fmt.Printf("   - 关键词索引: %d 个\n", len(idx.KeywordIndex))
	fmt.Printf("   - 规则总数: %d 条\n", len(idx.RuleMap))
}

// extractKeywords 从文本中提取关键词
// limit: 正则最大匹配数量，0 表示不限制
func extractKeywords(text string, limit int) []string {
	text = strings.ToLower(text)

	maxMatch := -1 // -1 = 不限制
	if limit > 0 {
		maxMatch = limit
	}
	words := keywordExtractRe.FindAllString(text, maxMatch)

	// 去重
	keywordMap := make(map[string]bool)
	for _, word := range words {
		// 🔥 P2-3: 最小长度改为2（支持短关键词如 js, go, ui）
		if len(word) >= 2 {
			keywordMap[word] = true
		}
	}

	// 转为数组
	keywords := make([]string, 0, len(keywordMap))
	for keyword := range keywordMap {
		keywords = append(keywords, keyword)
	}

	// 🔥 排序保证稳定性（避免 map 遍历顺序随机导致的不稳定）
	sort.Strings(keywords)

	return keywords
}

// GetRelevantRules 根据Server头和响应体关键词获取相关规则
func (idx *SmartRuleIndex) GetRelevantRules(serverHeader string, bodyKeywords []string) []*models.FingerprintRule {
	idx.mutex.RLock()
	defer idx.mutex.RUnlock()

	// 使用map统计每个规则的匹配次数
	ruleScores := make(map[uint]int)

	// 根据Server头匹配
	if serverHeader != "" {
		serverKeywords := extractKeywords(serverHeader, 0)
		for _, keyword := range serverKeywords {
			if ruleIDs, exists := idx.ServerIndex[keyword]; exists {
				for _, ruleID := range ruleIDs {
					ruleScores[ruleID] += 2 // Server头匹配权重更高
				}
			}
		}
	}

	// 根据Body关键词匹配
	for _, keyword := range bodyKeywords {
		if ruleIDs, exists := idx.KeywordIndex[keyword]; exists {
			for _, ruleID := range ruleIDs {
				ruleScores[ruleID]++
			}
		}
	}

	// 🔥 按 score 降序排序，高匹配度规则优先检查
	ruleIDs := make([]uint, 0, len(ruleScores))
	for ruleID := range ruleScores {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Slice(ruleIDs, func(i, j int) bool {
		si, sj := ruleScores[ruleIDs[i]], ruleScores[ruleIDs[j]]
		if si != sj {
			return si > sj // score 高的排前面
		}
		return ruleIDs[i] < ruleIDs[j] // 同分按 ID 稳定排序
	})

	// 转换为结果数组（按排序后的顺序）
	results := make([]*models.FingerprintRule, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		if rule, exists := idx.RuleMap[ruleID]; exists {
			results = append(results, rule)
		}
	}

	return results
}

// ExtractBodyKeywords 从响应体中提取指定数量的关键词（智能HTML结构化提取）
func ExtractBodyKeywords(body string, maxKeywords int) []string {
	keywords := make([]string, 0, maxKeywords)
	keywordSet := make(map[string]bool)

	// 🔥 优先提取高价值标签内容（使用预编译正则）
	type weightedKeyword struct {
		keyword string
		weight  int
	}
	var weightedKeywords []weightedKeyword

	for _, hvp := range bodyKeywordPatterns {
		matches := hvp.pattern.FindAllStringSubmatch(body, -1)
		for _, match := range matches {
			if len(match) > 1 {
				content := match[1]
				// 提取文件名或路径中的关键词
				parts := strings.FieldsFunc(content, func(r rune) bool {
					return r == '/' || r == '.' || r == '-' || r == '_' || r == '?' || r == '&'
				})
				for _, part := range parts {
					part = strings.ToLower(strings.TrimSpace(part))
					// 过滤太短的词和纯数字
					if len(part) >= 3 && !isNumeric(part) && !keywordSet[part] {
						keywordSet[part] = true
						weightedKeywords = append(weightedKeywords, weightedKeyword{
							keyword: part,
							weight:  hvp.weight,
						})
					}
				}
			}
		}
	}

	// 🔥 如果高价值关键词不足，补充通用关键词
	if len(weightedKeywords) < maxKeywords {
		generalKeywords := extractKeywords(body, maxKeywords*3)
		for _, kw := range generalKeywords {
			if !keywordSet[kw] && len(weightedKeywords) < maxKeywords*2 {
				keywordSet[kw] = true
				weightedKeywords = append(weightedKeywords, weightedKeyword{
					keyword: kw,
					weight:  1,
				})
			}
		}
	}

	// 按权重排序
	sort.Slice(weightedKeywords, func(i, j int) bool {
		if weightedKeywords[i].weight != weightedKeywords[j].weight {
			return weightedKeywords[i].weight > weightedKeywords[j].weight
		}
		return weightedKeywords[i].keyword < weightedKeywords[j].keyword
	})

	// 返回前N个
	for i := 0; i < len(weightedKeywords) && i < maxKeywords; i++ {
		keywords = append(keywords, weightedKeywords[i].keyword)
	}

	return keywords
}

// isNumeric 检查字符串是否为纯数字
func isNumeric(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// 🔥 RemoveRule 从索引中移除指定规则（用于热更新）
func (idx *SmartRuleIndex) RemoveRule(ruleID uint) {
	idx.mutex.Lock()
	defer idx.mutex.Unlock()

	// 从RuleMap中删除
	delete(idx.RuleMap, ruleID)

	// 从ServerIndex中删除
	for keyword, ruleIDs := range idx.ServerIndex {
		newRuleIDs := make([]uint, 0, len(ruleIDs))
		for _, id := range ruleIDs {
			if id != ruleID {
				newRuleIDs = append(newRuleIDs, id)
			}
		}
		if len(newRuleIDs) > 0 {
			idx.ServerIndex[keyword] = newRuleIDs
		} else {
			delete(idx.ServerIndex, keyword)
		}
	}

	// 从KeywordIndex中删除
	for keyword, ruleIDs := range idx.KeywordIndex {
		newRuleIDs := make([]uint, 0, len(ruleIDs))
		for _, id := range ruleIDs {
			if id != ruleID {
				newRuleIDs = append(newRuleIDs, id)
			}
		}
		if len(newRuleIDs) > 0 {
			idx.KeywordIndex[keyword] = newRuleIDs
		} else {
			delete(idx.KeywordIndex, keyword)
		}
	}

	fmt.Printf("🗑️ 已从智能索引中移除规则 ID=%d\n", ruleID)
}

// 🔥 AddRule 向索引中添加单条规则（用于热更新）
func (idx *SmartRuleIndex) AddRule(rule *models.FingerprintRule) {
	idx.mutex.Lock()
	defer idx.mutex.Unlock()

	idx.RuleMap[rule.ID] = rule

	seenKw := make(map[string]bool)
	seenServer := make(map[string]bool)

	// 从规则名称中提取关键词
	keywords := extractKeywords(rule.Name, 0)
	for _, keyword := range keywords {
		if !seenKw[keyword] {
			seenKw[keyword] = true
			idx.KeywordIndex[keyword] = append(idx.KeywordIndex[keyword], rule.ID)
		}
	}

	// 从规则内容中提取关键词
	var ruleData []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(rule.Rules), &ruleData); err == nil {
		for _, rd := range ruleData {
			// 🔥 header 类型规则同时建立 ServerIndex
			if rd.Type == "header" && rd.Content != "" {
				serverKeywords := extractKeywords(rd.Content, 0)
				for _, kw := range serverKeywords {
					if len(kw) >= 3 && !seenServer[kw] {
						seenServer[kw] = true
						idx.ServerIndex[kw] = append(idx.ServerIndex[kw], rule.ID)
					}
				}
			}
			if rd.Content != "" && len(rd.Content) < 100 {
				contentKeywords := extractKeywords(rd.Content, 0)
				for _, keyword := range contentKeywords {
					if len(keyword) >= 4 && !seenKw[keyword] {
						seenKw[keyword] = true
						idx.KeywordIndex[keyword] = append(idx.KeywordIndex[keyword], rule.ID)
					}
				}
			}
		}
	}

	fmt.Printf("✅ 已将规则 ID=%d (%s) 添加到智能索引\n", rule.ID, rule.Name)
}
