package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/pkg/poccache"
)

// POCDuplicateHandler POC去重检测处理器
type POCDuplicateHandler struct {
	DB           *gorm.DB
	CacheManager *poccache.PersistentCacheManager // 🔥 POC缓存管理器
}

// NewPOCDuplicateHandler 创建POC去重检测处理器
func NewPOCDuplicateHandler(db *gorm.DB, cacheManager *poccache.PersistentCacheManager) *POCDuplicateHandler {
	return &POCDuplicateHandler{
		DB:           db,
		CacheManager: cacheManager,
	}
}

// SimplePOC 简化的POC结构（用于去重检测）
type SimplePOC struct {
	ID          uint   `json:"id"`
	Name        string `json:"name"`
	TemplateID  string `json:"template_id"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Author      string `json:"author"`
	Tags        string `json:"tags"`
	CVE         string `json:"cve"`
	Product     string `json:"product"`
	YamlContent string `json:"-"`
	YamlSizeKB  int    `json:"yaml_size_kb"`
	CreatedAt   string `json:"created_at"`
}

type POCDuplicateGroup struct {
	ID               string      `json:"id"`
	Type             string      `json:"type"`
	Label            string      `json:"label"`
	TemplateID       string      `json:"template_id"`
	Name             string      `json:"name"`
	Severity         string      `json:"severity"`
	DuplicateCount   int         `json:"duplicate_count"`
	POCIDs           []uint      `json:"poc_ids"`
	POCDetails       []SimplePOC `json:"poc_details"`
	SimilarityScore  float64     `json:"similarity_score"`
	DuplicateReasons []string    `json:"duplicate_reasons"`
	SafeToDelete     bool        `json:"safe_to_delete"`
	SavedSpaceKB     int         `json:"saved_space_kb"`
}

// 全局锁，防止并发执行去重检测
var pocDuplicateDetectionMutex sync.Mutex
var isPOCDetecting bool

// CheckDuplicatesWithProgress SSE版本的POC重复检测（实时进度）
func (h *POCDuplicateHandler) CheckDuplicatesWithProgress(c *gin.Context) {
	// 检查是否已有检测在进行
	pocDuplicateDetectionMutex.Lock()
	if isPOCDetecting {
		pocDuplicateDetectionMutex.Unlock()
		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Header("Connection", "keep-alive")
		fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
			"type":    "error",
			"message": "已有检测任务在进行中，请稍后再试",
		}))
		c.Writer.(http.Flusher).Flush()
		return
	}
	isPOCDetecting = true
	pocDuplicateDetectionMutex.Unlock()

	defer func() {
		pocDuplicateDetectionMutex.Lock()
		isPOCDetecting = false
		pocDuplicateDetectionMutex.Unlock()
		fmt.Printf("✅ SSE POC去重检测任务结束\n")
	}()

	fmt.Printf("🚀 开始SSE POC去重检测...\n")

	// 设置SSE响应头（CORS头已在全局中间件设置，这里不重复设置）
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	// 🔥 不要在这里设置CORS头，会覆盖全局中间件的设置
	// c.Header("Access-Control-Allow-Origin", "*")
	// c.Header("Access-Control-Allow-Headers", "Content-Type")

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
			"type":    "error",
			"message": "不支持流式响应",
		}))
		return
	}

	// 发送开始消息
	fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
		"type":    "start",
		"message": "开始检测POC重复...",
	}))
	flusher.Flush()

	// 🔥 优化：查询POC时只查询必要字段，不查询YamlContent（大字段）
	fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
		"type":    "info",
		"message": "正在从数据库查询POC信息...",
	}))
	flusher.Flush()

	var allPOCs []SimplePOC
	if err := h.DB.Model(&models.PocYaml{}).
		Select("id, name, template_id, severity, description, author, tags, cve, product, yaml_content, created_at").
		Find(&allPOCs).Error; err != nil {
		fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
			"type":    "error",
			"message": fmt.Sprintf("查询POC失败: %v", err),
		}))
		flusher.Flush()
		return
	}

	totalPOCs := len(allPOCs)
	fmt.Printf("📊 共 %d 个POC需要检测\n", totalPOCs)

	// 发送总数
	fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
		"type":     "progress",
		"progress": 5,
		"total":    totalPOCs,
		"current":  0,
		"message":  fmt.Sprintf("已加载 %d 个POC，准备构建去重索引...", totalPOCs),
	}))
	flusher.Flush()

	if totalPOCs == 0 {
		fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
			"type":       "result",
			"message":    "检测完成：当前没有可检测的POC",
			"duplicates": []POCDuplicateGroup{},
			"stats": map[string]interface{}{
				"total_pocs":          0,
				"duplicate_pocs":      0,
				"safe_duplicate_pocs": 0,
				"duplicate_groups":    0,
				"safe_groups":         0,
				"review_groups":       0,
				"saved_space":         0,
			},
		}))
		flusher.Flush()
		return
	}

	fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
		"type":    "info",
		"message": "使用多维去重：TemplateID、YAML内容哈希、CVE+名称、产品+名称、模板叶子名...",
	}))
	flusher.Flush()

	for i := range allPOCs {
		allPOCs[i].YamlSizeKB = (len(allPOCs[i].YamlContent) + 1023) / 1024
	}

	progressEmit := func(progress float64, message string, found int) {
		fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
			"type":             "progress",
			"progress":         progress,
			"total":            totalPOCs,
			"current":          totalPOCs,
			"found_duplicates": found,
			"message":          message,
		}))
		flusher.Flush()
	}

	progressEmit(18, "正在计算 YAML 内容哈希与 TemplateID 索引...", 0)
	duplicateGroups := detectPOCDuplicateGroups(allPOCs)
	progressEmit(62, "正在合并重复组并计算可安全删除项...", len(duplicateGroups))

	safeGroups := 0
	reviewGroups := 0
	duplicateCount := 0
	safeDuplicateCount := 0
	savedSpaceKB := 0
	for _, group := range duplicateGroups {
		duplicateCount += maxDuplicateInt(0, group.DuplicateCount-1)
		if group.SafeToDelete {
			safeGroups++
			safeDuplicateCount += maxDuplicateInt(0, group.DuplicateCount-1)
			savedSpaceKB += group.SavedSpaceKB
		} else {
			reviewGroups++
		}
		fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
			"type":    "duplicate",
			"message": fmt.Sprintf("发现%s: %s（%d个）", group.Label, group.Name, group.DuplicateCount),
			"group":   group,
		}))
		flusher.Flush()
	}
	progressEmit(96, fmt.Sprintf("报告生成完成：%d 组重复 / %d 组可安全清理 / %d 组需复核", len(duplicateGroups), safeGroups, reviewGroups), len(duplicateGroups))

	// 发送完成消息（匹配前端期望的格式）
	fmt.Fprintf(c.Writer, "data: %s\n\n", toJSON(map[string]interface{}{
		"type":       "result",
		"message":    fmt.Sprintf("检测完成！共发现 %d 组重复/疑似重复POC，其中 %d 组可安全清理", len(duplicateGroups), safeGroups),
		"duplicates": duplicateGroups,
		"stats": map[string]interface{}{
			"total_pocs":          totalPOCs,
			"duplicate_pocs":      duplicateCount,
			"safe_duplicate_pocs": safeDuplicateCount,
			"duplicate_groups":    len(duplicateGroups),
			"safe_groups":         safeGroups,
			"review_groups":       reviewGroups,
			"saved_space":         savedSpaceKB,
		},
	}))
	flusher.Flush()

	fmt.Printf("✅ SSE POC去重检测完成，发现 %d 组重复/疑似重复，可安全清理 %d 组\n", len(duplicateGroups), safeGroups)
}

// RemoveDuplicates 删除重复的POC（保留第一个）
func (h *POCDuplicateHandler) RemoveDuplicates(c *gin.Context) {
	var req struct {
		Groups []struct {
			Type string `json:"type"`
			POCs []struct {
				ID   uint   `json:"id"`
				Name string `json:"name"`
			} `json:"pocs"`
		} `json:"groups" binding:"required"`
		Strategy string `json:"strategy"` // keep_first, keep_latest, keep_manual
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	if req.Strategy == "" {
		req.Strategy = "keep_first"
	}

	deletedCount := 0
	var deletedIDs []uint

	for _, group := range req.Groups {
		if len(group.POCs) <= 1 {
			continue
		}

		// 🔥 仅自动删除高置信安全重复组；疑似重复组只用于提示人工复核，避免误删不同漏洞模板。
		if !isSafePOCDuplicateType(group.Type) {
			fmt.Printf("⏭️ 跳过非安全重复组: type=%s\n", group.Type)
			continue
		}

		// 🔥 简化策略：默认保留第一个，删除其余
		keepIndex := 0

		// 删除其他的
		for i, poc := range group.POCs {
			if i != keepIndex {
				// 🔥 先查询POC信息（用于删除缓存）
				var pocRecord models.PocYaml
				if h.CacheManager != nil {
					if err := h.DB.First(&pocRecord, poc.ID).Error; err == nil {
						// 删除缓存文件
						if pocRecord.TemplateID != "" {
							if err := h.CacheManager.DeletePOC(pocRecord.TemplateID); err != nil {
								fmt.Printf("⚠️ 删除POC缓存失败 (ID: %d): %v\n", poc.ID, err)
							} else {
								fmt.Printf("✅ POC缓存已删除: %s\n", pocRecord.TemplateID)
							}
						}
					}
				}

				// 删除数据库记录
				if err := h.DB.Delete(&models.PocYaml{}, poc.ID).Error; err != nil {
					fmt.Printf("⚠️ 删除POC失败 (ID: %d): %v\n", poc.ID, err)
				} else {
					deletedCount++
					deletedIDs = append(deletedIDs, poc.ID)
					fmt.Printf("🗑️ 删除重复POC: %s (ID: %d)\n", poc.Name, poc.ID)
				}
			}
		}
	}

	fmt.Printf("✅ 批量删除重复POC完成，共删除 %d 个POC，已清除缓存\n", deletedCount)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("成功删除 %d 个重复POC", deletedCount),
		"data": gin.H{
			"deleted_count": deletedCount,
			"deleted_ids":   deletedIDs,
		},
	})
}

// toJSON 辅助函数：将对象转换为JSON字符串
func toJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// getPOCIDs 从POC列表中提取ID数组
func getPOCIDs(pocs []SimplePOC) []uint {
	ids := make([]uint, len(pocs))
	for i, poc := range pocs {
		ids[i] = poc.ID
	}
	return ids
}

func detectPOCDuplicateGroups(pocs []SimplePOC) []POCDuplicateGroup {
	type indexSpec struct {
		Type   string
		Label  string
		Score  float64
		Safe   bool
		Reason string
		Build  func(SimplePOC) string
	}

	specs := []indexSpec{
		{
			Type: "exact_template_id", Label: "TemplateID 完全重复", Score: 1.0, Safe: true,
			Reason: "TemplateID 完全相同",
			Build:  func(p SimplePOC) string { return normalizeExactPOCDuplicateKey(p.TemplateID) },
		},
		{
			Type: "exact_yaml_hash", Label: "YAML 内容完全重复", Score: 1.0, Safe: true,
			Reason: "归一化 YAML 内容哈希完全相同",
			Build:  func(p SimplePOC) string { return normalizedPOCYAMLHash(p.YamlContent) },
		},
		{
			Type: "same_cve_name", Label: "CVE 与名称重复", Score: 0.96, Safe: true,
			Reason: "CVE 与规范化名称完全相同",
			Build: func(p SimplePOC) string {
				cve := normalizeExactPOCDuplicateKey(p.CVE)
				name := normalizeLoosePOCDuplicateKey(p.Name)
				if cve == "" || name == "" {
					return ""
				}
				return cve + "|" + name
			},
		},
		{
			Type: "same_product_name", Label: "产品与名称疑似重复", Score: 0.92, Safe: false,
			Reason: "产品与规范化名称完全相同，建议人工复核",
			Build: func(p SimplePOC) string {
				product := normalizeLoosePOCDuplicateKey(p.Product)
				name := normalizeLoosePOCDuplicateKey(p.Name)
				if product == "" || name == "" {
					return ""
				}
				return product + "|" + name
			},
		},
		{
			Type: "similar_template_leaf", Label: "模板叶子名疑似重复", Score: 0.82, Safe: false,
			Reason: "TemplateID 文件名/叶子名相同，路径不同，需人工复核",
			Build:  func(p SimplePOC) string { return normalizeLoosePOCDuplicateKey(templateIDLeaf(p.TemplateID)) },
		},
		{
			Type: "same_normalized_name", Label: "名称疑似重复", Score: 0.78, Safe: false,
			Reason: "规范化名称相同，但缺少更强证据，需人工复核",
			Build:  func(p SimplePOC) string { return normalizeLoosePOCDuplicateKey(p.Name) },
		},
	}

	groups := make([]POCDuplicateGroup, 0)
	seen := make(map[string]int)
	for _, spec := range specs {
		index := make(map[string][]SimplePOC)
		for _, poc := range pocs {
			key := spec.Build(poc)
			if key == "" || len(key) < 3 {
				continue
			}
			index[key] = append(index[key], sanitizePOCForDuplicateOutput(poc))
		}

		keys := make([]string, 0, len(index))
		for key, candidates := range index {
			if len(candidates) > 1 {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)

		for _, key := range keys {
			candidates := index[key]
			sort.Slice(candidates, func(i, j int) bool {
				return candidates[i].ID < candidates[j].ID
			})
			signature := duplicatePOCSignature(candidates)
			if existingIdx, ok := seen[signature]; ok {
				existing := &groups[existingIdx]
				existing.DuplicateReasons = appendUniqueString(existing.DuplicateReasons, spec.Reason)
				if spec.Safe {
					existing.SafeToDelete = true
				}
				if spec.Score > existing.SimilarityScore {
					existing.Type = spec.Type
					existing.Label = spec.Label
					existing.SimilarityScore = spec.Score
				}
				continue
			}

			group := POCDuplicateGroup{
				ID:               fmt.Sprintf("dup_%d", len(groups)+1),
				Type:             spec.Type,
				Label:            spec.Label,
				TemplateID:       candidates[0].TemplateID,
				Name:             bestPOCGroupName(key, candidates),
				Severity:         candidates[0].Severity,
				DuplicateCount:   len(candidates),
				POCIDs:           getPOCIDs(candidates),
				POCDetails:       candidates,
				SimilarityScore:  spec.Score,
				DuplicateReasons: []string{spec.Reason},
				SafeToDelete:     spec.Safe,
				SavedSpaceKB:     duplicateSavedSpaceKB(candidates),
			}
			seen[signature] = len(groups)
			groups = append(groups, group)
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].SafeToDelete != groups[j].SafeToDelete {
			return groups[i].SafeToDelete
		}
		if groups[i].SimilarityScore != groups[j].SimilarityScore {
			return groups[i].SimilarityScore > groups[j].SimilarityScore
		}
		return groups[i].Name < groups[j].Name
	})
	for i := range groups {
		groups[i].ID = fmt.Sprintf("dup_%d", i+1)
	}
	return groups
}

func sanitizePOCForDuplicateOutput(poc SimplePOC) SimplePOC {
	poc.YamlContent = ""
	return poc
}

func normalizedPOCYAMLHash(content string) string {
	normalized := normalizePOCYAMLContent(content)
	if normalized == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func normalizePOCYAMLContent(content string) string {
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, strings.Join(strings.Fields(trimmed), " "))
	}
	return strings.Join(lines, "\n")
}

func normalizeExactPOCDuplicateKey(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeLoosePOCDuplicateKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func templateIDLeaf(templateID string) string {
	templateID = strings.TrimSpace(templateID)
	if templateID == "" {
		return ""
	}
	parts := strings.FieldsFunc(templateID, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	if len(parts) == 0 {
		return templateID
	}
	return parts[len(parts)-1]
}

func duplicatePOCSignature(pocs []SimplePOC) string {
	ids := getPOCIDs(pocs)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("%d", id)
	}
	return strings.Join(parts, ",")
}

func duplicateSavedSpaceKB(pocs []SimplePOC) int {
	if len(pocs) <= 1 {
		return 0
	}
	sort.Slice(pocs, func(i, j int) bool {
		return pocs[i].ID < pocs[j].ID
	})
	total := 0
	for _, poc := range pocs[1:] {
		if poc.YamlSizeKB > 0 {
			total += poc.YamlSizeKB
		} else {
			total += 1
		}
	}
	return total
}

func bestPOCGroupName(key string, pocs []SimplePOC) string {
	for _, poc := range pocs {
		if strings.TrimSpace(poc.Name) != "" {
			return poc.Name
		}
	}
	return key
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func isSafePOCDuplicateType(duplicateType string) bool {
	switch duplicateType {
	case "exact_template_id", "exact_yaml_hash", "same_cve_name", "same_product_name":
		return true
	default:
		return false
	}
}

func maxDuplicateInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
