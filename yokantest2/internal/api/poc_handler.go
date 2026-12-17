package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yokantest2/internal/models"
	"yokantest2/pkg/poccache"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

// POCHandler POC处理器
type POCHandler struct {
	db           *gorm.DB
	cacheManager *poccache.PersistentCacheManager // 🔥 POC持久化缓存管理器
}

// NewPOCHandler 创建新的POC处理器
func NewPOCHandler(db *gorm.DB, cacheManager *poccache.PersistentCacheManager) *POCHandler {
	return &POCHandler{
		db:           db,
		cacheManager: cacheManager,
	}
}

// POCRequest POC请求结构
type POCRequest struct {
	Name        string `json:"name" binding:"required"`
	Author      string `json:"author"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Reference   string `json:"reference"`
	Tags        string `json:"tags"`
	POCCode     string `json:"poc_code" binding:"required"`
	Category    string `json:"category"`
}

// YAMLPOCRequest YAML POC导入请求
type YAMLPOCRequest struct {
	YAMLContent string `json:"yaml_content" binding:"required"`
	Name        string `json:"name"`
}

func validateNucleiTemplateShape(yamlContent string) error {
	var doc map[string]interface{}
	if err := yaml.Unmarshal([]byte(yamlContent), &doc); err != nil {
		return fmt.Errorf("YAML语法错误: %w", err)
	}
	if yamlScalarString(doc["id"]) == "" {
		return fmt.Errorf("模板缺少ID字段")
	}
	info, ok := doc["info"].(map[string]interface{})
	if !ok || yamlScalarString(info["name"]) == "" {
		return fmt.Errorf("模板缺少info.name字段")
	}
	if hasNonEmptySequence(doc["dns"]) || hasNonEmptySequence(doc["tcp"]) || doc["rules"] != nil {
		return nil
	}

	httpSection, ok := getNucleiHTTPSection(doc)
	if !ok || len(httpSection) == 0 {
		return fmt.Errorf("模板缺少可支持的请求列表(http/requests/dns/tcp/rules)")
	}
	for index, item := range httpSection {
		request, ok := item.(map[string]interface{})
		if !ok {
			return fmt.Errorf("第%d个http请求格式错误", index+1)
		}
		if hasRawRequest(request["raw"]) {
			continue
		}
		if yamlScalarString(request["method"]) != "" && yamlScalarString(request["path"]) != "" {
			continue
		}
		return fmt.Errorf("第%d个http请求缺少raw或method/path", index+1)
	}
	return nil
}

func yamlScalarString(value interface{}) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text)
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func getNucleiHTTPSection(doc map[string]interface{}) ([]interface{}, bool) {
	if httpSection, ok := doc["http"].([]interface{}); ok {
		return httpSection, true
	}
	requestsSection, ok := doc["requests"].([]interface{})
	return requestsSection, ok
}

func hasNonEmptySequence(value interface{}) bool {
	items, ok := value.([]interface{})
	return ok && len(items) > 0
}

func hasRawRequest(value interface{}) bool {
	switch raw := value.(type) {
	case []interface{}:
		return len(raw) > 0
	case string:
		return strings.TrimSpace(raw) != ""
	default:
		return false
	}
}

// checkDB 检查数据库连接
func (h *POCHandler) checkDB(c *gin.Context) bool {
	if h.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "数据库未连接，请检查PostgreSQL服务是否正在运行",
		})
		return false
	}
	return true
}

// extractTagsAndProductFromYAML 从YAML内容中提取tags和product
func extractTagsAndProductFromYAML(yamlContent string) (tags string, product string) {
	lines := strings.Split(yamlContent, "\n")
	inInfoSection := false
	inMetadataSection := false

	for _, line := range lines {
		trimmedLine := strings.TrimSpace(line)

		// 检测info段
		if trimmedLine == "info:" {
			inInfoSection = true
			continue
		}

		// 检测info段结束
		if inInfoSection && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trimmedLine != "" {
			inInfoSection = false
			inMetadataSection = false
		}

		if inInfoSection {
			// 解析tags
			if strings.Contains(trimmedLine, "tags:") {
				tagValue := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "tags:"))
				if tagValue != "" {
					tags = strings.Trim(tagValue, "\"'")
				}
			}

			// 检测metadata段
			if trimmedLine == "metadata:" {
				inMetadataSection = true
			}

			// 解析product
			if inMetadataSection && strings.Contains(trimmedLine, "product:") {
				productValue := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "product:"))
				if productValue != "" {
					product = strings.Trim(productValue, "\"'")
				}
			}
		}
	}

	// 如果没有找到product，从tags中提取第一个
	if product == "" && tags != "" {
		tagList := strings.Split(tags, ",")
		if len(tagList) > 0 {
			product = strings.TrimSpace(tagList[0])
		}
	}

	return tags, product
}

// GetPOCCount 获取POC总数
func (h *POCHandler) GetPOCCount(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	var total int64
	if err := h.db.Model(&models.PocYaml{}).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取POC总数失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"total": total,
		},
	})
}

// ListPOCs 获取POC列表（优先返回Nuclei POC，即poc_yamls表）
func (h *POCHandler) ListPOCs(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	var pocs []models.PocYaml

	// 分页参数
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	search := c.Query("search")

	query := h.db.Model(&models.PocYaml{})

	// 搜索过滤
	if search != "" {
		query = query.Where("name LIKE ? OR description LIKE ? OR cve LIKE ? OR product LIKE ?",
			"%"+search+"%", "%"+search+"%", "%"+search+"%", "%"+search+"%")
	}

	// 分页查询（先查数据），列表页不加载yaml_content以提升性能
	offset := (page - 1) * pageSize
	if err := query.Select("id", "name", "description", "author", "confidence", "template_id", "severity", "tags", "cve", "product", "reference", "created_at", "updated_at").
		Offset(offset).Limit(pageSize).Order("created_at DESC").Find(&pocs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取POC列表失败",
			"error":   err.Error(),
		})
		return
	}

	// 智能计算总数
	var total int64
	if len(pocs) < pageSize {
		// 返回数据少于pageSize，说明已经是全部了
		total = int64(len(pocs))
	} else if pageSize >= 50000 {
		// 大批量查询（如前端获取全部），直接用返回的数量
		total = int64(len(pocs))
	} else if page == 1 && search == "" {
		// 第一页无搜索条件，使用快速估算
		total = int64(pageSize * 100) // 估算值
	} else {
		// 有搜索条件或非第一页小批量查询，精确COUNT
		// 重新构建query进行count
		countQuery := h.db.Model(&models.PocYaml{})
		if search != "" {
			countQuery = countQuery.Where("name LIKE ? OR description LIKE ? OR cve LIKE ? OR product LIKE ?",
				"%"+search+"%", "%"+search+"%", "%"+search+"%", "%"+search+"%")
		}
		countQuery.Count(&total)
	}

	// 转换为前端期望的格式
	frontendPOCs := make([]map[string]interface{}, len(pocs))
	for i, poc := range pocs {
		frontendPOCs[i] = map[string]interface{}{
			"id":            poc.ID,
			"name":          poc.Name,
			"cve_id":        poc.CVE,
			"severity":      poc.Severity,
			"category":      "Nuclei模板",
			"description":   poc.Description,
			"poc_code":      poc.YamlContent,
			"verified":      true,
			"success_count": 0,
			"created_at":    poc.CreatedAt.Format("2006-01-02"),
			"author":        poc.Author,
			"template_id":   poc.TemplateID,
			"tags":          poc.Tags,
			"product":       poc.Product,
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"pocs":      frontendPOCs,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// GetPOCByID 获取单个POC详情（包含完整YAML内容）
func (h *POCHandler) GetPOCByID(c *gin.Context) {
	id := c.Param("id")

	var poc models.PocYaml
	if err := h.db.First(&poc, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "POC不存在",
			"error":   err.Error(),
		})
		return
	}

	// 转换为前端格式
	frontendPOC := map[string]interface{}{
		"id":            poc.ID,
		"name":          poc.Name,
		"cve_id":        poc.CVE,
		"severity":      poc.Severity,
		"category":      "Nuclei模板",
		"description":   poc.Description,
		"poc_code":      poc.YamlContent, // 包含完整YAML内容
		"verified":      true,
		"success_count": 0,
		"created_at":    poc.CreatedAt.Format("2006-01-02"),
		"author":        poc.Author,
		"template_id":   poc.TemplateID,
		"tags":          poc.Tags,
		"product":       poc.Product,
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    frontendPOC,
	})
}

// CreatePOC 创建POC（操作poc_yamls表）
func (h *POCHandler) CreatePOC(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	var req POCRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 使用PocYaml模型
	poc := models.PocYaml{
		Name:        req.Name,
		Author:      req.Author,
		Severity:    req.Severity,
		Description: req.Description,
		Reference:   req.Reference,
		Tags:        req.Tags,
		YamlContent: req.POCCode,
		TemplateID:  fmt.Sprintf("custom/%s_%d", req.Name, time.Now().Unix()),
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	if err := h.db.Create(&poc).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建POC失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 同步到缓存（如果有cacheManager）
	if h.cacheManager != nil {
		if err := h.cacheManager.SyncPOC(&poc); err != nil {
			fmt.Printf("⚠️ 同步POC到缓存失败: %v\n", err)
		} else {
			fmt.Printf("✅ POC已同步到缓存: %s\n", poc.Name)
		}
	}

	// 🔥 返回前端期望的格式
	frontendPOC := map[string]interface{}{
		"id":            poc.ID,
		"name":          poc.Name,
		"cve_id":        poc.CVE,
		"severity":      poc.Severity,
		"category":      "Nuclei模板",
		"description":   poc.Description,
		"poc_code":      poc.YamlContent,
		"verified":      true,
		"success_count": 0,
		"created_at":    poc.CreatedAt.Format("2006-01-02"),
		"author":        poc.Author,
		"template_id":   poc.TemplateID,
		"tags":          poc.Tags,
		"product":       poc.Product,
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "POC创建成功",
		"data":    frontendPOC,
	})
}

// UpdatePOC 更新POC（操作poc_yamls表）
func (h *POCHandler) UpdatePOC(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的POC ID",
		})
		return
	}

	var req POCRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 从poc_yamls表查询（而非vulnerability_pocs）
	var poc models.PocYaml
	if err := h.db.First(&poc, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "POC不存在",
		})
		return
	}

	// 🔥 更新字段（只更新前端明确传递的字段）
	// Name 是必填字段，总是更新
	poc.Name = req.Name

	// 其他字段：只有当前端传递了值时才更新
	if req.Author != "" {
		poc.Author = req.Author
	}
	if req.Severity != "" {
		poc.Severity = req.Severity
	}
	// Description 允许清空，所以总是更新
	poc.Description = req.Description

	if req.Reference != "" {
		poc.Reference = req.Reference
	}

	// 🔥 Tags 字段特殊处理：如果前端传了值就更新，否则保持原值
	if req.Tags != "" {
		poc.Tags = req.Tags
	}

	// POCCode 是必填字段，总是更新
	if req.POCCode != "" {
		poc.YamlContent = req.POCCode

		// 🔥 如果更新了POC代码且tags/product为空，重新解析提取
		if poc.Tags == "" || poc.Product == "" {
			extractedTags, extractedProduct := extractTagsAndProductFromYAML(req.POCCode)
			if poc.Tags == "" && extractedTags != "" {
				poc.Tags = extractedTags
				fmt.Printf("🔍 从YAML中提取tags: %s\n", extractedTags)
			}
			if poc.Product == "" && extractedProduct != "" {
				poc.Product = extractedProduct
				fmt.Printf("🔍 从YAML中提取product: %s\n", extractedProduct)
			}
		}
	}
	poc.UpdatedAt = time.Now()

	if err := h.db.Save(&poc).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "更新POC失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 更新缓存（如果有cacheManager）
	if h.cacheManager != nil {
		if err := h.cacheManager.SyncPOC(&poc); err != nil {
			fmt.Printf("⚠️ 更新POC缓存失败: %v\n", err)
		} else {
			fmt.Printf("✅ POC缓存已更新: %s\n", poc.Name)
		}
	}

	// 🔥 返回前端期望的格式（字段名映射）
	frontendPOC := map[string]interface{}{
		"id":            poc.ID,
		"name":          poc.Name,
		"cve_id":        poc.CVE,
		"severity":      poc.Severity,
		"category":      "Nuclei模板",
		"description":   poc.Description,
		"poc_code":      poc.YamlContent,
		"verified":      true,
		"success_count": 0,
		"created_at":    poc.CreatedAt.Format("2006-01-02"),
		"author":        poc.Author,
		"template_id":   poc.TemplateID,
		"tags":          poc.Tags,
		"product":       poc.Product,
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "POC更新成功",
		"data":    frontendPOC,
	})
}

// DeletePOC 删除POC（操作poc_yamls表）
func (h *POCHandler) DeletePOC(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的POC ID",
		})
		return
	}

	// 🔥 删除前先查询POC信息（用于删除缓存）- 从poc_yamls表查询
	var poc models.PocYaml
	if h.cacheManager != nil {
		if err := h.db.First(&poc, id).Error; err == nil {
			// 删除缓存文件
			if err := h.cacheManager.DeletePOC(poc.TemplateID); err != nil {
				fmt.Printf("⚠️ 删除POC缓存失败: %v\n", err)
			} else {
				fmt.Printf("✅ POC缓存已删除: %s\n", poc.Name)
			}
		}
	}

	// 🔥 删除数据库记录（从poc_yamls表）
	if err := h.db.Delete(&models.PocYaml{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除POC失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "POC删除成功",
	})
}

// ImportPOC 通用POC导入（操作poc_yamls表）
func (h *POCHandler) ImportPOC(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	var req POCRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 检查是否已存在同名POC（从poc_yamls表）
	var existingPOC models.PocYaml
	if err := h.db.Where("name = ?", req.Name).First(&existingPOC).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{
			"success": false,
			"message": "同名POC已存在",
		})
		return
	}

	// 🔥 使用PocYaml模型
	poc := models.PocYaml{
		Name:        req.Name,
		Author:      req.Author,
		Severity:    req.Severity,
		Description: req.Description,
		Reference:   req.Reference,
		Tags:        req.Tags,
		YamlContent: req.POCCode,
		TemplateID:  fmt.Sprintf("custom/%s", req.Name), // 生成唯一模板ID
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	if err := h.db.Create(&poc).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "导入POC失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "POC导入成功",
		"data":    poc,
	})
}

// ImportYAMLPOC 导入YAML格式POC（操作poc_yamls表）
func (h *POCHandler) ImportYAMLPOC(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	var req YAMLPOCRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	if err := validateNucleiTemplateShape(req.YAMLContent); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "Nuclei模板结构不完整",
			"error":   err.Error(),
		})
		return
	}

	// 解析YAML内容
	poc, err := h.parseYAMLToPOC(req.YAMLContent, req.Name)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "YAML解析失败",
			"error":   err.Error(),
		})
		return
	}

	// 检查是否已存在同名POC（从poc_yamls表）
	var existingPOC models.PocYaml
	if err := h.db.Where("name = ?", poc.Name).First(&existingPOC).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{
			"success": false,
			"message": "同名POC已存在",
		})
		return
	}

	if err := h.db.Create(&poc).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "导入YAML POC失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "YAML POC导入成功",
		"data":    poc,
	})
}

// ImportZipPOCs 导入ZIP压缩包中的POC
func (h *POCHandler) ImportZipPOCs(c *gin.Context) {
	// TODO: 实现ZIP文件解析和批量导入
	c.JSON(http.StatusNotImplemented, gin.H{
		"success": false,
		"message": "ZIP导入功能开发中",
	})
}

// ExportPOC 导出POC（操作poc_yamls表）
func (h *POCHandler) ExportPOC(c *gin.Context) {
	if !h.checkDB(c) {
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的POC ID",
		})
		return
	}

	// 🔥 从poc_yamls表查询
	var poc models.PocYaml
	if err := h.db.First(&poc, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "POC不存在",
		})
		return
	}

	// 设置响应头为文件下载
	filename := strings.ReplaceAll(poc.Name, " ", "_") + ".yaml"
	c.Header("Content-Disposition", "attachment; filename="+filename)
	c.Header("Content-Type", "application/x-yaml")

	// 返回POC代码（YamlContent字段）
	c.String(http.StatusOK, poc.YamlContent)
}

// parseYAMLToPOC 解析Nuclei YAML内容为POC模型（返回PocYaml）
func (h *POCHandler) parseYAMLToPOC(yamlContent, name string) (*models.PocYaml, error) {
	lines := strings.Split(yamlContent, "\n")

	poc := &models.PocYaml{
		YamlContent: yamlContent,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	// 如果提供了名称，使用提供的名称
	if name != "" {
		poc.Name = name
	}

	// 解析Nuclei YAML格式
	inInfoSection := false
	inClassificationSection := false
	inMetadataSection := false
	var descriptionLines []string
	collectingDescription := false
	var templateID string

	for i, line := range lines {
		trimmedLine := strings.TrimSpace(line)

		// 解析ID（作为TemplateID）
		if strings.HasPrefix(trimmedLine, "id:") {
			templateID = strings.TrimSpace(strings.TrimPrefix(trimmedLine, "id:"))
			if poc.Name == "" {
				poc.Name = templateID
			}
		}

		// 检测info段开始
		if trimmedLine == "info:" {
			inInfoSection = true
			continue
		}

		// 检测info段结束
		if inInfoSection && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trimmedLine != "" {
			inInfoSection = false
			inMetadataSection = false
		}

		// 在info段内解析
		if inInfoSection {
			if strings.Contains(trimmedLine, "name:") {
				if poc.Name == "" {
					poc.Name = strings.TrimSpace(strings.TrimPrefix(trimmedLine, "name:"))
				}
			} else if strings.Contains(trimmedLine, "author:") {
				poc.Author = strings.TrimSpace(strings.TrimPrefix(trimmedLine, "author:"))
			} else if strings.Contains(trimmedLine, "severity:") {
				poc.Severity = strings.TrimSpace(strings.TrimPrefix(trimmedLine, "severity:"))
			} else if strings.Contains(trimmedLine, "description:") {
				descValue := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "description:"))
				if descValue != "" {
					poc.Description = descValue
				} else {
					// 多行描述
					collectingDescription = true
				}
			} else if collectingDescription && strings.HasPrefix(line, "  ") {
				descriptionLines = append(descriptionLines, strings.TrimPrefix(line, "  "))
			} else if strings.Contains(trimmedLine, "reference:") {
				// 查找下一行的引用链接
				if i+1 < len(lines) {
					nextLine := strings.TrimSpace(lines[i+1])
					if strings.HasPrefix(nextLine, "- ") {
						poc.Reference = strings.TrimSpace(strings.TrimPrefix(nextLine, "- "))
					}
				}
			} else if strings.Contains(trimmedLine, "tags:") {
				// 解析标签
				tagValue := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "tags:"))
				if tagValue != "" {
					poc.Tags = tagValue
				}
			}

			// 检测metadata段（Nuclei模板中product通常在这里）
			if trimmedLine == "metadata:" {
				inMetadataSection = true
			}

			// 🔥 在metadata段内解析product字段
			if inMetadataSection && strings.Contains(trimmedLine, "product:") {
				productValue := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "product:"))
				if productValue != "" {
					poc.Product = strings.Trim(productValue, "\"'")
				}
			}

			// 检测classification段
			if trimmedLine == "classification:" {
				inClassificationSection = true
				inMetadataSection = false
			}

			// 在classification段内解析CVE ID
			if inClassificationSection && strings.Contains(trimmedLine, "cve-id:") {
				poc.CVE = strings.TrimSpace(strings.TrimPrefix(trimmedLine, "cve-id:"))
			}
		}

		// 结束描述收集
		if collectingDescription && !strings.HasPrefix(line, "  ") && trimmedLine != "" {
			collectingDescription = false
			if len(descriptionLines) > 0 {
				poc.Description = strings.Join(descriptionLines, "\n")
			}
		}
	}

	// 完成描述收集（如果到了文件末尾）
	if collectingDescription && len(descriptionLines) > 0 {
		poc.Description = strings.Join(descriptionLines, "\n")
	}

	// 设置默认值
	if poc.Name == "" {
		poc.Name = "导入的Nuclei模板_" + time.Now().Format("20060102_150405")
	}
	if poc.Severity == "" {
		poc.Severity = "info"
	}
	if poc.Author == "" {
		poc.Author = "未知作者"
	}
	// 设置TemplateID
	if templateID != "" {
		poc.TemplateID = templateID
	} else {
		poc.TemplateID = fmt.Sprintf("custom/%s", poc.Name)
	}

	// 🔥 如果product为空，从tags中提取第一个标签作为product
	if poc.Product == "" && poc.Tags != "" {
		tags := strings.Split(poc.Tags, ",")
		if len(tags) > 0 {
			poc.Product = strings.TrimSpace(tags[0])
		}
	}

	// 清理名称中的引号
	poc.Name = strings.Trim(poc.Name, "\"'")
	poc.Author = strings.Trim(poc.Author, "\"'")
	poc.Description = strings.Trim(poc.Description, "\"'")

	return poc, nil
}

// GetPOCsByFingerprint 根据指纹名称查询关联的POC
func (h *POCHandler) GetPOCsByFingerprint(c *gin.Context) {
	fingerprint := c.Query("fingerprint")
	if fingerprint == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请提供fingerprint参数",
		})
		return
	}

	fmt.Printf("🔍 搜索指纹相关POC: %s\n", fingerprint)

	var pocs []models.PocYaml
	page, pageSize := parsePagination(c, 20, 100)

	terms := sortedPOCMatchTerms(fingerprint)
	if len(terms) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "fingerprint参数不能为空白",
		})
		return
	}

	fmt.Printf("🔍 指纹匹配关键词: %s\n", strings.Join(terms, ", "))

	query := h.db.Model(&models.PocYaml{}).Where("1=0")
	for _, term := range terms {
		query = applyPOCMatchTermQuery(query, term)
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		fmt.Printf("❌ 统计POC失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "统计POC失败",
			"error":   err.Error(),
		})
		return
	}

	// 执行查询，按严重性和创建时间排序
	if err := query.Order("CASE WHEN severity = 'critical' THEN 1 WHEN severity = 'high' THEN 2 WHEN severity = 'medium' THEN 3 WHEN severity = 'low' THEN 4 ELSE 5 END, created_at DESC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&pocs).Error; err != nil {
		fmt.Printf("❌ 查询POC失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询POC失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("✅ 找到 %d 个相关POC\n", len(pocs))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "获取成功",
		"data": gin.H{
			"pocs":      pocs,
			"items":     pocs,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
			"terms":     terms,
		},
		"timestamp": time.Now().Unix(),
	})
}

// GetPOCsByProduct 根据产品名查询POC
func (h *POCHandler) GetPOCsByProduct(c *gin.Context) {
	product := c.Query("product")
	if product == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请提供product参数",
		})
		return
	}

	var pocs []models.PocYaml

	// 查询产品相关的POC（模糊匹配）
	if err := h.db.Where("product LIKE ? OR tags LIKE ? OR name LIKE ?",
		"%"+product+"%", "%"+product+"%", "%"+product+"%").
		Order("severity DESC, created_at DESC").
		Find(&pocs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询POC失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"pocs":    pocs,
			"total":   len(pocs),
			"product": product,
		},
	})
}
