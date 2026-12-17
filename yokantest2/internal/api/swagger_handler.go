package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"

	"yokantest2/internal/assets"
	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

// SwaggerTesterHandler handles swagger import and auto testing.
type SwaggerTesterHandler struct {
	DB             *gorm.DB
	HTTPClient     *http.Client
	RequestTimeout time.Duration
	initErr        error
}

// NewSwaggerTesterHandler creates a new handler.
func NewSwaggerTesterHandler(db *gorm.DB) *SwaggerTesterHandler {
	baseTransport := newSwaggerImportTransport()
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})

	httpClient := &http.Client{
		Timeout:   25 * time.Second,
		Transport: baseTransport,
	}
	if err == nil {
		httpClient.Transport = transport
	} else {
		httpClient = utils.NewFailingHTTPClient(25*time.Second, err)
	}

	return &SwaggerTesterHandler{
		DB:             db,
		HTTPClient:     httpClient,
		RequestTimeout: 25 * time.Second,
		initErr:        err,
	}
}

func (h *SwaggerTesterHandler) do(req *http.Request) (*http.Response, error) {
	if h.initErr != nil {
		return nil, h.initErr
	}
	return h.HTTPClient.Do(req)
}

// SwaggerImportRequest represents the import payload.
type SwaggerImportRequest struct {
	SwaggerURL            string `json:"swagger_url" binding:"required"`
	ProjectID             *uint  `json:"project_id"`
	ProjectName           string `json:"project_name"`
	BaseURL               string `json:"base_url"`
	AutoTest              bool   `json:"auto_test"`
	ThreadCount           int    `json:"thread_count"`
	Timeout               int    `json:"timeout"`
	EnableSensitiveDetect bool   `json:"enable_sensitive_detect"`
	CustomHeaders         string `json:"custom_headers"`
}

// SwaggerParam keeps a simplified parameter definition for UI and testing.
type SwaggerParam struct {
	Name     string      `json:"name"`
	In       string      `json:"in"`
	Type     string      `json:"type"`
	Required bool        `json:"required"`
	Example  interface{} `json:"example,omitempty"`
}

// SwaggerEndpointPayload is produced after parsing swagger.
type SwaggerEndpointPayload struct {
	Path       string         `json:"path"`
	Method     string         `json:"method"`
	Summary    string         `json:"summary"`
	Parameters []SwaggerParam `json:"parameters"`
}

// EndpointView is the response shape for list/detail.
type EndpointView struct {
	ID                  uint           `json:"id"`
	CollectionID        uint           `json:"collection_id"`
	ProjectID           *uint          `json:"project_id,omitempty"`
	Path                string         `json:"path"`
	Method              string         `json:"method"`
	Summary             string         `json:"summary"`
	Tested              bool           `json:"tested"`
	Remark              string         `json:"remark"`
	Parameters          []SwaggerParam `json:"parameters"`
	LastStatus          int            `json:"last_status"`
	LastLatencyMs       int64          `json:"last_latency_ms"`
	LastResponseLength  int            `json:"last_response_length"`
	FullURL             string         `json:"full_url"`
	UpdatedAt           time.Time      `json:"updated_at"`
	LastRequestPayload  string         `json:"last_request_payload,omitempty"`
	LastResponsePreview string         `json:"last_response_preview,omitempty"`
	LeakInfo            string         `json:"leak_info,omitempty"`
}

// SwaggerTestResult captures a single test execution result.
type SwaggerTestResult struct {
	EndpointID     uint   `json:"endpoint_id"`
	Path           string `json:"path"`
	Method         string `json:"method"`
	Status         int    `json:"status"`
	LatencyMs      int64  `json:"latency_ms"`
	ResponseLength int    `json:"response_length"`
	Remark         string `json:"remark"`
	Error          string `json:"error,omitempty"`
}

// AutoTestRequest triggers a batch or single auto test.
type AutoTestRequest struct {
	CollectionID          uint   `json:"collection_id" binding:"required"`
	EndpointIDs           []uint `json:"endpoint_ids"`
	BaseURL               string `json:"base_url"`
	ProjectName           string `json:"project_name"`
	Remark                string `json:"remark"`
	ThreadCount           int    `json:"thread_count"`
	Timeout               int    `json:"timeout"`
	EnableSensitiveDetect bool   `json:"enable_sensitive_detect"`
	CustomHeaders         string `json:"custom_headers"`
}

// SensitivePattern defines a pattern for sensitive information detection
type SensitivePattern struct {
	Name    string
	Pattern string
}

// Common sensitive patterns
var sensitivePatterns = []SensitivePattern{
	{Name: "手机号", Pattern: `1[3-9]\d{9}`},
	{Name: "身份证", Pattern: `[1-9]\d{5}(18|19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]`},
	{Name: "邮箱", Pattern: `[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`},
	{Name: "银行卡", Pattern: `[1-9]\d{15,18}`},
	{Name: "密码字段", Pattern: `(?i)(password|passwd|pwd|secret|token|api_key|apikey|access_token|auth)["']?\s*[:=]\s*["']?[^"'\s,}{]+`},
	{Name: "私钥", Pattern: `-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----`},
	{Name: "JWT", Pattern: `eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/]*`},
	{Name: "IP地址", Pattern: `\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`},
	{Name: "内网IP", Pattern: `\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`},
}

// ReplayRequest triggers a manual resend (repeater-like).
type ReplayRequest struct {
	EndpointID uint                   `json:"endpoint_id" binding:"required"`
	URL        string                 `json:"url"`
	Method     string                 `json:"method"`
	Headers    map[string]string      `json:"headers"`
	Query      map[string]interface{} `json:"query_params"`
	PathParams map[string]interface{} `json:"path_params"`
	Body       interface{}            `json:"body"`
	Remark     string                 `json:"remark"`
	BaseURL    string                 `json:"base_url"`
}

// ImportSwagger parses a swagger/openapi URL and stores endpoints.
// If auto_test is true, it will also execute tests on all endpoints.
func (h *SwaggerTesterHandler) ImportSwagger(c *gin.Context) {
	var req SwaggerImportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fmt.Printf("❌ Swagger导入: 请求体解析失败: %v\n", err)
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	fmt.Printf("📥 Swagger导入: URL=%s, BaseURL=%s\n", req.SwaggerURL, req.BaseURL)

	doc, specVersion, err := h.fetchSwaggerDocument(c.Request.Context(), req.SwaggerURL, req.CustomHeaders)
	if err != nil {
		fmt.Printf("❌ Swagger导入: 获取文档失败: %v\n", err)
		SendError(c, http.StatusBadRequest, err.Error(), "failed to fetch swagger document")
		return
	}

	fmt.Printf("✅ Swagger导入: 成功获取文档, 版本=%s\n", specVersion)

	baseURL := strings.TrimRight(req.BaseURL, "/")
	if baseURL == "" {
		baseURL = h.deriveBaseURL(doc, req.SwaggerURL)
	}

	endpoints, err := h.extractEndpoints(doc)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "failed to parse swagger document")
		return
	}

	title := h.stringField(doc, "title")
	if infoMap, ok := doc["info"].(map[string]interface{}); ok && title == "" {
		title = h.stringField(infoMap, "title")
	}
	if title == "" {
		title = "Swagger Import"
	}

	now := time.Now()
	userID := h.getUserIDFromContext(c)

	// If project_name is provided, create or find the project
	projectID := req.ProjectID
	if req.ProjectName != "" && projectID == nil {
		var project assets.Project
		// Try to find existing project by name
		if err := h.DB.Where("name = ?", req.ProjectName).First(&project).Error; err != nil {
			// Project not found, create new one
			project = assets.Project{
				Name:        req.ProjectName,
				Description: "通过 Swagger 导入自动创建",
				Status:      "active",
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			if err := h.DB.Create(&project).Error; err != nil {
				SendError(c, http.StatusInternalServerError, err.Error(), "failed to create project")
				return
			}
		}
		projectID = &project.ID
	}

	tx := h.DB.Begin()
	collection := models.SwaggerCollection{
		ProjectID:      projectID,
		Title:          title,
		SourceURL:      req.SwaggerURL,
		BaseURL:        baseURL,
		Version:        specVersion,
		TotalEndpoints: len(endpoints),
		CreatedBy:      userID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := tx.Create(&collection).Error; err != nil {
		tx.Rollback()
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to save swagger collection")
		return
	}

	var savedEndpoints []models.SwaggerEndpoint
	for _, ep := range endpoints {
		paramJSON, _ := json.Marshal(ep.Parameters)
		model := models.SwaggerEndpoint{
			CollectionID: collection.ID,
			ProjectID:    projectID,
			Path:         ep.Path,
			Method:       strings.ToUpper(ep.Method),
			Summary:      ep.Summary,
			Parameters:   string(paramJSON),
			Tested:       false,
			Remark:       "未测",
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := tx.Create(&model).Error; err != nil {
			tx.Rollback()
			SendError(c, http.StatusInternalServerError, err.Error(), "failed to save endpoints")
			return
		}
		savedEndpoints = append(savedEndpoints, model)
	}

	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to save swagger import")
		return
	}

	// If auto_test is enabled, execute tests on all endpoints (but don't mark as tested)
	if req.AutoTest {
		ctx := c.Request.Context()
		threadCount := req.ThreadCount
		if threadCount <= 0 {
			threadCount = 10
		}
		timeout := req.Timeout
		if timeout <= 0 {
			timeout = 10
		}

		// Execute tests with concurrency control (isImportAutoTest=true means don't mark as tested)
		h.executeTestsWithConcurrency(ctx, savedEndpoints, baseURL, "", threadCount, timeout, req.EnableSensitiveDetect, true, req.CustomHeaders)

		// Reload endpoints from database to get updated test results
		var updatedEndpoints []models.SwaggerEndpoint
		if err := h.DB.Where("collection_id = ?", collection.ID).Order("id asc").Find(&updatedEndpoints).Error; err == nil {
			savedEndpoints = updatedEndpoints
		}
	}

	// Build views
	views := make([]EndpointView, 0, len(savedEndpoints))
	for _, ep := range savedEndpoints {
		views = append(views, h.buildEndpointView(ep, collection.BaseURL))
	}

	SendSuccess(c, gin.H{
		"collection": collection,
		"endpoints":  views,
		"parameters": h.collectParameterIndex(views),
	}, "swagger 导入成功")
}

// executeTestsWithConcurrency runs tests with concurrency control
// isImportAutoTest: if true, don't mark endpoints as tested (used for initial import auto-test)
func (h *SwaggerTesterHandler) executeTestsWithConcurrency(ctx context.Context, endpoints []models.SwaggerEndpoint, baseURL string, remark string, threadCount int, timeout int, enableSensitiveDetect bool, isImportAutoTest bool, customHeaders string) {
	if threadCount <= 0 {
		threadCount = 10
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, threadCount)

	for _, ep := range endpoints {
		select {
		case <-ctx.Done():
			break
		default:
		}

		wg.Add(1)
		sem <- struct{}{} // acquire semaphore

		go func(endpoint models.SwaggerEndpoint) {
			defer wg.Done()
			defer func() { <-sem }() // release semaphore
			h.executeTestWithSensitiveDetect(ctx, endpoint, baseURL, remark, timeout, enableSensitiveDetect, isImportAutoTest, customHeaders)
		}(ep)
	}

	wg.Wait() // wait for all goroutines to finish
}

// executeTestWithSensitiveDetect sends one automatic request with sensitive info detection
// isImportAutoTest: if true, don't mark endpoint as tested (used for initial import auto-test)
func (h *SwaggerTesterHandler) executeTestWithSensitiveDetect(ctx context.Context, ep models.SwaggerEndpoint, baseURL string, remark string, timeout int, enableSensitiveDetect bool, isImportAutoTest bool, customHeaders string) SwaggerTestResult {
	params, _ := h.decodeParams(ep.Parameters)

	path := h.buildPathWithDefaults(ep.Path, params, nil)
	fullURL := h.combineURL(baseURL, path)

	queryValues, bodyPayload := h.buildDefaultPayload(params)
	if encoded := queryValues.Encode(); encoded != "" {
		if strings.Contains(fullURL, "?") {
			fullURL = fullURL + "&" + encoded
		} else {
			fullURL = fullURL + "?" + encoded
		}
	}

	var bodyReader io.Reader
	if bodyPayload != nil {
		bodyBytes, _ := json.Marshal(bodyPayload)
		bodyReader = bytes.NewReader(bodyBytes)
	}

	requestTimeout := time.Duration(timeout) * time.Second
	if requestTimeout <= 0 {
		requestTimeout = h.RequestTimeout
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, ep.Method, fullURL, bodyReader)
	if err != nil {
		return SwaggerTestResult{
			EndpointID: ep.ID,
			Path:       ep.Path,
			Method:     ep.Method,
			Status:     0,
			Error:      err.Error(),
		}
	}
	// 应用自定义请求头
	h.applyCustomHeaders(req, customHeaders)
	if bodyPayload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	start := time.Now()
	resp, err := h.do(req)
	latency := time.Since(start).Milliseconds()

	payloadRecord := map[string]interface{}{
		"url":    fullURL,
		"method": ep.Method,
		"body":   bodyPayload,
		"query":  queryValues,
	}
	payloadJSON, _ := json.Marshal(payloadRecord)

	// For import auto-test, don't mark as tested; keep remark as "未测"
	updateFields := map[string]interface{}{
		"last_latency_ms":      latency,
		"last_request_payload": string(payloadJSON),
		"updated_at":           time.Now(),
	}
	if !isImportAutoTest {
		updateFields["tested"] = true
		updateFields["remark"] = chooseRemark(remark, ep.Remark)
	}

	result := SwaggerTestResult{
		EndpointID: ep.ID,
		Path:       ep.Path,
		Method:     ep.Method,
		Status:     0,
		LatencyMs:  latency,
		Remark:     chooseRemark(remark, ep.Remark),
	}

	if err != nil {
		updateFields["last_status"] = 0
		updateFields["last_response_preview"] = err.Error()
		h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", ep.ID).Updates(updateFields)
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, 1024*1024)
	respBytes, _ := io.ReadAll(limited)
	responseStr := string(respBytes)

	updateFields["last_status"] = resp.StatusCode
	updateFields["last_response_length"] = len(respBytes)
	updateFields["last_response_preview"] = responseStr

	// Detect sensitive information if enabled
	if enableSensitiveDetect {
		leakInfo := h.detectSensitiveInfo(responseStr)
		if leakInfo != "" {
			updateFields["leak_info"] = leakInfo
		}
	}

	h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", ep.ID).Updates(updateFields)

	// Auto-extract and save parameters from JSON response
	h.autoSaveParamsFromResponse(ep.CollectionID, ep.ID, responseStr)

	result.Status = resp.StatusCode
	result.ResponseLength = len(respBytes)
	return result
}

// detectSensitiveInfo checks response for sensitive information patterns
func (h *SwaggerTesterHandler) detectSensitiveInfo(response string) string {
	var detected []string

	for _, pattern := range sensitivePatterns {
		re, err := regexp.Compile(pattern.Pattern)
		if err != nil {
			continue
		}
		if re.MatchString(response) {
			detected = append(detected, pattern.Name)
		}
	}

	if len(detected) > 0 {
		return strings.Join(detected, ",")
	}
	return ""
}

// applyCustomHeaders parses and applies custom headers to the request
// Format: "Header-Name: value" per line
func (h *SwaggerTesterHandler) applyCustomHeaders(req *http.Request, customHeaders string) {
	// 默认 User-Agent
	defaultUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	hasUA := false

	if customHeaders != "" {
		lines := strings.Split(customHeaders, "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			colonIdx := strings.Index(line, ":")
			if colonIdx > 0 {
				key := strings.TrimSpace(line[:colonIdx])
				value := strings.TrimSpace(line[colonIdx+1:])
				if key != "" && value != "" {
					req.Header.Set(key, value)
					if strings.EqualFold(key, "User-Agent") {
						hasUA = true
					}
				}
			}
		}
	}

	// 如果没有设置 User-Agent，使用默认值
	if !hasUA {
		req.Header.Set("User-Agent", defaultUA)
	}
}

// ListCollections returns recent swagger collections.
func (h *SwaggerTesterHandler) ListCollections(c *gin.Context) {
	var collections []models.SwaggerCollection
	query := h.DB.Order("updated_at desc").Limit(20)

	if projectIDStr := c.Query("project_id"); projectIDStr != "" {
		if pid, err := strconv.Atoi(projectIDStr); err == nil {
			query = query.Where("project_id = ?", pid)
		}
	}

	if err := query.Find(&collections).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to load collections")
		return
	}

	SendSuccess(c, gin.H{
		"items": collections,
		"total": len(collections),
	}, "ok")
}

// DeleteCollection deletes a swagger collection and all its endpoints.
func (h *SwaggerTesterHandler) DeleteCollection(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid collection id")
		return
	}

	var collection models.SwaggerCollection
	if err := h.DB.First(&collection, id).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "collection not found")
		return
	}

	// 开始事务
	tx := h.DB.Begin()

	// 删除所有关联的端点
	if err := tx.Where("collection_id = ?", id).Delete(&models.SwaggerEndpoint{}).Error; err != nil {
		tx.Rollback()
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to delete endpoints")
		return
	}

	// 删除集合
	if err := tx.Delete(&collection).Error; err != nil {
		tx.Rollback()
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to delete collection")
		return
	}

	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to commit transaction")
		return
	}

	SendSuccess(c, gin.H{
		"deleted_collection_id": id,
	}, "collection deleted successfully")
}

// ListEndpoints returns endpoints for a collection (latest by default).
func (h *SwaggerTesterHandler) ListEndpoints(c *gin.Context) {
	var collection models.SwaggerCollection

	projectIDStr := c.Query("project_id")
	collectionIDStr := c.Query("collection_id")

	switch {
	case collectionIDStr != "":
		id, err := strconv.Atoi(collectionIDStr)
		if err != nil {
			SendError(c, http.StatusBadRequest, err.Error(), "invalid collection_id")
			return
		}
		if err := h.DB.First(&collection, id).Error; err != nil {
			SendError(c, http.StatusNotFound, err.Error(), "collection not found")
			return
		}
	case projectIDStr != "":
		if pid, err := strconv.Atoi(projectIDStr); err == nil {
			if err := h.DB.Where("project_id = ?", pid).Order("updated_at desc").First(&collection).Error; err != nil {
				// 项目没有 swagger 导入，返回空列表
				SendSuccess(c, gin.H{
					"collection": nil,
					"endpoints":  []EndpointView{},
					"parameters": []string{},
				}, "no swagger import for project")
				return
			}
		} else {
			SendError(c, http.StatusBadRequest, err.Error(), "invalid project_id")
			return
		}
	default:
		if err := h.DB.Order("updated_at desc").First(&collection).Error; err != nil {
			// 没有任何 swagger 导入，返回空列表
			SendSuccess(c, gin.H{
				"collection": nil,
				"endpoints":  []EndpointView{},
				"parameters": []string{},
			}, "no swagger import found")
			return
		}
	}

	var endpoints []models.SwaggerEndpoint
	if err := h.DB.Where("collection_id = ?", collection.ID).Order("id asc").Find(&endpoints).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to load endpoints")
		return
	}

	views := make([]EndpointView, 0, len(endpoints))
	for _, ep := range endpoints {
		views = append(views, h.buildEndpointView(ep, collection.BaseURL))
	}

	SendSuccess(c, gin.H{
		"collection": collection,
		"endpoints":  views,
		"parameters": h.collectParameterIndex(views),
	}, "ok")
}

// GetEndpoint returns single endpoint detail for repeater.
func (h *SwaggerTesterHandler) GetEndpoint(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid endpoint id")
		return
	}

	var endpoint models.SwaggerEndpoint
	if err := h.DB.First(&endpoint, id).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "endpoint not found")
		return
	}

	var collection models.SwaggerCollection
	if err := h.DB.First(&collection, endpoint.CollectionID).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "collection not found")
		return
	}

	view := h.buildEndpointView(endpoint, collection.BaseURL)
	view.LastRequestPayload = endpoint.LastRequestPayload
	view.LastResponsePreview = endpoint.LastResponsePreview

	SendSuccess(c, gin.H{
		"collection": collection,
		"endpoint":   view,
	}, "ok")
}

// UpdateEndpoint updates endpoint fields (like remark).
func (h *SwaggerTesterHandler) UpdateEndpoint(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid endpoint id")
		return
	}

	var req struct {
		Remark *string `json:"remark"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	var endpoint models.SwaggerEndpoint
	if err := h.DB.First(&endpoint, id).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "endpoint not found")
		return
	}

	updateFields := map[string]interface{}{
		"updated_at": time.Now(),
	}
	if req.Remark != nil {
		updateFields["remark"] = *req.Remark
	}

	if err := h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", id).Updates(updateFields).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to update endpoint")
		return
	}

	// Reload endpoint
	if err := h.DB.First(&endpoint, id).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to reload endpoint")
		return
	}

	var collection models.SwaggerCollection
	if err := h.DB.First(&collection, endpoint.CollectionID).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "collection not found")
		return
	}

	view := h.buildEndpointView(endpoint, collection.BaseURL)
	SendSuccess(c, gin.H{
		"endpoint": view,
	}, "endpoint updated")
}

// AutoTest runs automatic requests using default values.
func (h *SwaggerTesterHandler) AutoTest(c *gin.Context) {
	var req AutoTestRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	var collection models.SwaggerCollection
	if err := h.DB.First(&collection, req.CollectionID).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "collection not found")
		return
	}

	// Handle project name - create or find project if provided
	if req.ProjectName != "" && collection.ProjectID == nil {
		now := time.Now()
		var project assets.Project
		// Try to find existing project by name
		if err := h.DB.Where("name = ?", req.ProjectName).First(&project).Error; err != nil {
			// Project not found, create new one
			project = assets.Project{
				Name:        req.ProjectName,
				Description: "通过 Swagger Check 自动创建",
				Status:      "active",
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			if err := h.DB.Create(&project).Error; err != nil {
				SendError(c, http.StatusInternalServerError, err.Error(), "failed to create project")
				return
			}
		}
		// Update collection with project_id
		collection.ProjectID = &project.ID
		h.DB.Model(&collection).Update("project_id", project.ID)

		// Update all endpoints in this collection with project_id
		h.DB.Model(&models.SwaggerEndpoint{}).Where("collection_id = ?", collection.ID).Update("project_id", project.ID)
	}

	baseURL := strings.TrimRight(req.BaseURL, "/")
	if baseURL == "" {
		baseURL = collection.BaseURL
	}

	endpointQuery := h.DB.Where("collection_id = ?", collection.ID)
	if len(req.EndpointIDs) > 0 {
		endpointQuery = endpointQuery.Where("id in ?", req.EndpointIDs)
	}

	var endpoints []models.SwaggerEndpoint
	if err := endpointQuery.Find(&endpoints).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to load endpoints")
		return
	}

	ctx := c.Request.Context()
	threadCount := req.ThreadCount
	if threadCount <= 0 {
		threadCount = 10
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 10
	}

	// Execute tests with concurrency control (isAutoTest=true means don't mark as tested)
	// Only manual replay should mark as tested
	h.executeTestsWithConcurrency(ctx, endpoints, baseURL, req.Remark, threadCount, timeout, req.EnableSensitiveDetect, true, req.CustomHeaders)

	// Reload endpoints to get updated results
	var updatedEndpoints []models.SwaggerEndpoint
	if err := h.DB.Where("collection_id = ?", collection.ID).Order("id asc").Find(&updatedEndpoints).Error; err == nil {
		endpoints = updatedEndpoints
	}

	// Build views with leak_info
	views := make([]EndpointView, 0, len(endpoints))
	for _, ep := range endpoints {
		views = append(views, h.buildEndpointView(ep, baseURL))
	}

	SendSuccess(c, gin.H{
		"collection_id": collection.ID,
		"base_url":      baseURL,
		"endpoints":     views,
	}, "auto test finished")
}

// Replay executes a manual request with custom payload.
func (h *SwaggerTesterHandler) Replay(c *gin.Context) {
	var req ReplayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	var endpoint models.SwaggerEndpoint
	if err := h.DB.First(&endpoint, req.EndpointID).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "endpoint not found")
		return
	}

	var collection models.SwaggerCollection
	if err := h.DB.First(&collection, endpoint.CollectionID).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "collection not found")
		return
	}

	baseURL := strings.TrimRight(req.BaseURL, "/")
	if baseURL == "" {
		baseURL = collection.BaseURL
	}

	method := endpoint.Method
	if req.Method != "" {
		method = strings.ToUpper(req.Method)
	}

	// rebuild URL
	pathWithDefaults := endpoint.Path
	if len(req.PathParams) > 0 {
		paramObjs, _ := h.decodeParams(endpoint.Parameters)
		pathOverrides := map[string]string{}
		for k, v := range req.PathParams {
			pathOverrides[k] = fmt.Sprintf("%v", v)
		}
		pathWithDefaults = h.buildPathWithDefaults(endpoint.Path, paramObjs, pathOverrides)
	}

	fullURL := req.URL
	if fullURL == "" {
		fullURL = h.combineURL(baseURL, pathWithDefaults)
	}

	// query
	queryValues := url.Values{}
	for k, v := range req.Query {
		queryValues.Set(k, fmt.Sprintf("%v", v))
	}
	if encoded := queryValues.Encode(); encoded != "" {
		if strings.Contains(fullURL, "?") {
			fullURL = fullURL + "&" + encoded
		} else {
			fullURL = fullURL + "?" + encoded
		}
	}

	var bodyReader io.Reader
	var bodyPreview interface{}
	if req.Body != nil {
		bodyBytes, _ := json.Marshal(req.Body)
		bodyReader = bytes.NewReader(bodyBytes)
		bodyPreview = req.Body
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), h.RequestTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "failed to build request")
		return
	}
	httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
	if req.Body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := h.do(httpReq)
	latency := time.Since(start).Milliseconds()

	result := SwaggerTestResult{
		EndpointID:     endpoint.ID,
		Path:           endpoint.Path,
		Method:         method,
		Status:         0,
		LatencyMs:      latency,
		ResponseLength: 0,
		Remark:         req.Remark,
	}

	payloadRecord := map[string]interface{}{
		"url":         fullURL,
		"method":      method,
		"body":        bodyPreview,
		"query":       req.Query,
		"path_params": req.PathParams,
		"headers":     req.Headers,
	}
	payloadJSON, _ := json.Marshal(payloadRecord)

	updateFields := map[string]interface{}{
		"tested":               true,
		"remark":               chooseRemark(req.Remark, endpoint.Remark),
		"last_latency_ms":      latency,
		"last_request_payload": string(payloadJSON),
		"updated_at":           time.Now(),
	}

	if err != nil {
		updateFields["last_status"] = 0
		updateFields["last_response_preview"] = err.Error()
		h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", endpoint.ID).Updates(updateFields)
		result.Error = err.Error()
		SendSuccess(c, gin.H{
			"result": result,
		}, "replay completed with error")
		return
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, 1024*1024)
	respBytes, _ := io.ReadAll(limited)
	responseStr := string(respBytes)
	updateFields["last_status"] = resp.StatusCode
	updateFields["last_response_length"] = len(respBytes)
	updateFields["last_response_preview"] = responseStr
	h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", endpoint.ID).Updates(updateFields)

	// Auto-extract and save parameters from JSON response
	h.autoSaveParamsFromResponse(endpoint.CollectionID, endpoint.ID, responseStr)

	result.Status = resp.StatusCode
	result.ResponseLength = len(respBytes)

	SendSuccess(c, gin.H{
		"result":           result,
		"response_preview": responseStr,
	}, "replay completed")
}

// executeTest sends one automatic request and persists the result.
func (h *SwaggerTesterHandler) executeTest(ctx context.Context, ep models.SwaggerEndpoint, baseURL string, remark string) SwaggerTestResult {
	params, _ := h.decodeParams(ep.Parameters)

	path := h.buildPathWithDefaults(ep.Path, params, nil)
	fullURL := h.combineURL(baseURL, path)

	queryValues, bodyPayload := h.buildDefaultPayload(params)
	if encoded := queryValues.Encode(); encoded != "" {
		if strings.Contains(fullURL, "?") {
			fullURL = fullURL + "&" + encoded
		} else {
			fullURL = fullURL + "?" + encoded
		}
	}

	var bodyReader io.Reader
	if bodyPayload != nil {
		bodyBytes, _ := json.Marshal(bodyPayload)
		bodyReader = bytes.NewReader(bodyBytes)
	}

	ctx, cancel := context.WithTimeout(ctx, h.RequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, ep.Method, fullURL, bodyReader)
	if err != nil {
		return SwaggerTestResult{
			EndpointID: ep.ID,
			Path:       ep.Path,
			Method:     ep.Method,
			Status:     0,
			Error:      err.Error(),
		}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
	if bodyPayload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	start := time.Now()
	resp, err := h.do(req)
	latency := time.Since(start).Milliseconds()

	payloadRecord := map[string]interface{}{
		"url":    fullURL,
		"method": ep.Method,
		"body":   bodyPayload,
		"query":  queryValues,
	}
	payloadJSON, _ := json.Marshal(payloadRecord)

	updateFields := map[string]interface{}{
		"tested":               true,
		"remark":               chooseRemark(remark, ep.Remark),
		"last_latency_ms":      latency,
		"last_request_payload": string(payloadJSON),
		"updated_at":           time.Now(),
	}

	result := SwaggerTestResult{
		EndpointID: ep.ID,
		Path:       ep.Path,
		Method:     ep.Method,
		Status:     0,
		LatencyMs:  latency,
		Remark:     chooseRemark(remark, ep.Remark),
	}

	if err != nil {
		updateFields["last_status"] = 0
		updateFields["last_response_preview"] = err.Error()
		h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", ep.ID).Updates(updateFields)
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, 1024*1024)
	respBytes, _ := io.ReadAll(limited)
	updateFields["last_status"] = resp.StatusCode
	updateFields["last_response_length"] = len(respBytes)
	updateFields["last_response_preview"] = string(respBytes)
	h.DB.Model(&models.SwaggerEndpoint{}).Where("id = ?", ep.ID).Updates(updateFields)

	result.Status = resp.StatusCode
	result.ResponseLength = len(respBytes)
	return result
}

const swaggerImportUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

// newSwaggerImportTransport keeps Swagger/OpenAPI imports tolerant of real-world HTTPS
// targets that are picky about TLS/SNI, HTTP/2, gzip, and idle connection reuse.
func newSwaggerImportTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // allow internal/self-signed targets
			MinVersion:         tls.VersionTLS10,
			ServerName:         "", // net/http fills SNI from req.URL.Hostname(); keep visible for callers cloning profile
		},
	}
}

// fetchSwaggerDocument downloads and parses swagger/openapi (json or yaml).
func (h *SwaggerTesterHandler) fetchSwaggerDocument(ctx context.Context, swaggerURL string, customHeaders ...string) (map[string]interface{}, string, error) {
	doc, version, err := h.fetchSwaggerDocumentRecursive(ctx, strings.TrimSpace(swaggerURL), strings.Join(customHeaders, "\n"), 0)
	if err != nil {
		return nil, "", fmt.Errorf("获取 Swagger/OpenAPI 文档失败：%w", err)
	}
	return doc, version, nil
}

func (h *SwaggerTesterHandler) fetchSwaggerDocumentRecursive(ctx context.Context, swaggerURL string, customHeaders string, depth int) (map[string]interface{}, string, error) {
	if depth > 3 {
		return nil, "", fmt.Errorf("swagger 页面跳转层级过深")
	}
	if swaggerURL == "" {
		return nil, "", fmt.Errorf("swagger 地址为空")
	}
	urlCandidates := swaggerImportURLCandidates(swaggerURL)

	requestTimeout := h.RequestTimeout
	if requestTimeout <= 0 {
		requestTimeout = 25 * time.Second
	}

	var lastErr error
	maxAttempts := 3
	for candidateIndex, candidateURL := range urlCandidates {
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			attemptCtx, cancel := context.WithTimeout(ctx, requestTimeout)
			resp, body, finalURL, err := h.fetchSwaggerDocumentOnce(attemptCtx, candidateURL, customHeaders)
			cancel()
			if err != nil {
				lastErr = err
				if shouldRetrySwaggerFetch(err) && attempt < maxAttempts {
					time.Sleep(time.Duration(150*attempt+rand.Intn(80)) * time.Millisecond)
					continue
				}
				break
			}

			if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
				preview := strings.TrimSpace(string(bytes.TrimSpace(body)))
				if len(preview) > 240 {
					preview = preview[:240] + "..."
				}
				if preview == "" {
					preview = resp.Status
				}
				lastErr = fmt.Errorf("文档地址返回 HTTP %d（%s）", resp.StatusCode, preview)
				break
			}

			doc, specVersion, parseErr := parseSwaggerDocumentBody(body)
			if parseErr != nil {
				swaggerSpecURL, extractErr := extractSwaggerSpecURLFromHTML(body, finalURL)
				if extractErr != nil {
					lastErr = fmt.Errorf("文档不是有效 JSON/YAML，且无法从页面提取 Swagger 文档 URL：%v", parseErr)
					break
				}
				return h.fetchSwaggerDocumentRecursive(ctx, swaggerSpecURL, customHeaders, depth+1)
			}

			if specVersion == "" {
				swaggerSpecURL, extractErr := extractSwaggerSpecURLFromHTML(body, finalURL)
				if extractErr == nil {
					return h.fetchSwaggerDocumentRecursive(ctx, swaggerSpecURL, customHeaders, depth+1)
				}
				lastErr = fmt.Errorf("文档缺少 openapi/swagger 版本字段")
				break
			}

			return doc, specVersion, nil
		}

		if candidateIndex < len(urlCandidates)-1 && shouldRetrySwaggerFetch(lastErr) {
			time.Sleep(time.Duration(200+rand.Intn(120)) * time.Millisecond)
			continue
		}
	}

	return nil, "", lastErr
}

func (h *SwaggerTesterHandler) fetchSwaggerDocumentOnce(ctx context.Context, swaggerURL string, customHeaders string) (*http.Response, []byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, swaggerURL, nil)
	if err != nil {
		return nil, nil, swaggerURL, err
	}
	applySwaggerImportHeaders(req)
	h.applyCustomHeaders(req, customHeaders)
	if req.Header.Get("Accept-Encoding") == "" {
		req.Header.Set("Accept-Encoding", "gzip")
	}

	resp, err := h.do(req)
	if err != nil {
		return nil, nil, swaggerURL, normalizeSwaggerFetchError(swaggerURL, err)
	}
	defer resp.Body.Close()

	reader := resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return resp, nil, resp.Request.URL.String(), fmt.Errorf("gzip 解压失败：%w", err)
		}
		defer gz.Close()
		reader = gz
	}

	body, err := io.ReadAll(io.LimitReader(reader, 20*1024*1024))
	if err != nil {
		return resp, nil, resp.Request.URL.String(), normalizeSwaggerFetchError(resp.Request.URL.String(), err)
	}
	return resp, body, resp.Request.URL.String(), nil
}

func applySwaggerImportHeaders(req *http.Request) {
	req.Header.Set("User-Agent", swaggerImportUserAgent)
	req.Header.Set("Accept", "application/json, application/yaml, application/x-yaml, text/yaml, text/plain, */*")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Connection", "close")
	req.Close = true
	if req.Host == "" {
		req.Host = req.URL.Host
	}
}

func parseSwaggerDocumentBody(body []byte) (map[string]interface{}, string, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		if yamlErr := yaml.Unmarshal(body, &doc); yamlErr != nil {
			return nil, "", err
		}
	}

	specVersion := ""
	if v, ok := doc["openapi"]; ok {
		specVersion = fmt.Sprintf("%v", v)
	} else if v, ok := doc["swagger"]; ok {
		specVersion = fmt.Sprintf("%v", v)
	}
	return doc, specVersion, nil
}

func shouldRetrySwaggerFetch(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "eof") || strings.Contains(text, "connection reset") || strings.Contains(text, "unexpected end of file") || strings.Contains(text, "http2") {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func swaggerImportURLCandidates(rawURL string) []string {
	value := strings.TrimSpace(rawURL)
	if value == "" {
		return nil
	}
	candidates := []string{value}
	parsed, err := url.Parse(value)
	if err == nil && parsed.Scheme == "https" {
		httpURL := *parsed
		httpURL.Scheme = "http"
		candidates = append(candidates, httpURL.String())
	}
	return candidates
}

func normalizeSwaggerFetchError(swaggerURL string, err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "eof") {
		return fmt.Errorf("连接被目标站点提前关闭 EOF（已使用浏览器 User-Agent、SNI、gzip 和重试策略访问 %s）：%w", swaggerURL, err)
	}
	return err
}

func extractSwaggerSpecURLFromHTML(body []byte, pageURL string) (string, error) {
	html := string(body)
	lowerHTML := strings.ToLower(html)
	if !strings.Contains(lowerHTML, "swagger ui") && !strings.Contains(lowerHTML, "swaggeruibundle") {
		return "", fmt.Errorf("页面不是 swagger ui")
	}

	normalizedHTML := strings.NewReplacer(`\"`, `"`, `\\u0026#34;`, `"`, `\u0026#34;`, `"`).Replace(html)

	patterns := []*regexp.Regexp{
		regexp.MustCompile(`"urls"\s*:\s*\[\s*\{[^}]*"url"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"url"\s*:\s*"([^"]+swagger[^"]*\.(?:json|ya?ml))"`),
		regexp.MustCompile(`"url"\s*:\s*"([^"]+(?:api-docs|openapi|swagger(?:\.json|\.ya?ml)?)[^"]*)"`),
		regexp.MustCompile(`\burl\s*:\s*['"]([^'"]+(?:api-docs|openapi|swagger(?:\.json|\.ya?ml)?)[^'"]*)['"]`),
	}

	for _, pattern := range patterns {
		matches := pattern.FindStringSubmatch(normalizedHTML)
		if len(matches) != 2 {
			continue
		}

		rawURL := strings.TrimSpace(matches[1])
		if rawURL == "" {
			continue
		}

		resolvedURL, err := resolveSwaggerReferenceURL(pageURL, rawURL)
		if err == nil && resolvedURL != "" {
			return resolvedURL, nil
		}
	}

	return "", fmt.Errorf("未从 swagger ui 页面提取到文档 URL")
}

func resolveSwaggerReferenceURL(pageURL string, rawURL string) (string, error) {
	baseURL, err := url.Parse(pageURL)
	if err != nil {
		return "", err
	}

	refURL, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}

	return baseURL.ResolveReference(refURL).String(), nil
}

func (h *SwaggerTesterHandler) deriveBaseURL(doc map[string]interface{}, swaggerURL string) string {
	// 1. 优先使用 OpenAPI 3.x 的 servers 字段
	if servers, ok := doc["servers"].([]interface{}); ok && len(servers) > 0 {
		if srv, ok := servers[0].(map[string]interface{}); ok {
			if rawURL, ok := srv["url"].(string); ok && rawURL != "" {
				// 如果是完整 URL，直接使用
				if strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://") {
					return strings.TrimRight(rawURL, "/")
				}
				// 如果是相对路径，拼接 swagger URL 的 scheme 和 host
				if parsed, err := url.Parse(swaggerURL); err == nil {
					// 处理相对路径（以 / 开头）
					if strings.HasPrefix(rawURL, "/") {
						return strings.TrimRight(fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, rawURL), "/")
					}
					// 处理相对路径（不以 / 开头，需要拼接当前路径）
					basePath := parsed.Path
					if idx := strings.LastIndex(basePath, "/"); idx >= 0 {
						basePath = basePath[:idx]
					}
					return strings.TrimRight(fmt.Sprintf("%s://%s%s/%s", parsed.Scheme, parsed.Host, basePath, rawURL), "/")
				}
				return strings.TrimRight(rawURL, "/")
			}
		}
	}

	// 2. 使用 Swagger 2.0 的 host + schemes + basePath
	if host, ok := doc["host"].(string); ok && host != "" {
		scheme := "http"
		// 优先使用 https
		if schemes, ok := doc["schemes"].([]interface{}); ok && len(schemes) > 0 {
			// 如果有 https，优先使用 https
			for _, s := range schemes {
				if schemeStr, ok := s.(string); ok && schemeStr == "https" {
					scheme = "https"
					break
				}
			}
			// 如果没有 https，使用第一个
			if scheme == "http" {
				if s, ok := schemes[0].(string); ok && s != "" {
					scheme = s
				}
			}
		}
		basePath := ""
		if bp, ok := doc["basePath"].(string); ok {
			basePath = bp
		}
		return strings.TrimRight(fmt.Sprintf("%s://%s%s", scheme, host, basePath), "/")
	}

	// 3. 从 swagger URL 智能推导
	if parsed, err := url.Parse(swaggerURL); err == nil {
		// 常见的 Swagger 文档路径模式
		commonPaths := []string{
			"/swagger.json",
			"/swagger.yaml",
			"/openapi.json",
			"/openapi.yaml",
			"/v2/api-docs",
			"/v3/api-docs",
			"/api-docs",
			"/swagger/v1/swagger.json",
			"/swagger/v2/swagger.json",
			"/swagger/v3/swagger.json",
			"/docs/swagger.json",
			"/docs/openapi.json",
			"/api/swagger.json",
			"/api/openapi.json",
		}

		path := parsed.Path
		baseURL := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)

		// 尝试匹配常见路径模式并移除
		for _, commonPath := range commonPaths {
			if strings.HasSuffix(path, commonPath) {
				// 移除常见路径，保留前面的部分作为 basePath
				basePath := strings.TrimSuffix(path, commonPath)
				if basePath != "" {
					baseURL = fmt.Sprintf("%s%s", baseURL, basePath)
				}
				return strings.TrimRight(baseURL, "/")
			}
		}

		// 如果没有匹配到常见模式，尝试智能推导
		// 移除最后一个路径段（通常是文件名）
		if idx := strings.LastIndex(path, "/"); idx > 0 {
			basePath := path[:idx]
			// 如果路径包含 swagger、api-docs、openapi 等关键词，再往上一级
			lowerPath := strings.ToLower(basePath)
			if strings.Contains(lowerPath, "swagger") ||
				strings.Contains(lowerPath, "api-docs") ||
				strings.Contains(lowerPath, "openapi") ||
				strings.Contains(lowerPath, "docs") {
				if idx2 := strings.LastIndex(basePath, "/"); idx2 > 0 {
					basePath = basePath[:idx2]
				} else {
					basePath = ""
				}
			}
			if basePath != "" {
				baseURL = fmt.Sprintf("%s%s", baseURL, basePath)
			}
		}

		return strings.TrimRight(baseURL, "/")
	}

	return ""
}

func (h *SwaggerTesterHandler) extractEndpoints(doc map[string]interface{}) ([]SwaggerEndpointPayload, error) {
	paths, ok := doc["paths"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("paths section missing")
	}

	var endpoints []SwaggerEndpointPayload
	for pathKey, raw := range paths {
		pathItem, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}

		pathLevelParams := h.parseParametersFromArray(pathItem["parameters"], doc)

		for methodKey, opRaw := range pathItem {
			if !isHTTPMethod(methodKey) {
				continue
			}
			opObj, ok := opRaw.(map[string]interface{})
			if !ok {
				continue
			}

			params := append([]SwaggerParam{}, pathLevelParams...)
			params = append(params, h.parseParametersFromArray(opObj["parameters"], doc)...)
			params = append(params, h.parseRequestBodyParams(opObj, doc)...)

			summary := h.stringField(opObj, "summary")
			if summary == "" {
				summary = h.stringField(opObj, "operationId")
			}

			endpoints = append(endpoints, SwaggerEndpointPayload{
				Path:       pathKey,
				Method:     strings.ToUpper(methodKey),
				Summary:    summary,
				Parameters: h.mergeParamsByName(params),
			})
		}
	}

	return endpoints, nil
}

func (h *SwaggerTesterHandler) parseParametersFromArray(raw interface{}, doc map[string]interface{}) []SwaggerParam {
	arr, ok := raw.([]interface{})
	if !ok {
		return nil
	}

	var params []SwaggerParam
	for _, item := range arr {
		if obj, ok := item.(map[string]interface{}); ok {
			params = append(params, h.expandParameter(obj, doc)...)
		}
	}
	return params
}

func (h *SwaggerTesterHandler) parseRequestBodyParams(op map[string]interface{}, doc map[string]interface{}) []SwaggerParam {
	rb, ok := op["requestBody"].(map[string]interface{})
	if !ok {
		return nil
	}
	required := false
	if v, ok := rb["required"].(bool); ok {
		required = v
	}
	content, ok := rb["content"].(map[string]interface{})
	if !ok {
		return nil
	}

	for _, mediaRaw := range content {
		if media, ok := mediaRaw.(map[string]interface{}); ok {
			if schema, ok := media["schema"].(map[string]interface{}); ok {
				return h.extractSchemaParams("body", "body", schema, doc, required)
			}
		}
	}
	return nil
}

func (h *SwaggerTesterHandler) expandParameter(param map[string]interface{}, doc map[string]interface{}) []SwaggerParam {
	name := fmt.Sprintf("%v", param["name"])
	location := strings.ToLower(fmt.Sprintf("%v", param["in"]))
	required := false
	if v, ok := param["required"].(bool); ok {
		required = v
	}

	paramType := strings.ToLower(fmt.Sprintf("%v", param["type"]))

	if schema, ok := param["schema"].(map[string]interface{}); ok {
		return h.extractSchemaParams(name, location, schema, doc, required)
	}

	example := param["example"]
	if example == nil {
		example = param["default"]
	}
	if example == nil {
		example = h.defaultValueForType(paramType)
	}

	return []SwaggerParam{{
		Name:     name,
		In:       location,
		Type:     paramType,
		Required: required,
		Example:  example,
	}}
}

func (h *SwaggerTesterHandler) extractSchemaParams(name string, location string, schema map[string]interface{}, doc map[string]interface{}, required bool) []SwaggerParam {
	if schema == nil {
		return []SwaggerParam{{Name: fallbackName(name, "body"), In: location, Type: "object", Required: required}}
	}

	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		schema = h.resolveSchemaRef(ref, doc)
	}

	paramType := h.schemaType(schema)
	switch paramType {
	case "object", "":
		props, _ := schema["properties"].(map[string]interface{})
		requiredSet := map[string]bool{}
		if reqArr, ok := schema["required"].([]interface{}); ok {
			for _, item := range reqArr {
				requiredSet[fmt.Sprintf("%v", item)] = true
			}
		}

		var params []SwaggerParam
		for propName, raw := range props {
			if propSchema, ok := raw.(map[string]interface{}); ok {
				params = append(params, SwaggerParam{
					Name:     propName,
					In:       location,
					Type:     h.schemaType(propSchema),
					Required: requiredSet[propName],
					Example:  h.extractExample(propSchema),
				})
			}
		}

		if len(params) == 0 {
			params = append(params, SwaggerParam{
				Name:     fallbackName(name, "body"),
				In:       location,
				Type:     "object",
				Required: required,
				Example:  map[string]interface{}{},
			})
		}
		return params
	case "array":
		ex := h.extractExample(schema)
		if ex == nil {
			itemSchema, _ := schema["items"].(map[string]interface{})
			ex = []interface{}{h.defaultValueFromSchema(itemSchema)}
		}
		return []SwaggerParam{{
			Name:     fallbackName(name, "body"),
			In:       location,
			Type:     "array",
			Required: required,
			Example:  ex,
		}}
	default:
		return []SwaggerParam{{
			Name:     fallbackName(name, "body"),
			In:       location,
			Type:     paramType,
			Required: required,
			Example:  h.extractExample(schema),
		}}
	}
}

func (h *SwaggerTesterHandler) resolveSchemaRef(ref string, doc map[string]interface{}) map[string]interface{} {
	if !strings.HasPrefix(ref, "#/") {
		return map[string]interface{}{}
	}
	parts := strings.Split(ref, "/")
	current := interface{}(doc)
	for _, p := range parts[1:] {
		if m, ok := current.(map[string]interface{}); ok {
			current = m[p]
		}
	}
	if out, ok := current.(map[string]interface{}); ok {
		return out
	}
	return map[string]interface{}{}
}

func (h *SwaggerTesterHandler) schemaType(schema map[string]interface{}) string {
	if schema == nil {
		return ""
	}
	if t, ok := schema["type"].(string); ok {
		return strings.ToLower(t)
	}
	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		parts := strings.Split(ref, "/")
		return strings.ToLower(parts[len(parts)-1])
	}
	return ""
}

func (h *SwaggerTesterHandler) extractExample(schema map[string]interface{}) interface{} {
	if schema == nil {
		return nil
	}
	if ex, ok := schema["example"]; ok {
		return ex
	}
	if def, ok := schema["default"]; ok {
		return def
	}
	return h.defaultValueForType(h.schemaType(schema))
}

func (h *SwaggerTesterHandler) defaultValueFromSchema(schema map[string]interface{}) interface{} {
	if schema == nil {
		return "a"
	}
	if ex := h.extractExample(schema); ex != nil {
		return ex
	}
	return h.defaultValueForType(h.schemaType(schema))
}

func (h *SwaggerTesterHandler) defaultValueForType(t string) interface{} {
	switch strings.ToLower(t) {
	case "integer", "number", "int", "float", "double":
		return 1
	case "boolean", "bool":
		return true
	default:
		return "a"
	}
}

func (h *SwaggerTesterHandler) mergeParamsByName(params []SwaggerParam) []SwaggerParam {
	seen := map[string]SwaggerParam{}
	for _, p := range params {
		key := p.In + ":" + p.Name
		if _, ok := seen[key]; !ok {
			seen[key] = p
		}
	}
	out := make([]SwaggerParam, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func (h *SwaggerTesterHandler) collectParameterIndex(endpoints []EndpointView) []string {
	uniq := map[string]struct{}{}
	for _, ep := range endpoints {
		for _, p := range ep.Parameters {
			uniq[p.Name] = struct{}{}
		}
	}
	out := make([]string, 0, len(uniq))
	for name := range uniq {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (h *SwaggerTesterHandler) buildEndpointView(ep models.SwaggerEndpoint, baseURL string) EndpointView {
	params, _ := h.decodeParams(ep.Parameters)
	fullURL := h.combineURL(baseURL, ep.Path)

	return EndpointView{
		ID:                 ep.ID,
		CollectionID:       ep.CollectionID,
		ProjectID:          ep.ProjectID,
		Path:               ep.Path,
		Method:             ep.Method,
		Summary:            ep.Summary,
		Tested:             ep.Tested,
		Remark:             ep.Remark,
		Parameters:         params,
		LastStatus:         ep.LastStatus,
		LastLatencyMs:      ep.LastLatencyMs,
		LastResponseLength: ep.LastResponseLength,
		FullURL:            fullURL,
		UpdatedAt:          ep.UpdatedAt,
		LeakInfo:           ep.LeakInfo,
	}
}

func (h *SwaggerTesterHandler) decodeParams(paramJSON string) ([]SwaggerParam, error) {
	if paramJSON == "" {
		return nil, nil
	}
	var params []SwaggerParam
	if err := json.Unmarshal([]byte(paramJSON), &params); err != nil {
		return nil, err
	}
	return params, nil
}

func (h *SwaggerTesterHandler) buildPathWithDefaults(path string, params []SwaggerParam, overrides map[string]string) string {
	result := path
	for _, p := range params {
		if strings.ToLower(p.In) != "path" {
			continue
		}
		val := fmt.Sprintf("%v", h.defaultValueForType(p.Type))
		if p.Example != nil {
			val = fmt.Sprintf("%v", p.Example)
		}
		if overrides != nil {
			if ov, ok := overrides[p.Name]; ok {
				val = ov
			}
		}
		token := fmt.Sprintf("{%s}", p.Name)
		result = strings.ReplaceAll(result, token, val)
	}
	return result
}

func (h *SwaggerTesterHandler) buildDefaultPayload(params []SwaggerParam) (url.Values, interface{}) {
	query := url.Values{}
	bodyMap := map[string]interface{}{}
	var simpleBody interface{}

	for _, p := range params {
		value := p.Example
		if value == nil {
			value = h.defaultValueForType(p.Type)
		}

		switch strings.ToLower(p.In) {
		case "query":
			query.Set(p.Name, fmt.Sprintf("%v", value))
		case "body":
			if p.Name == "" || p.Name == "body" {
				simpleBody = value
			} else {
				bodyMap[p.Name] = value
			}
		}
	}

	if len(bodyMap) > 0 {
		return query, bodyMap
	}
	return query, simpleBody
}

func (h *SwaggerTesterHandler) combineURL(baseURL string, path string) string {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if baseURL == "" {
		return path
	}
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(path, "/")
}

func (h *SwaggerTesterHandler) stringField(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok {
		return fmt.Sprintf("%v", v)
	}
	return ""
}

func (h *SwaggerTesterHandler) getUserIDFromContext(c *gin.Context) uint {
	if raw, ok := c.Get("userID"); ok {
		if v, ok := raw.(uint); ok {
			return v
		}
	}
	return 0
}

func isHTTPMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

func fallbackName(name string, fallback string) string {
	if strings.TrimSpace(name) == "" {
		return fallback
	}
	return name
}

func chooseRemark(newRemark string, existing string) string {
	if strings.TrimSpace(newRemark) != "" {
		return newRemark
	}
	// 如果原来是 "未测" 或空，则更新为 "自动测试"
	if strings.TrimSpace(existing) == "" || existing == "未测" {
		return "自动测试"
	}
	return existing
}

// ========== Parameter History API ==========

// ParamHistoryRequest represents the request to save parameter history
type ParamHistoryRequest struct {
	CollectionID uint   `json:"collection_id"`
	EndpointID   uint   `json:"endpoint_id"`
	ParamName    string `json:"param_name" binding:"required"`
	ParamValue   string `json:"param_value"`
	ParamType    string `json:"param_type"`
	Source       string `json:"source"`
}

// ParamHistoryBatchRequest represents batch save request
type ParamHistoryBatchRequest struct {
	CollectionID uint `json:"collection_id"`
	EndpointID   uint `json:"endpoint_id"`
	Params       []struct {
		ParamName  string `json:"param_name"`
		ParamValue string `json:"param_value"`
		ParamType  string `json:"param_type"`
	} `json:"params"`
	Source string `json:"source"`
}

// SaveParamHistory saves a single parameter to history (supports multiple values per param, max 10)
func (h *SwaggerTesterHandler) SaveParamHistory(c *gin.Context) {
	var req ParamHistoryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	const maxValuesPerParam = 10
	now := time.Now()

	// Check if parameter already exists
	var existing models.SwaggerParamHistory
	result := h.DB.Where("collection_id = ? AND param_name = ?", req.CollectionID, req.ParamName).First(&existing)

	if result.Error == nil {
		// Update existing - add new value to the list
		var existingValues []string
		if existing.ParamValues != "" {
			json.Unmarshal([]byte(existing.ParamValues), &existingValues)
		}

		// Check if value already exists
		valueExists := false
		for _, v := range existingValues {
			if v == req.ParamValue {
				valueExists = true
				break
			}
		}

		if !valueExists {
			existingValues = append([]string{req.ParamValue}, existingValues...)
			if len(existingValues) > maxValuesPerParam {
				existingValues = existingValues[:maxValuesPerParam]
			}
			valuesJSON, _ := json.Marshal(existingValues)
			existing.ParamValues = string(valuesJSON)
		}
		existing.ParamType = req.ParamType
		existing.Source = req.Source
		existing.EndpointID = req.EndpointID
		existing.UpdatedAt = now
		if err := h.DB.Save(&existing).Error; err != nil {
			SendError(c, http.StatusInternalServerError, err.Error(), "failed to update parameter history")
			return
		}
		SendSuccess(c, gin.H{"param": existing}, "parameter history updated")
		return
	}

	// Create new with single value
	valuesJSON, _ := json.Marshal([]string{req.ParamValue})
	param := models.SwaggerParamHistory{
		CollectionID: req.CollectionID,
		EndpointID:   req.EndpointID,
		ParamName:    req.ParamName,
		ParamValues:  string(valuesJSON),
		ParamType:    req.ParamType,
		Source:       req.Source,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := h.DB.Create(&param).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to save parameter history")
		return
	}

	SendSuccess(c, gin.H{"param": param}, "parameter history saved")
}

// SaveParamHistoryBatch saves multiple parameters to history (supports multiple values per param, max 10)
func (h *SwaggerTesterHandler) SaveParamHistoryBatch(c *gin.Context) {
	var req ParamHistoryBatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	const maxValuesPerParam = 10
	now := time.Now()
	saved := 0
	updated := 0

	for _, p := range req.Params {
		if p.ParamName == "" {
			continue
		}

		var existing models.SwaggerParamHistory
		result := h.DB.Where("collection_id = ? AND param_name = ?", req.CollectionID, p.ParamName).First(&existing)

		if result.Error == nil {
			// Update existing - add new value to the list
			var existingValues []string
			if existing.ParamValues != "" {
				json.Unmarshal([]byte(existing.ParamValues), &existingValues)
			}

			valueExists := false
			for _, v := range existingValues {
				if v == p.ParamValue {
					valueExists = true
					break
				}
			}

			if !valueExists {
				existingValues = append([]string{p.ParamValue}, existingValues...)
				if len(existingValues) > maxValuesPerParam {
					existingValues = existingValues[:maxValuesPerParam]
				}
				valuesJSON, _ := json.Marshal(existingValues)
				existing.ParamValues = string(valuesJSON)
				existing.ParamType = p.ParamType
				existing.Source = req.Source
				existing.EndpointID = req.EndpointID
				existing.UpdatedAt = now
				h.DB.Save(&existing)
			}
			updated++
		} else {
			// Create new with single value
			valuesJSON, _ := json.Marshal([]string{p.ParamValue})
			param := models.SwaggerParamHistory{
				CollectionID: req.CollectionID,
				EndpointID:   req.EndpointID,
				ParamName:    p.ParamName,
				ParamValues:  string(valuesJSON),
				ParamType:    p.ParamType,
				Source:       req.Source,
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			h.DB.Create(&param)
			saved++
		}
	}

	SendSuccess(c, gin.H{
		"saved":   saved,
		"updated": updated,
		"total":   saved + updated,
	}, "parameter history batch saved")
}

// GetParamHistory returns parameter history for a collection
func (h *SwaggerTesterHandler) GetParamHistory(c *gin.Context) {
	collectionIDStr := c.Query("collection_id")
	if collectionIDStr == "" {
		SendError(c, http.StatusBadRequest, "missing collection_id", "collection_id is required")
		return
	}

	collectionID, err := strconv.Atoi(collectionIDStr)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid collection_id")
		return
	}

	var params []models.SwaggerParamHistory
	query := h.DB.Where("collection_id = ?", collectionID).Order("updated_at desc")

	// Optional filter by param name
	if paramName := c.Query("param_name"); paramName != "" {
		query = query.Where("param_name LIKE ?", "%"+paramName+"%")
	}

	// Optional limit (default: no limit, return all params)
	if limitStr := c.Query("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			query = query.Limit(l)
		}
	}

	if err := query.Find(&params).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to load parameter history")
		return
	}

	SendSuccess(c, gin.H{
		"params": params,
		"total":  len(params),
	}, "ok")
}

// DeleteParamHistory deletes a parameter from history
func (h *SwaggerTesterHandler) DeleteParamHistory(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid parameter id")
		return
	}

	if err := h.DB.Delete(&models.SwaggerParamHistory{}, id).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "failed to delete parameter history")
		return
	}

	SendSuccess(c, gin.H{"deleted_id": id}, "parameter history deleted")
}

// ClearParamHistory clears all parameter history for a collection
func (h *SwaggerTesterHandler) ClearParamHistory(c *gin.Context) {
	collectionIDStr := c.Param("collection_id")
	collectionID, err := strconv.Atoi(collectionIDStr)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid collection_id")
		return
	}

	result := h.DB.Where("collection_id = ?", collectionID).Delete(&models.SwaggerParamHistory{})
	if result.Error != nil {
		SendError(c, http.StatusInternalServerError, result.Error.Error(), "failed to clear parameter history")
		return
	}

	SendSuccess(c, gin.H{
		"collection_id": collectionID,
		"deleted_count": result.RowsAffected,
	}, "parameter history cleared")
}

// autoSaveParamsFromResponse extracts parameters from JSON response and saves to database
// Each param_name can store up to 10 different values
func (h *SwaggerTesterHandler) autoSaveParamsFromResponse(collectionID uint, endpointID uint, responseStr string) {
	if responseStr == "" {
		return
	}

	// Try to parse as JSON
	var jsonData interface{}
	if err := json.Unmarshal([]byte(responseStr), &jsonData); err != nil {
		return // Not valid JSON, skip
	}

	// Extract parameters recursively
	params := h.extractParamsFromJSON(jsonData, "", 0)
	if len(params) == 0 {
		return
	}

	now := time.Now()
	const maxValuesPerParam = 10

	for _, p := range params {
		// Check if parameter already exists
		var existing models.SwaggerParamHistory
		result := h.DB.Where("collection_id = ? AND param_name = ?", collectionID, p.Name).First(&existing)

		if result.Error == nil {
			// Update existing - add new value to the list (max 10 values)
			var existingValues []string
			if existing.ParamValues != "" {
				json.Unmarshal([]byte(existing.ParamValues), &existingValues)
			}

			// Check if value already exists
			valueExists := false
			for _, v := range existingValues {
				if v == p.Value {
					valueExists = true
					break
				}
			}

			if !valueExists {
				// Add new value at the beginning
				existingValues = append([]string{p.Value}, existingValues...)
				// Keep only the latest 10 values
				if len(existingValues) > maxValuesPerParam {
					existingValues = existingValues[:maxValuesPerParam]
				}
				valuesJSON, _ := json.Marshal(existingValues)
				existing.ParamValues = string(valuesJSON)
				existing.ParamType = p.Type
				existing.EndpointID = endpointID
				existing.UpdatedAt = now
				h.DB.Save(&existing)
			}
		} else {
			// Create new with single value
			valuesJSON, _ := json.Marshal([]string{p.Value})
			param := models.SwaggerParamHistory{
				CollectionID: collectionID,
				EndpointID:   endpointID,
				ParamName:    p.Name,
				ParamValues:  string(valuesJSON),
				ParamType:    p.Type,
				Source:       "response_body",
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			h.DB.Create(&param)
		}
	}
}

// extractedParam represents a parameter extracted from JSON
type extractedParam struct {
	Name  string
	Value string
	Type  string
}

// extractParamsFromJSON extracts first-level key-value pairs from JSON
// Only extracts simple values (string, number, boolean), not nested objects/arrays
// This ensures clean parameter names like "fid", "orderType", "contractCity"
func (h *SwaggerTesterHandler) extractParamsFromJSON(data interface{}, prefix string, depth int) []extractedParam {
	var params []extractedParam
	if data == nil {
		return params
	}

	switch v := data.(type) {
	case map[string]interface{}:
		for key, val := range v {
			// Only use the key itself, not nested path
			paramName := key

			switch typedVal := val.(type) {
			case map[string]interface{}:
				// For nested objects, recursively extract but keep simple key names
				for innerKey, innerVal := range typedVal {
					// Only extract simple values from nested objects
					if !h.isComplexType(innerVal) {
						params = append(params, extractedParam{
							Name:  innerKey,
							Value: fmt.Sprintf("%v", innerVal),
							Type:  h.getJSONType(innerVal),
						})
					}
				}
			case []interface{}:
				// For arrays, extract values from first few items
				for i, item := range typedVal {
					if i >= 3 {
						break
					}
					if itemMap, ok := item.(map[string]interface{}); ok {
						for innerKey, innerVal := range itemMap {
							if !h.isComplexType(innerVal) {
								params = append(params, extractedParam{
									Name:  innerKey,
									Value: fmt.Sprintf("%v", innerVal),
									Type:  h.getJSONType(innerVal),
								})
							}
						}
					}
				}
			default:
				// Simple value - add directly
				params = append(params, extractedParam{
					Name:  paramName,
					Value: fmt.Sprintf("%v", val),
					Type:  h.getJSONType(val),
				})
			}
		}
	case []interface{}:
		// For top-level arrays, extract from first few items
		for i, item := range v {
			if i >= 3 {
				break
			}
			if itemMap, ok := item.(map[string]interface{}); ok {
				for key, val := range itemMap {
					if !h.isComplexType(val) {
						params = append(params, extractedParam{
							Name:  key,
							Value: fmt.Sprintf("%v", val),
							Type:  h.getJSONType(val),
						})
					}
				}
			}
		}
	}

	return params
}

// isComplexType checks if a value is a complex type (object or array)
func (h *SwaggerTesterHandler) isComplexType(val interface{}) bool {
	switch val.(type) {
	case map[string]interface{}, []interface{}:
		return true
	default:
		return false
	}
}

// getJSONType returns the type name for a JSON value
func (h *SwaggerTesterHandler) getJSONType(val interface{}) string {
	switch val.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	default:
		return "unknown"
	}
}
