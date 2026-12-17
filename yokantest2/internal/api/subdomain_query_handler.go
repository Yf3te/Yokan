package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yokantest2/internal/assets"
	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// SubdomainQueryHandler 子域名查询处理器
type SubdomainQueryHandler struct {
	db         *gorm.DB
	TaskClient *taskqueue.TaskClient // 🔥 asynq 任务客户端
}

func NewSubdomainQueryHandler(db *gorm.DB) *SubdomainQueryHandler {
	return &SubdomainQueryHandler{db: db}
}

type SubdomainQueryReq struct {
	Domains          string `json:"domains" binding:"required"`
	Timeout          int    `json:"timeout"`
	Threads          int    `json:"threads"`
	UseBrute         bool   `json:"use_brute"`          // DNS字典爆破
	UseJSCrawl       bool   `json:"use_js_crawl"`       // JS/Header爬取
	UseZoneTransfer  bool   `json:"use_zone_transfer"`  // DNS区域传送
	UsePermutation   bool   `json:"use_permutation"`    // 排列变异
	FilterWildcard   bool   `json:"filter_wildcard"`    // 泛解析过滤
	UseHeaderMining  bool   `json:"use_header_mining"`  // HTTP响应头深度挖掘
	UseSearchDorking bool   `json:"use_search_dorking"` // 搜索引擎 dorking
}

type SubdomainQueryResp struct {
	Success bool                   `json:"success"`
	Message string                 `json:"message"`
	Data    SubdomainQueryRespData `json:"data"`
}

type SubdomainQueryRespData struct {
	Domains  []string            `json:"domains"`
	Results  map[string][]string `json:"results"`
	Total    int                 `json:"total"`
	Duration string              `json:"duration"`
}

// Query 执行子域名查询（异步，通过 asynq + Redis 队列）
func (h *SubdomainQueryHandler) Query(c *gin.Context) {
	var req SubdomainQueryReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 300
	}
	threads := req.Threads
	if threads <= 0 {
		threads = 50
	}

	// 解析多域名
	domains := assets.NormalizeDomainInputs(req.Domains)
	if len(domains) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请输入有效域名"})
		return
	}

	// 生成异步任务 ID
	asyncTaskID := uuid.New().String()

	// 创建 DB 记录
	h.db.Create(&models.AsyncTask{
		ID:     asyncTaskID,
		Type:   taskqueue.TypeSubdomainQuery,
		Status: "pending",
	})

	// 构建载荷并入队
	payload, _ := json.Marshal(taskqueue.SubdomainQueryPayload{
		TaskID:           asyncTaskID,
		Domains:          domains,
		Timeout:          timeout,
		Threads:          threads,
		UseBrute:         req.UseBrute,
		UseJSCrawl:       req.UseJSCrawl,
		UseZoneTransfer:  req.UseZoneTransfer,
		UsePermutation:   req.UsePermutation,
		FilterWildcard:   req.FilterWildcard,
		UseHeaderMining:  req.UseHeaderMining,
		UseSearchDorking: req.UseSearchDorking,
	})

	if h.TaskClient != nil {
		_, err := h.TaskClient.EnqueueTask(taskqueue.TypeSubdomainQuery, payload,
			asynq.MaxRetry(0),
			asynq.Timeout(time.Duration(timeout)*time.Second+5*time.Minute),
			asynq.Queue("critical"),
		)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "任务入队失败", "error": err.Error()})
			return
		}
	}

	taskqueue.SetTaskStatus(asyncTaskID, taskqueue.TypeSubdomainQuery, "pending", 0, "等待执行")
	taskqueue.SetTaskMetrics(asyncTaskID, map[string]interface{}{
		"status":            "pending",
		"progress":          0,
		"total_domains":     len(domains),
		"completed_domains": 0,
		"total_found":       0,
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("子域名查询任务已提交，共 %d 个域名", len(domains)),
		"task_id": asyncTaskID,
	})
}

// GetTaskResults 基于 cursor 分页获取子域名结果
func (h *SubdomainQueryHandler) GetTaskResults(c *gin.Context) {
	taskID := strings.TrimSpace(c.Param("task_id"))
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "缺少 task_id"})
		return
	}

	limit := 100
	if rawLimit := strings.TrimSpace(c.DefaultQuery("limit", "100")); rawLimit != "" {
		parsedLimit, err := strconv.Atoi(rawLimit)
		if err != nil || parsedLimit <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "limit 参数无效"})
			return
		}
		if parsedLimit > 500 {
			parsedLimit = 500
		}
		limit = parsedLimit
	}

	var afterID uint64
	if rawAfter := strings.TrimSpace(c.Query("after_id")); rawAfter != "" {
		parsedAfter, err := strconv.ParseUint(rawAfter, 10, 64)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "after_id 参数无效"})
			return
		}
		afterID = parsedAfter
	}

	rootDomain := strings.ToLower(strings.TrimSpace(c.Query("domain")))

	baseQuery := h.db.Model(&models.SubdomainQueryResult{}).Where("task_id = ?", taskID)
	if rootDomain != "" {
		baseQuery = baseQuery.Where("root_domain = ?", rootDomain)
	}
	if afterID > 0 {
		baseQuery = baseQuery.Where("id > ?", afterID)
	}

	var total int64
	countQuery := h.db.Model(&models.SubdomainQueryResult{}).Where("task_id = ?", taskID)
	if rootDomain != "" {
		countQuery = countQuery.Where("root_domain = ?", rootDomain)
	}
	if err := countQuery.Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "统计结果失败", "error": err.Error()})
		return
	}

	var rows []models.SubdomainQueryResult
	if err := baseQuery.Order("id ASC").Limit(limit + 1).Find(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "查询结果失败", "error": err.Error()})
		return
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	var nextCursor *uint64
	if len(rows) > 0 {
		lastID := rows[len(rows)-1].ID
		nextCursor = &lastID
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"items":       rows,
			"limit":       limit,
			"after_id":    afterID,
			"next_cursor": nextCursor,
			"has_more":    hasMore,
			"total":       total,
			"domain":      rootDomain,
		},
	})
}
