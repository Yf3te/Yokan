package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	defaultICPQueryTargetTimeout = 90 * time.Second
	minICPQueryTargetTimeout     = 30 * time.Second
	maxICPQueryTargetTimeout     = 180 * time.Second
	maxICPQueryRequestTimeout    = 8 * time.Hour
)

// ICPHandler ICP备案查询处理器
type ICPHandler struct {
	TaskClient *taskqueue.TaskClient // 🔥 asynq 任务客户端
	DB         *gorm.DB              // 🔥 数据库
}

func NewICPHandler() *ICPHandler {
	return &ICPHandler{}
}

type ICPQueryRequest struct {
	Query       string `json:"query" binding:"required"`
	QueryType   string `json:"query_type"` // auto | company | domain | icp_number
	Concurrency int    `json:"concurrency"`
	Timeout     int    `json:"timeout"` // 单目标超时（秒）
	SearchMode  string `json:"search_mode"`
}

type ICPQueryResponse struct {
	Success bool         `json:"success"`
	Message string       `json:"message"`
	Data    ICPQueryData `json:"data"`
}

type ICPQueryData struct {
	Targets       []string                  `json:"targets"`
	TotalDomains  int                       `json:"total_domains"`
	Records       []services.ICPQueryRecord `json:"records"`
	Domains       []string                  `json:"domains"`
	Duration      string                    `json:"duration"`
	FailedTargets []string                  `json:"failed_targets,omitempty"`
	Errors        map[string]string         `json:"errors,omitempty"`
	Partial       bool                      `json:"partial,omitempty"`
	Warning       string                    `json:"warning,omitempty"`
}

// Query 执行ICP备案查询。
// 为了与工具管理中的增强 ICP 查询保持一致，这里直接同步执行并返回结果，
// 避免依赖额外 worker 时出现 handler not found。
func (h *ICPHandler) Query(c *gin.Context) {
	var req ICPQueryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}

	targets := services.SplitICPQueryTargets(req.Query)
	if len(targets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "查询内容不能为空"})
		return
	}
	if len(targets) > 80 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "单次 ICP 查询最多 80 个目标，请分批执行"})
		return
	}

	if req.Concurrency <= 0 {
		req.Concurrency = 3
	}
	if req.Concurrency > 5 {
		req.Concurrency = 5
	}

	timeout := defaultICPQueryTargetTimeout
	if req.Timeout > 0 {
		timeout = time.Duration(req.Timeout) * time.Second
	}
	if timeout < minICPQueryTargetTimeout {
		timeout = minICPQueryTargetTimeout
	}
	if timeout > maxICPQueryTargetTimeout {
		timeout = maxICPQueryTargetTimeout
	}
	totalTimeout := calculateICPQueryTotalTimeout(timeout, len(targets))
	ctx, cancel := context.WithTimeout(c.Request.Context(), totalTimeout)
	defer cancel()

	result, err := services.RunICPQuery(ctx, services.ICPQueryOptions{
		Query:       req.Query,
		QueryType:   req.QueryType,
		Concurrency: req.Concurrency,
		Timeout:     timeout,
		SearchMode:  req.SearchMode,
	})
	if err != nil && result == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "ICP 查询失败", "error": err.Error()})
		return
	}

	message := fmt.Sprintf("ICP查询完成，共 %d 个目标，发现 %d 个域名", len(result.Targets), result.TotalDomains)
	if err != nil {
		message = fmt.Sprintf("ICP查询部分完成，共 %d 个目标，发现 %d 个域名，%d 个目标未完成", len(result.Targets), result.TotalDomains, len(result.FailedTargets))
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": message,
		"data":    result,
	})
}

// calculateICPQueryTotalTimeout converts the user-facing single-target timeout
// into a request-level budget for the synchronous HTTP handler. The extra
// per-target unit is reserved for scheduling/aggregation overhead.
func calculateICPQueryTotalTimeout(perTarget time.Duration, targetCount int) time.Duration {
	if perTarget <= 0 {
		perTarget = 30 * time.Second
	}
	if targetCount < 1 {
		targetCount = 1
	}
	total := perTarget * time.Duration(targetCount+1)
	if total > maxICPQueryRequestTimeout {
		return maxICPQueryRequestTimeout
	}
	return total
}
