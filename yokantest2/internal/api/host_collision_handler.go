package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// HostCollisionHandler handles host collision detection
type HostCollisionHandler struct {
	HTTPClient *http.Client
	TaskClient *taskqueue.TaskClient // 🔥 asynq 任务客户端
	Inspector  *asynq.Inspector      // 🔥 任务取消 / 检查
	DB         *gorm.DB              // 🔥 数据库
}

// NewHostCollisionHandler creates a new handler
func NewHostCollisionHandler() *HostCollisionHandler {
	baseTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 不跟随重定向
		},
	}
	if err != nil {
		client = utils.NewFailingHTTPClient(10*time.Second, fmt.Errorf("Host碰撞代理配置无效: %w", err))
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &HostCollisionHandler{
		HTTPClient: client,
	}
}

// HostCollisionRequest represents the scan request
type HostCollisionRequest struct {
	IPs         []string `json:"ips" binding:"required"`
	Hosts       []string `json:"hosts" binding:"required"`
	Protocol    string   `json:"protocol"` // http, https, both
	ThreadCount int      `json:"thread_count"`
	Timeout     int      `json:"timeout"` // seconds
}

// HostCollisionResult represents a single collision check result
type HostCollisionResult struct {
	IP      string `json:"ip"`
	Host    string `json:"host"`
	Status  int    `json:"status"`
	Length  int    `json:"length"`
	Title   string `json:"title"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

// HostCollisionResponse represents the scan response
type HostCollisionResponse struct {
	Results      []HostCollisionResult `json:"results"`
	Total        int                   `json:"total"`
	SuccessCount int                   `json:"success_count"`
	FailCount    int                   `json:"fail_count"`
}

// Scan performs host collision detection（异步，通过 asynq + Redis 队列）
func (h *HostCollisionHandler) Scan(c *gin.Context) {
	var req HostCollisionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	if len(req.IPs) == 0 {
		SendError(c, http.StatusBadRequest, "IPs required", "请提供IP地址列表")
		return
	}
	if len(req.Hosts) == 0 {
		SendError(c, http.StatusBadRequest, "Hosts required", "请提供Host域名列表")
		return
	}

	asyncTaskID := uuid.New().String()

	if h.DB != nil {
		h.DB.Create(&models.AsyncTask{
			ID: asyncTaskID, Type: taskqueue.TypeHostCollision, Status: "pending",
		})
	}

	rawReq, _ := json.Marshal(req)
	payload, _ := json.Marshal(taskqueue.HostCollisionPayload{
		TaskID:     asyncTaskID,
		RawRequest: rawReq,
	})

	if h.TaskClient != nil {
		_, err := h.TaskClient.EnqueueTask(taskqueue.TypeHostCollision, payload,
			asynq.MaxRetry(0), asynq.Timeout(10*time.Minute), asynq.Queue("default"),
		)
		if err != nil {
			SendError(c, http.StatusInternalServerError, err.Error(), "任务入队失败")
			return
		}
	}

	taskqueue.SetTaskStatus(asyncTaskID, taskqueue.TypeHostCollision, "pending", 0, "等待执行")

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Host碰撞检测任务已提交",
		"task_id": asyncTaskID,
	})
}

// CancelTask stops a running host-collision task through asynq inspector.
func (h *HostCollisionHandler) CancelTask(c *gin.Context) {
	taskID := c.Param("task_id")
	if taskID == "" {
		SendError(c, http.StatusBadRequest, "task_id required", "缺少任务ID")
		return
	}

	if h.Inspector == nil {
		SendError(c, http.StatusServiceUnavailable, "inspector not configured", "取消能力未初始化")
		return
	}

	if err := h.Inspector.CancelProcessing(taskID); err != nil {
		if h.DB != nil {
			var task models.AsyncTask
			if dbErr := h.DB.Where("id = ?", taskID).First(&task).Error; dbErr == nil {
				if task.Status == "completed" || task.Status == "failed" || task.Status == "cancelled" {
					c.JSON(http.StatusOK, gin.H{
						"success": true,
						"message": fmt.Sprintf("任务已处于 %s 状态", task.Status),
						"task_id": taskID,
						"status":  task.Status,
					})
					return
				}
			}
		}
		SendError(c, http.StatusConflict, err.Error(), "任务取消失败")
		return
	}

	if h.DB != nil {
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", taskID).
			Updates(map[string]interface{}{"status": "cancelled", "message": "用户取消", "error": "用户取消"})
	}
	taskqueue.SetTaskStatus(taskID, taskqueue.TypeHostCollision, "cancelled", 0, "用户取消")

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Host碰撞检测任务已取消",
		"task_id": taskID,
	})
}

// checkCollision performs a single collision check
func (h *HostCollisionHandler) checkCollision(proto, ip, host string, timeout time.Duration) HostCollisionResult {
	result := HostCollisionResult{
		IP:      proto + "://" + ip,
		Host:    host,
		Status:  0,
		Length:  0,
		Title:   "",
		Success: false,
	}

	url := proto + "://" + ip + "/"

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	req.Host = host
	req.Header.Set("Host", host)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Connection", "close")

	resp, err := h.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			result.Error = "超时"
		} else {
			result.Error = err.Error()
		}
		return result
	}
	defer resp.Body.Close()

	// 读取响应体（限制大小）
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024)) // 最多1MB
	if err != nil {
		result.Error = "读取响应失败"
		return result
	}

	result.Status = resp.StatusCode
	result.Length = len(body)
	result.Title = extractTitle(string(body))
	result.Success = resp.StatusCode >= 200 && resp.StatusCode < 400

	return result
}

// extractTitle extracts the title from HTML
func extractTitle(html string) string {
	re := regexp.MustCompile(`(?i)<title[^>]*>([^<]*)</title>`)
	matches := re.FindStringSubmatch(html)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

// SingleCheck performs a single host collision check (for testing)
func (h *HostCollisionHandler) SingleCheck(c *gin.Context) {
	var req struct {
		URL     string            `json:"url" binding:"required"`
		Host    string            `json:"host"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		Timeout int               `json:"timeout"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "invalid request body")
		return
	}

	timeout := time.Duration(req.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	method := req.Method
	if method == "" {
		method = "GET"
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, nil)
	if err != nil {
		SendError(c, http.StatusBadRequest, err.Error(), "failed to create request")
		return
	}

	// 设置 Host
	if req.Host != "" {
		httpReq.Host = req.Host
		httpReq.Header.Set("Host", req.Host)
	}

	// 设置默认 UA
	httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")

	// 设置自定义 headers
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := h.HTTPClient.Do(httpReq)
	if err != nil {
		SendSuccess(c, gin.H{
			"status": 0,
			"length": 0,
			"title":  "",
			"error":  err.Error(),
		}, "request failed")
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))

	SendSuccess(c, gin.H{
		"status": resp.StatusCode,
		"length": len(body),
		"title":  extractTitle(string(body)),
	}, "ok")
}
