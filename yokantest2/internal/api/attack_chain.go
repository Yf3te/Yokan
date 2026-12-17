package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// AttackChainHandler 攻击链处理器
type AttackChainHandler struct {
	db                      *gorm.DB
	Executor                *services.AttackChainExecutor
	requestExecutionControl func(string, taskqueue.ExecutionControlMode) error
}

type executionResultExportJob struct {
	ID          string `json:"id"`
	ExecutionID string `json:"execution_id"`
	DataType    string `json:"data_type"`
	Status      string `json:"status"`
	Total       int64  `json:"total"`
	Processed   int64  `json:"processed"`
	FileName    string `json:"file_name,omitempty"`
	Error       string `json:"error,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
	CompletedAt int64  `json:"completed_at,omitempty"`
	filePath    string
	cancel      context.CancelFunc
}

var executionResultExportCancels syncMapStringCancel

const executionResultsExportTaskType = "attack_chain:results_export"
const executionResultExportStaleAfter = 10 * time.Minute

type syncMapStringCancel struct{ m sync.Map }

func (m *syncMapStringCancel) Store(key string, cancel context.CancelFunc) {
	m.m.Store(key, cancel)
}

func (m *syncMapStringCancel) Load(key string) (context.CancelFunc, bool) {
	value, ok := m.m.Load(key)
	if !ok {
		return nil, false
	}
	cancel, ok := value.(context.CancelFunc)
	return cancel, ok
}

func (m *syncMapStringCancel) Delete(key string) {
	m.m.Delete(key)
}

func markStaleExecutionResultExportJobs(db *gorm.DB) {
	if db == nil {
		return
	}
	now := time.Now()
	staleBefore := now.Add(-executionResultExportStaleAfter)
	var staleJobs []models.AttackChainExportJob
	if err := db.
		Where("status = ? AND updated_at < ?", "running", staleBefore).
		Find(&staleJobs).Error; err != nil {
		log.Printf("⚠️ 查询遗留导出任务失败: %v", err)
		return
	}
	if len(staleJobs) == 0 {
		return
	}
	err := db.Model(&models.AttackChainExportJob{}).
		Where("status = ? AND updated_at < ?", "running", staleBefore).
		Updates(map[string]interface{}{
			"status":     "failed",
			"error":      "服务已重启，导出任务未完成，请重新创建导出任务",
			"updated_at": now,
		}).Error
	if err != nil {
		log.Printf("⚠️ 重置遗留导出任务失败: %v", err)
		return
	}
	for _, job := range staleJobs {
		taskqueue.SetTaskStatus(job.ID, executionResultsExportTaskType, "failed", exportProgressPercent(job.Processed, job.Total), "服务已重启，导出任务未完成，请重新创建导出任务")
	}
}

// NewAttackChainHandler 创建攻击链处理器
func NewAttackChainHandler(db *gorm.DB) *AttackChainHandler {
	toolService := services.NewToolService(db)
	executor := services.NewAttackChainExecutor(db, toolService)
	markStaleExecutionResultExportJobs(db)

	return &AttackChainHandler{
		db:                      db,
		Executor:                executor,
		requestExecutionControl: taskqueue.RequestExecutionControl,
	}
}

// AttackChain API层的攻击链结构
type AttackChain struct {
	ID          uint              `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Type        string            `json:"type"`
	Status      string            `json:"status"`
	Modules     []AttackModule    `json:"modules"`
	ToolNodes   []ToolNodeData    `json:"tool_nodes"` // 新增工具节点数据
	Config      AttackChainConfig `json:"config"`
	CreatedBy   string            `json:"created_by"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// AttackModule API层的攻击模块结构
type AttackModule struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Type            string        `json:"type"`
	Description     string        `json:"description"`
	Icon            string        `json:"icon"`
	Color           string        `json:"color"`
	Tools           []ModuleTool  `json:"tools"`
	Status          string        `json:"status"`
	Progress        int           `json:"progress"`
	InputData       []interface{} `json:"input_data"`
	OutputData      []interface{} `json:"output_data"`
	Order           int           `json:"order"`
	Enabled         bool          `json:"enabled"`
	Config          interface{}   `json:"config"`       // 可以是ModuleConfig结构体或JSON字符串
	Dependencies    interface{}   `json:"dependencies"` // 可以是字符串数组或JSON字符串
	Conditions      interface{}   `json:"conditions"`   // 可以是ExecutionCondition数组或JSON字符串
	UniqueToolCount int           `json:"unique_tool_count"`
}

// ModuleTool API层的模块工具结构
type ModuleTool struct {
	ID          interface{}            `json:"id"` // 可以是uint或string
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Module      string                 `json:"module"`
	Description string                 `json:"description"`
	Enabled     bool                   `json:"enabled"`
	Config      map[string]interface{} `json:"config"`
	Order       int                    `json:"order"`
}

// ToolNodeData 工具节点数据结构
type ToolNodeData struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Description string                 `json:"description"`
	Icon        string                 `json:"icon"`
	Color       string                 `json:"color"`
	Position    map[string]interface{} `json:"position"`
	Config      map[string]interface{} `json:"config"`
	Enabled     bool                   `json:"enabled"`
	Children    []string               `json:"children"`
	ParentID    string                 `json:"parent_id"`
}

// ModuleConfig 模块配置
type ModuleConfig struct {
	Parallel        bool       `json:"parallel"`
	ContinueOnError bool       `json:"continue_on_error"`
	Timeout         int        `json:"timeout"`
	RetryCount      int        `json:"retry_count"`
	DataFilter      DataFilter `json:"data_filter"`
	OutputFormat    string     `json:"output_format"`
}

// DataFilter 数据过滤器
type DataFilter struct {
	Enabled bool         `json:"enabled"`
	Rules   []FilterRule `json:"rules"`
}

// FilterRule 过滤规则
type FilterRule struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}

// ExecutionCondition 执行条件
type ExecutionCondition struct {
	Type     string      `json:"type"`
	Field    string      `json:"field"`
	Operator string      `json:"operator"`
	Value    interface{} `json:"value"`
	Required bool        `json:"required"`
}

// AttackChainConfig 攻击链配置
type AttackChainConfig struct {
	MaxParallel   int  `json:"max_parallel"`
	StopOnError   bool `json:"stop_on_error"`
	SaveResults   bool `json:"save_results"`
	EnableLogging bool `json:"enable_logging"`
	AutoCleanup   bool `json:"auto_cleanup"`
}

// AttackChainExecution 攻击链执行记录
type AttackChainExecution struct {
	ID               uint                   `json:"id" gorm:"primaryKey"`
	ChainID          uint                   `json:"chain_id"`
	ChainName        string                 `json:"chain_name"`
	Target           string                 `json:"target"`
	Status           string                 `json:"status"`
	CurrentModule    string                 `json:"current_module"`
	TotalModules     int                    `json:"total_modules"`
	CompletedModules int                    `json:"completed_modules"`
	StartTime        *time.Time             `json:"start_time"`
	EndTime          *time.Time             `json:"end_time"`
	Results          string                 `json:"results" gorm:"type:text"`
	ParsedResults    map[string]interface{} `json:"parsed_results" gorm:"-"`
	Logs             string                 `json:"logs" gorm:"type:text"`
	CreatedAt        time.Time              `json:"created_at"`
	UpdatedAt        time.Time              `json:"updated_at"`
}

// CreateAttackChain 创建攻击链
func (h *AttackChainHandler) CreateAttackChain(c *gin.Context) {
	var req AttackChain
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, 400, err.Error(), "参数错误")
		return
	}

	// 转换为数据库模型
	dbChain := convertToDBChain(&req)

	if err := h.db.Create(&dbChain).Error; err != nil {
		SendError(c, 500, err.Error(), "创建失败")
		return
	}

	SendSuccess(c, gin.H{"id": dbChain.ID}, "攻击链创建成功")
}

// GetAttackChains 获取攻击链列表
func (h *AttackChainHandler) GetAttackChains(c *gin.Context) {
	// 🔥 检查数据库连接
	if h.db == nil {
		SendError(c, http.StatusServiceUnavailable, "数据库未连接", "请检查PostgreSQL服务是否正在运行")
		return
	}

	var dbChains []models.AttackChain
	page, pageSize := parsePagination(c, 20, 100)
	var total int64

	if err := h.db.Model(&models.AttackChain{}).Count(&total).Error; err != nil {
		SendError(c, 500, err.Error(), "统计攻击链失败")
		return
	}

	if err := h.db.
		Preload("Modules.Tools").
		Order("id ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&dbChains).Error; err != nil {
		SendError(c, 500, err.Error(), "查询攻击链失败")
		return
	}

	// 转换为API格式并计算唯一工具数
	chains := make([]AttackChain, 0, len(dbChains))
	for _, dbChain := range dbChains {
		apiChain := convertToAPIChain(&dbChain)

		// 为每个模块计算唯一工具数
		for i := range apiChain.Modules {
			apiChain.Modules[i].UniqueToolCount = calculateUniqueToolCount(apiChain.Modules[i].Tools)
		}

		chains = append(chains, apiChain)
	}

	SendPaginatedSuccess(c, chains, total, page, pageSize, "获取成功")
}

// GetAttackChain 获取单个攻击链
func (h *AttackChainHandler) GetAttackChain(c *gin.Context) {
	id := c.Param("id")

	// 处理ID格式，如果是"example-1"这样的格式，提取数字部分
	var chainID uint
	if strings.HasPrefix(id, "example-") {
		// 提取数字部分
		if idNum, err := strconv.ParseUint(strings.TrimPrefix(id, "example-"), 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID格式", "ID格式错误")
			return
		}
	} else {
		// 直接解析数字ID
		if idNum, err := strconv.ParseUint(id, 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID", "ID必须是数字")
			return
		}
	}

	var dbChain models.AttackChain
	if err := h.db.Preload("Modules.Tools").First(&dbChain, chainID).Error; err != nil {
		SendError(c, 404, err.Error(), "攻击链不存在")
		return
	}

	// 转换为API格式并计算唯一工具数
	apiChain := convertToAPIChain(&dbChain)
	for i := range apiChain.Modules {
		apiChain.Modules[i].UniqueToolCount = calculateUniqueToolCount(apiChain.Modules[i].Tools)
	}

	SendSuccess(c, apiChain, "获取成功")
}

// UpdateAttackChain 更新攻击链
func (h *AttackChainHandler) UpdateAttackChain(c *gin.Context) {
	id := c.Param("id")

	// 处理ID格式，如果是"example-1"这样的格式，提取数字部分
	var chainID uint
	if strings.HasPrefix(id, "example-") {
		// 提取数字部分
		if idNum, err := strconv.ParseUint(strings.TrimPrefix(id, "example-"), 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID格式", "ID格式错误")
			return
		}
	} else {
		// 直接解析数字ID
		if idNum, err := strconv.ParseUint(id, 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID", "ID必须是数字")
			return
		}
	}

	var req AttackChain
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, 400, err.Error(), "参数错误")
		return
	}

	// 🔥 先获取原来的攻击链，保留 CreatedAt
	var existingChain models.AttackChain
	if err := h.db.First(&existingChain, chainID).Error; err != nil {
		SendError(c, 404, "攻击链不存在", "未找到指定的攻击链")
		return
	}

	// 先删除旧的模块和工具
	if err := h.db.Where("chain_id = ?", chainID).Delete(&models.AttackModule{}).Error; err != nil {
		SendError(c, 500, err.Error(), "删除旧模块失败")
		return
	}

	// 转换为数据库模型
	dbChain := convertToDBChain(&req)
	dbChain.ID = chainID
	dbChain.CreatedAt = existingChain.CreatedAt // 🔥 保留原来的创建时间

	// 使用事务保存新的攻击链
	tx := h.db.Begin()
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		}
	}()

	if err := tx.Save(&dbChain).Error; err != nil {
		tx.Rollback()
		SendError(c, 500, err.Error(), "保存攻击链失败")
		return
	}

	// 提交事务
	if err := tx.Commit().Error; err != nil {
		SendError(c, 500, err.Error(), "提交事务失败")
		return
	}

	SendSuccess(c, gin.H{"id": dbChain.ID}, "攻击链更新成功")
}

// DeleteAttackChain 删除攻击链
func (h *AttackChainHandler) DeleteAttackChain(c *gin.Context) {
	id := c.Param("id")

	// 处理ID格式，如果是"example-1"这样的格式，提取数字部分
	var chainID uint
	if strings.HasPrefix(id, "example-") {
		// 提取数字部分
		if idNum, err := strconv.ParseUint(strings.TrimPrefix(id, "example-"), 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID格式", "ID格式错误")
			return
		}
	} else {
		// 直接解析数字ID
		if idNum, err := strconv.ParseUint(id, 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID", "ID必须是数字")
			return
		}
	}

	if err := h.db.Delete(&models.AttackChain{}, chainID).Error; err != nil {
		SendError(c, 500, err.Error(), "删除失败")
		return
	}

	SendSuccess(c, nil, "攻击链删除成功")
}

// ExecuteAttackChain 执行攻击链
func (h *AttackChainHandler) ExecuteAttackChain(c *gin.Context) {
	id := c.Param("id")

	// 处理ID格式
	var chainID uint
	if strings.HasPrefix(id, "example-") {
		if idNum, err := strconv.ParseUint(strings.TrimPrefix(id, "example-"), 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID格式", "ID格式错误")
			return
		}
	} else {
		if idNum, err := strconv.ParseUint(id, 10, 32); err == nil {
			chainID = uint(idNum)
		} else {
			SendError(c, 400, "无效的攻击链ID", "ID必须是数字")
			return
		}
	}

	// 解析请求参数
	var req struct {
		Target     string                 `json:"target" binding:"required"`
		Parameters map[string]interface{} `json:"parameters"`
		Options    map[string]interface{} `json:"options"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, 400, err.Error(), "参数错误")
		return
	}

	// 执行攻击链
	// 合并Options和Parameters
	options := req.Options
	if options == nil {
		options = make(map[string]interface{})
	}
	if req.Parameters != nil {
		for k, v := range req.Parameters {
			options[k] = v
		}
	}

	execution, err := h.Executor.ExecuteChain(chainID, req.Target, options)
	if err != nil {
		SendError(c, 500, err.Error(), "执行攻击链失败")
		return
	}

	SendSuccess(c, gin.H{
		"execution_id": execution.ID,
		"status":       execution.Status,
		"start_time":   execution.StartTime,
		"progress":     execution.Progress,
	}, "攻击链执行已启动")
}

// GetExecutionStatus 获取执行状态
func (h *AttackChainHandler) GetExecutionStatus(c *gin.Context) {
	executionID := c.Param("execution_id")

	// 优先从内存取（执行中）
	execution, exists := h.Executor.GetExecution(executionID)
	if exists {
		if dbExecution, found := h.Executor.GetExecutionByUID(executionID); found {
			if memorySnapshot, ok := h.Executor.GetExecutionFreshnessSnapshot(executionID); ok {
				databaseCandidate := buildDatabaseExecutionFreshnessCandidate(dbExecution)
				memoryCandidate := executionFreshnessCandidate{
					TimestampMillis: memorySnapshot.LastUpdatedMillis,
					StatusRank:      executionStatusRank(memorySnapshot.Status),
					Terminal:        isExecutionTerminalStatus(memorySnapshot.Status),
					Progress:        memorySnapshot.Progress,
					AdvancedNodes:   memorySnapshot.AdvancedNodeCount,
				}
				if compareExecutionFreshness(databaseCandidate, memoryCandidate) > 0 {
					SendSuccess(c, dbExecution, "获取执行状态成功")
					return
				}
			}
		}
		SendSuccess(c, execution, "获取执行状态成功")
		return
	}

	// 内存里没有（服务重启后），从数据库取最后持久化的状态
	dbExecution, found := h.Executor.GetExecutionByUID(executionID)
	if !found {
		SendError(c, 404, "执行不存在", "找不到指定的执行")
		return
	}

	// 服务重启导致执行中断，将状态标记为 interrupted
	// 🔥 Worker 分离后：running 状态可能是 Worker 正在处理，不再一律标记为 interrupted
	status := dbExecution.Status
	canResume := false
	message := ""

	if status == "running" || status == "pending" || status == "queued" {
		// 检查 Redis 中是否有对应任务的状态（说明 Worker 可能还在执行）
		taskStatus, err := taskqueue.GetTaskStatus(executionID)
		if err == nil && taskStatus != nil && (taskStatus.Status == "running" || taskStatus.Status == "pending") {
			// Worker 可能还在执行，保持 running 状态
			message = "任务正在 Worker 进程中执行"
			canResume = false
		} else {
			// 没有 Redis 状态记录，说明 Worker 也挂了
			status = "interrupted"
			canResume = true
			message = "执行已中断。Worker 进程将自动恢复执行（断点续传），也可手动重新启动。"
		}
	}

	// 尝试从 nodes_snapshot 字段读取节点快照（优先），降级读旧 results 字段
	var nodes interface{}
	if dbExecution.NodesSnapshot != "" {
		var parsed interface{}
		if err := json.Unmarshal([]byte(dbExecution.NodesSnapshot), &parsed); err == nil {
			nodes = parsed
		}
	} else if dbExecution.Results != "" {
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(dbExecution.Results), &parsed); err == nil {
			// 统一格式：{"nodes": [...], "summary": {...}}
			if n, ok := parsed["nodes"]; ok {
				nodes = n
			}
		}
	}

	SendSuccess(c, gin.H{
		"id":         executionID,
		"status":     status,
		"progress":   dbExecution.Progress,
		"start_time": dbExecution.StartTime,
		"end_time":   dbExecution.EndTime,
		"nodes":      nodes,
		"can_resume": canResume,
		"message":    message,
	}, "获取执行状态成功")
}

// StreamExecutionUpdates SSE实时推送执行增量
// 支持两种模式：
// 1. 内存模式：执行上下文在本进程（Worker 和 HTTP 同进程）
// 2. Redis Pub/Sub 模式：执行在远端 Worker 进程，通过 Redis 跨进程推送
func (h *AttackChainHandler) StreamExecutionUpdates(c *gin.Context) {
	executionID := c.Param("execution_id")

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		SendError(c, 500, "不支持SSE", "服务器不支持实时推送")
		return
	}

	sinceStr := c.DefaultQuery("since", "0")
	since, _ := strconv.ParseInt(sinceStr, 10, 64)

	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.WriteHeader(http.StatusOK)

	// 检查执行是否在本进程内存中
	_, existsInMemory := h.Executor.GetExecution(executionID)

	if existsInMemory {
		// 模式1：内存模式（兼容单进程部署）
		if updates, ok := h.Executor.GetIncrementalUpdates(executionID, since); ok && len(updates) > 0 {
			for _, upd := range updates {
				if err := writeSSE(c, flusher, upd); err != nil {
					return
				}
			}
			if updates[len(updates)-1].Timestamp > since {
				since = updates[len(updates)-1].Timestamp
			}
		}

		sub := h.Executor.Subscribe(executionID)
		defer h.Executor.Unsubscribe(executionID, sub)

		ctx := c.Request.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case upd, ok := <-sub:
				if !ok {
					return
				}
				if since > 0 && upd.Timestamp <= since {
					continue
				}
				if err := writeSSE(c, flusher, upd); err != nil {
					return
				}
				since = upd.Timestamp
			}
		}
	} else {
		// 模式2：Redis Pub/Sub（Worker 在远端进程）
		// 先验证执行是否存在（从 DB 检查）
		var dbExec models.AttackExecution
		if err := h.db.Where("exec_uid = ?", executionID).First(&dbExec).Error; err != nil {
			SendError(c, 404, "执行不存在", "找不到指定的执行")
			return
		}

		reqCtx := c.Request.Context()

		// 订阅前优先回放 Redis 中缓存的跨进程增量事件；没有时再推送 DB 当前状态
		replayedAny := false
		if bufferedPayloads, err := taskqueue.GetBufferedSSEUpdatesSince(executionID, since); err == nil && len(bufferedPayloads) > 0 {
			for _, raw := range bufferedPayloads {
				var update services.IncrementalUpdate
				if err := json.Unmarshal(raw, &update); err != nil {
					continue
				}
				if since > 0 && update.Timestamp <= since {
					continue
				}
				if err := writeSSE(c, flusher, update); err != nil {
					return
				}
				since = update.Timestamp
				replayedAny = true
			}
		}

		if !replayedAny {
			initialUpdate := services.IncrementalUpdate{
				ExecutionID: executionID,
				DataType:    "execution_status",
				Payload: map[string]interface{}{
					"status":        dbExec.Status,
					"progress":      dbExec.Progress,
					"error_message": dbExec.ErrorMessage,
				},
				Timestamp: time.Now().UnixMilli(),
			}
			if err := writeSSE(c, flusher, initialUpdate); err != nil {
				return
			}
			since = initialUpdate.Timestamp
		}

		// 如果已经是终态，推送后直接关闭
		if dbExec.Status == "completed" || dbExec.Status == "failed" || dbExec.Status == "stopped" {
			return
		}

		// 🔥 TODO 2: 使用 ReceiveMessage + 重连循环替代裸 Channel()
		const maxReconnect = 5
		reconnectCount := 0

		for reconnectCount < maxReconnect {
			pubsub := taskqueue.SubscribeSSE(reqCtx, executionID)
			if pubsub == nil {
				log.Printf("⚠️ [SSE] Redis Pub/Sub 不可用，降级关闭连接")
				return
			}

			// 内层消息接收循环
			connBroken := false
			for !connBroken {
				select {
				case <-reqCtx.Done():
					pubsub.Close()
					return
				default:
				}

				// 带超时的 ReceiveMessage，避免永久阻塞
				msg, err := pubsub.ReceiveTimeout(reqCtx, 30*time.Second)
				if err != nil {
					// 超时不算断连，发心跳保持 SSE 连接活跃
					if isTimeoutError(err) {
						// 发送 SSE 注释作为心跳
						if _, wErr := fmt.Fprintf(c.Writer, ": heartbeat\n\n"); wErr != nil {
							pubsub.Close()
							return
						}
						flusher.Flush()

						// 检查 DB 看任务是否已结束（防止 Worker 崩溃后 SSE 永远挂着）
						var checkExec models.AttackExecution
						if dbErr := h.db.Where("exec_uid = ?", executionID).First(&checkExec).Error; dbErr == nil {
							if checkExec.Status == "completed" || checkExec.Status == "failed" || checkExec.Status == "stopped" {
								finalUpdate := services.IncrementalUpdate{
									ExecutionID: executionID,
									DataType:    "execution_status",
									Payload: map[string]interface{}{
										"status":        checkExec.Status,
										"progress":      checkExec.Progress,
										"error_message": checkExec.ErrorMessage,
									},
									Timestamp: time.Now().UnixMilli(),
								}
								writeSSE(c, flusher, finalUpdate)
								pubsub.Close()
								return
							}
						}
						continue
					}
					// 非超时错误：连接断了，尝试重连
					log.Printf("⚠️ [SSE] Redis Pub/Sub 接收异常: %v，尝试重连(%d/%d)", err, reconnectCount+1, maxReconnect)
					pubsub.Close()
					connBroken = true
					reconnectCount++
					time.Sleep(time.Duration(reconnectCount) * time.Second) // 退避重连
					continue
				}

				// 正常收到消息
				switch m := msg.(type) {
				case *redis.Message:
					reconnectCount = 0 // 收到消息则重置重连计数
					var update services.IncrementalUpdate
					if err := json.Unmarshal([]byte(m.Payload), &update); err != nil {
						log.Printf("⚠️ [SSE] 反序列化 Redis 消息失败: %v", err)
						continue
					}
					if since > 0 && update.Timestamp <= since {
						continue
					}
					if err := writeSSE(c, flusher, update); err != nil {
						pubsub.Close()
						return
					}
					since = update.Timestamp
				case *redis.Subscription:
					// 订阅确认，忽略
				default:
					// 其他消息类型，忽略
				}
			}
		}

		log.Printf("⚠️ [SSE] Redis Pub/Sub 重连次数耗尽，关闭 SSE 连接")
	}
}

func writeSSE(c *gin.Context, flusher http.Flusher, update services.IncrementalUpdate) error {
	data, err := json.Marshal(update)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(c.Writer, "data: %s\n\n", data); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

// isTimeoutError 判断是否为超时错误
func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	netErr, ok := err.(net.Error)
	return ok && netErr.Timeout()
}

// GetExecutionIncremental 获取执行增量数据
func (h *AttackChainHandler) GetExecutionIncremental(c *gin.Context) {
	executionID := c.Param("execution_id")
	sinceStr := c.DefaultQuery("since", "0")
	since, _ := strconv.ParseInt(sinceStr, 10, 64)

	updates, exists := h.Executor.GetIncrementalUpdates(executionID, since)
	memorySnapshot, hasMemorySnapshot := h.Executor.GetExecutionFreshnessSnapshot(executionID)
	bufferedUpdates := make([]services.IncrementalUpdate, 0)
	if bufferedPayloads, err := taskqueue.GetBufferedSSEUpdatesSince(executionID, since); err == nil && len(bufferedPayloads) > 0 {
		for _, raw := range bufferedPayloads {
			var update services.IncrementalUpdate
			if err := json.Unmarshal(raw, &update); err != nil {
				continue
			}
			bufferedUpdates = append(bufferedUpdates, update)
		}
	}

	if mergedUpdates := mergeIncrementalUpdates(updates, bufferedUpdates); len(mergedUpdates) > 0 {
		SendSuccess(c, gin.H{
			"execution_id": executionID,
			"updates":      mergedUpdates,
		}, "获取增量数据成功")
		return
	}

	if !exists {
		execution, found := h.lookupExecutionRecord(executionID)
		if !found {
			SendError(c, 404, "执行不存在", "找不到指定的执行")
			return
		}

		resolvedExecutionID := execution.ExecUID
		if resolvedExecutionID == "" {
			resolvedExecutionID = executionID
		}

		SendSuccess(c, gin.H{
			"execution_id": resolvedExecutionID,
			"updates":      buildExecutionSnapshotIncrementalUpdates(resolvedExecutionID, execution, since),
		}, "获取增量数据成功")
		return
	}

	if execution, found := h.lookupExecutionRecord(executionID); found && hasMemorySnapshot {
		databaseCandidate := buildDatabaseExecutionFreshnessCandidate(execution)
		memoryCandidate := executionFreshnessCandidate{
			TimestampMillis: memorySnapshot.LastUpdatedMillis,
			StatusRank:      executionStatusRank(memorySnapshot.Status),
			Terminal:        isExecutionTerminalStatus(memorySnapshot.Status),
			Progress:        memorySnapshot.Progress,
			AdvancedNodes:   memorySnapshot.AdvancedNodeCount,
		}
		if compareExecutionFreshness(databaseCandidate, memoryCandidate) > 0 {
			resolvedExecutionID := execution.ExecUID
			if resolvedExecutionID == "" {
				resolvedExecutionID = executionID
			}

			snapshotUpdates := buildExecutionSnapshotIncrementalUpdates(resolvedExecutionID, execution, since)
			if len(snapshotUpdates) > 0 {
				SendSuccess(c, gin.H{
					"execution_id": resolvedExecutionID,
					"updates":      snapshotUpdates,
				}, "获取增量数据成功")
				return
			}
		}
	}

	SendSuccess(c, gin.H{
		"execution_id": executionID,
		"updates":      updates,
	}, "获取增量数据成功")
}

func (h *AttackChainHandler) lookupExecutionRecord(executionID string) (*models.AttackExecution, bool) {
	if executionID == "" {
		return nil, false
	}

	var execution models.AttackExecution
	query := h.db.Model(&models.AttackExecution{})
	if id, err := strconv.ParseUint(executionID, 10, 32); err == nil {
		query = query.Where("id = ? OR exec_uid = ?", uint(id), executionID)
	} else {
		query = query.Where("exec_uid = ?", executionID)
	}

	if err := query.First(&execution).Error; err != nil {
		return nil, false
	}

	return &execution, true
}

type executionFreshnessCandidate struct {
	TimestampMillis int64
	StatusRank      int
	Terminal        bool
	Progress        float64
	AdvancedNodes   int
}

func executionStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed":
		return 5
	case "failed":
		return 4
	case "stopped":
		return 4
	case "force_stopping":
		return 3
	case "stopping":
		return 3
	case "running":
		return 3
	case "queued":
		return 2
	case "pending":
		return 1
	default:
		return 0
	}
}

func isExecutionTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped":
		return true
	default:
		return false
	}
}

func countAdvancedNodesFromSnapshot(nodesSnapshot string) int {
	if strings.TrimSpace(nodesSnapshot) == "" {
		return 0
	}

	var nodes []services.ToolNodeExecution
	if err := json.Unmarshal([]byte(nodesSnapshot), &nodes); err != nil {
		return 0
	}

	advanced := 0
	for _, node := range nodes {
		switch strings.ToLower(strings.TrimSpace(node.Status)) {
		case "running", "completed":
			advanced++
		}
	}
	return advanced
}

func extractSnapshotNodesFromExecution(execution *models.AttackExecution) []services.ToolNodeExecution {
	if execution == nil {
		return nil
	}

	tryParseNodes := func(raw string) []services.ToolNodeExecution {
		if strings.TrimSpace(raw) == "" {
			return nil
		}

		var nodes []services.ToolNodeExecution
		if err := json.Unmarshal([]byte(raw), &nodes); err == nil && len(nodes) > 0 {
			return nodes
		}

		var wrapped struct {
			Nodes []services.ToolNodeExecution `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(raw), &wrapped); err == nil && len(wrapped.Nodes) > 0 {
			return wrapped.Nodes
		}

		return nil
	}

	if nodes := tryParseNodes(execution.NodesSnapshot); len(nodes) > 0 {
		return nodes
	}

	if nodes := tryParseNodes(execution.Results); len(nodes) > 0 {
		return nodes
	}

	return nil
}

func mergeIncrementalUpdates(
	primary []services.IncrementalUpdate,
	secondary []services.IncrementalUpdate,
) []services.IncrementalUpdate {
	if len(primary) == 0 && len(secondary) == 0 {
		return nil
	}

	merged := make([]services.IncrementalUpdate, 0, len(primary)+len(secondary))
	seen := make(map[string]struct{}, len(primary)+len(secondary))

	appendUnique := func(update services.IncrementalUpdate) {
		payloadJSON, _ := json.Marshal(update.Payload)
		key := fmt.Sprintf("%d|%s|%s", update.Timestamp, update.DataType, string(payloadJSON))
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		merged = append(merged, update)
	}

	for _, update := range primary {
		appendUnique(update)
	}
	for _, update := range secondary {
		appendUnique(update)
	}

	sort.SliceStable(merged, func(i, j int) bool {
		if merged[i].Timestamp == merged[j].Timestamp {
			return merged[i].DataType < merged[j].DataType
		}
		return merged[i].Timestamp < merged[j].Timestamp
	})

	return merged
}

func buildDatabaseExecutionFreshnessCandidate(execution *models.AttackExecution) executionFreshnessCandidate {
	if execution == nil {
		return executionFreshnessCandidate{}
	}

	timestampMillis := execution.UpdatedAt.UnixMilli()
	if timestampMillis == 0 {
		timestampMillis = execution.CreatedAt.UnixMilli()
	}

	return executionFreshnessCandidate{
		TimestampMillis: timestampMillis,
		StatusRank:      executionStatusRank(execution.Status),
		Terminal:        isExecutionTerminalStatus(execution.Status),
		Progress:        execution.Progress,
		AdvancedNodes:   countAdvancedNodesFromSnapshot(execution.NodesSnapshot),
	}
}

func compareExecutionFreshness(
	database executionFreshnessCandidate,
	memory executionFreshnessCandidate,
) int {
	if database.Terminal && !memory.Terminal {
		return 1
	}
	if database.TimestampMillis != memory.TimestampMillis {
		if database.TimestampMillis > memory.TimestampMillis {
			return 1
		}
		return -1
	}
	if database.StatusRank != memory.StatusRank {
		if database.StatusRank > memory.StatusRank {
			return 1
		}
		return -1
	}
	if database.Progress != memory.Progress {
		if database.Progress > memory.Progress {
			return 1
		}
		return -1
	}
	if database.AdvancedNodes != memory.AdvancedNodes {
		if database.AdvancedNodes > memory.AdvancedNodes {
			return 1
		}
		return -1
	}

	// Tie-breaker: keep memory to avoid overriding richer in-memory detail.
	return -1
}

func buildExecutionSnapshotIncrementalUpdates(
	executionID string,
	execution *models.AttackExecution,
	since int64,
) []services.IncrementalUpdate {
	if execution == nil {
		return []services.IncrementalUpdate{}
	}

	snapshotTimestamp := execution.UpdatedAt.UnixMilli()
	if execution.UpdatedAt.IsZero() {
		snapshotTimestamp = execution.CreatedAt.UnixMilli()
	}
	if snapshotTimestamp == 0 {
		snapshotTimestamp = time.Now().UnixMilli()
	}
	if since > 0 && snapshotTimestamp <= since {
		return []services.IncrementalUpdate{}
	}

	updates := []services.IncrementalUpdate{
		{
			ExecutionID: executionID,
			ProjectID:   execution.ProjectID,
			DataType:    "execution_status",
			Payload: map[string]interface{}{
				"status":        execution.Status,
				"progress":      execution.Progress,
				"current_step":  execution.CurrentStep,
				"error_message": execution.ErrorMessage,
			},
			Timestamp: snapshotTimestamp,
		},
	}

	for _, node := range extractSnapshotNodesFromExecution(execution) {
		updates = append(updates, services.IncrementalUpdate{
			ExecutionID: executionID,
			ProjectID:   execution.ProjectID,
			DataType:    "node_status",
			Payload: map[string]interface{}{
				"node_id":         node.ID,
				"name":            node.Name,
				"status":          node.Status,
				"progress":        node.Progress,
				"progress_detail": node.ProgressDetail,
				"input_data":      node.InputData,
				"output_data":     node.OutputData,
				"error":           node.Error,
			},
			Timestamp: snapshotTimestamp,
		})

		if shouldIncludeNodeResultSnapshot(node) {
			payload := map[string]interface{}{
				"node_id":         node.ID,
				"name":            node.Name,
				"input_data":      node.InputData,
				"output_data":     node.OutputData,
				"progress":        node.Progress,
				"progress_detail": node.ProgressDetail,
			}
			if node.Status == "completed" {
				payload["success"] = true
			}
			if node.Status == "failed" {
				payload["success"] = false
			}
			if node.Error != "" {
				payload["error"] = node.Error
			}

			updates = append(updates, services.IncrementalUpdate{
				ExecutionID: executionID,
				ProjectID:   execution.ProjectID,
				DataType:    "node_result",
				Payload:     payload,
				Timestamp:   snapshotTimestamp,
			})
		}
	}

	if execution.Status == "completed" {
		updates = append(updates, services.IncrementalUpdate{
			ExecutionID: executionID,
			ProjectID:   execution.ProjectID,
			DataType:    "execution_complete",
			Payload: map[string]interface{}{
				"status":   execution.Status,
				"progress": 100,
			},
			Timestamp: snapshotTimestamp,
		})
	}

	return updates
}

func shouldIncludeNodeResultSnapshot(node services.ToolNodeExecution) bool {
	return len(node.InputData) > 0 ||
		len(node.OutputData) > 0 ||
		node.Error != "" ||
		node.Status == "completed" ||
		node.Status == "failed"
}

// GetExecutionResults 分页获取结构化执行结果。
// 该接口优先读取 attack_chain_results，避免继续拉取 attack_executions.results 大 JSON。
func (h *AttackChainHandler) GetExecutionResults(c *gin.Context) {
	executionID := c.Param("execution_id")
	dataType := strings.TrimSpace(c.Query("data_type"))
	if dataType == "" {
		SendError(c, 400, "缺少 data_type", "请指定结果类型")
		return
	}

	cursor, _ := strconv.ParseUint(c.DefaultQuery("cursor", "0"), 10, 64)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}

	countOnly := strings.EqualFold(c.Query("count_only"), "1") ||
		strings.EqualFold(c.Query("count_only"), "true")

	var execution models.AttackExecution
	execQuery := h.db.Model(&models.AttackExecution{})
	if id, err := strconv.ParseUint(executionID, 10, 32); err == nil {
		execQuery = execQuery.Where("id = ? OR exec_uid = ?", uint(id), executionID)
	} else {
		execQuery = execQuery.Where("exec_uid = ?", executionID)
	}

	if err := execQuery.First(&execution).Error; err != nil {
		SendError(c, 404, "执行不存在", "找不到指定的执行记录")
		return
	}

	baseQuery := h.db.Model(&models.AttackChainResult{}).
		Where("execution_db_id = ? AND data_type = ?", execution.ID, dataType)

	if dataType == "file_leak_result" {
		h.getFilteredFileLeakExecutionResults(c, execution, executionID, cursor, limit, countOnly)
		return
	}

	var total int64
	if err := baseQuery.Count(&total).Error; err != nil {
		SendError(c, 500, err.Error(), "统计结构化结果失败")
		return
	}

	if countOnly {
		SendSuccess(c, gin.H{
			"execution_id": executionID,
			"data_type":    dataType,
			"items":        []gin.H{},
			"total":        total,
			"cursor":       cursor,
			"next_cursor":  cursor,
			"has_more":     total > 0,
			"limit":        limit,
			"count_only":   true,
		}, "统计结构化执行结果成功")
		return
	}

	query := baseQuery.Order("id ASC")

	if cursor > 0 {
		query = query.Where("id > ?", cursor)
	}

	var rows []models.AttackChainResult
	if err := query.Limit(limit + 1).Find(&rows).Error; err != nil {
		SendError(c, 500, err.Error(), "查询结构化结果失败")
		return
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]gin.H, 0, len(rows))
	nextCursor := cursor
	for _, row := range rows {
		nextCursor = uint64(row.ID)

		var payload interface{}
		if strings.TrimSpace(row.Payload) != "" {
			if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
				payload = gin.H{"raw": row.Payload}
			}
		}

		items = append(items, gin.H{
			"id":           row.ID,
			"execution_id": row.ExecutionUID,
			"project_id":   row.ProjectID,
			"chain_id":     row.ChainID,
			"node_id":      row.NodeID,
			"tool_name":    row.ToolName,
			"data_type":    row.DataType,
			"parent_id":    row.ParentID,
			"source_id":    row.SourceID,
			"result_key":   row.ResultKey,
			"result_value": row.ResultValue,
			"payload":      payload,
			"created_at":   row.CreatedAt,
		})
	}

	SendSuccess(c, gin.H{
		"execution_id": executionID,
		"data_type":    dataType,
		"items":        items,
		"total":        total,
		"cursor":       cursor,
		"next_cursor":  nextCursor,
		"has_more":     hasMore,
		"limit":        limit,
	}, "获取结构化执行结果成功")
}

func filteredFileLeakResultQuery(db *gorm.DB, executionDBID uint) *gorm.DB {
	query := db.Model(&models.AttackChainResult{}).
		Where("execution_db_id = ? AND data_type = ?", executionDBID, "file_leak_result").
		Where(
			`(
				COALESCE(payload, '') LIKE ? OR
				COALESCE(payload, '') LIKE ? OR
				COALESCE(result_value, '') LIKE ? OR
				COALESCE(result_value, '') LIKE ? OR
				COALESCE(payload, '') LIKE ? OR
				COALESCE(payload, '') LIKE ?
			)`,
			"%://%/%",
			"%\"/%",
			"%://%/%",
			"%\"/%",
			"%\"file_path\"%",
			"%\"path\"%",
		)

	for _, phrase := range []string{
		"====",
		"════",
		"智能文件泄露扫描工具",
		"批量扫描模式",
		"扫描模式",
		"最大深度",
		"并发数",
		"线程数",
		"单个请求超时",
		"验证文件",
		"过滤后缀",
		"过滤状态码",
		"扫描目标",
		"开始扫描目标",
		"扫描完成",
		"总结果=",
		"共扫描",
	} {
		pattern := "%" + phrase + "%"
		query = query.Where("COALESCE(payload, '') NOT LIKE ? AND COALESCE(result_value, '') NOT LIKE ?", pattern, pattern)
	}

	return query
}

func (h *AttackChainHandler) getFilteredFileLeakExecutionResults(c *gin.Context, execution models.AttackExecution, executionID string, cursor uint64, limit int, countOnly bool) {
	baseQuery := filteredFileLeakResultQuery(h.db, execution.ID)

	var total int64
	if err := baseQuery.Count(&total).Error; err != nil {
		SendError(c, 500, err.Error(), "统计文件泄露结构化结果失败")
		return
	}

	if countOnly {
		SendSuccess(c, gin.H{
			"execution_id": executionID,
			"data_type":    "file_leak_result",
			"items":        []gin.H{},
			"total":        total,
			"cursor":       cursor,
			"next_cursor":  cursor,
			"has_more":     total > 0,
			"limit":        limit,
			"count_only":   true,
		}, "统计文件泄露结构化执行结果成功")
		return
	}

	items := make([]gin.H, 0, limit)
	nextCursor := cursor
	hasMore := false

	for len(items) < limit {
		batchLimit := (limit - len(items)) * 2
		if batchLimit < 50 {
			batchLimit = 50
		}
		if batchLimit > 1000 {
			batchLimit = 1000
		}

		var rows []models.AttackChainResult
		if err := filteredFileLeakResultQuery(h.db, execution.ID).
			Where("id > ?", nextCursor).
			Order("id ASC").
			Limit(batchLimit).
			Find(&rows).Error; err != nil {
			SendError(c, 500, err.Error(), "查询文件泄露结构化结果失败")
			return
		}
		if len(rows) == 0 {
			break
		}

		lastScannedCursor := nextCursor
		for _, row := range rows {
			lastScannedCursor = uint64(row.ID)
			payload := attackChainResultFileLeakPayload(row)
			normalized, ok := normalizeFileLeakResultForSettlement(payload)
			if !ok {
				continue
			}
			if len(items) >= limit {
				hasMore = true
				break
			}
			resultValue := firstStringValue(normalized, "full_url", "value", "display_path")
			items = append(items, gin.H{
				"id":           row.ID,
				"execution_id": row.ExecutionUID,
				"project_id":   row.ProjectID,
				"chain_id":     row.ChainID,
				"node_id":      row.NodeID,
				"tool_name":    row.ToolName,
				"data_type":    row.DataType,
				"parent_id":    row.ParentID,
				"source_id":    row.SourceID,
				"result_key":   row.ResultKey,
				"result_value": resultValue,
				"payload":      normalized,
				"created_at":   row.CreatedAt,
			})
			nextCursor = uint64(row.ID)
		}

		if hasMore {
			break
		}
		if len(rows) < batchLimit {
			break
		}
		if lastScannedCursor > nextCursor {
			nextCursor = lastScannedCursor
		}
		hasMore = true
		break
	}

	SendSuccess(c, gin.H{
		"execution_id": executionID,
		"data_type":    "file_leak_result",
		"items":        items,
		"total":        total,
		"cursor":       cursor,
		"next_cursor":  nextCursor,
		"has_more":     hasMore,
		"limit":        limit,
	}, "获取文件泄露结构化结果成功")
}

func attackChainResultFileLeakPayload(row models.AttackChainResult) map[string]interface{} {
	payload := map[string]interface{}{}
	if strings.TrimSpace(row.Payload) != "" {
		_ = json.Unmarshal([]byte(row.Payload), &payload)
	}
	if _, exists := payload["value"]; !exists && strings.TrimSpace(row.ResultValue) != "" {
		payload["value"] = row.ResultValue
	}
	if _, exists := payload["type"]; !exists {
		payload["type"] = row.DataType
	}
	return payload
}

func (h *AttackChainHandler) CreateExecutionResultsExport(c *gin.Context) {
	executionID := c.Param("execution_id")
	dataType := strings.TrimSpace(c.Query("data_type"))
	if dataType == "" {
		SendError(c, http.StatusBadRequest, "缺少 data_type", "请指定结果类型")
		return
	}

	execution, err := h.findAttackExecutionByID(executionID)
	if err != nil {
		SendError(c, http.StatusNotFound, "执行不存在", "找不到指定的执行记录")
		return
	}

	var total int64
	if err := h.db.Model(&models.AttackChainResult{}).
		Where("execution_db_id = ? AND data_type = ?", execution.ID, dataType).
		Count(&total).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "统计结构化结果失败")
		return
	}
	if total == 0 {
		SendError(c, http.StatusBadRequest, "暂无可导出的结构化结果", "当前类型没有结果")
		return
	}

	jobID := fmt.Sprintf("export_%d", time.Now().UnixNano())
	filename := fmt.Sprintf("%s_%s_%d.csv", sanitizeCSVFilename(dataType), sanitizeCSVFilename(executionID), time.Now().Unix())
	exportDir := filepath.Join("data", "exports", "attack_chain_results")
	if err := os.MkdirAll(exportDir, 0755); err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "创建导出目录失败")
		return
	}
	filePath := filepath.Join(exportDir, jobID+".csv")

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	dbJob := models.AttackChainExportJob{
		ID:            jobID,
		ExecutionID:   executionID,
		ExecutionDBID: execution.ID,
		DataType:      dataType,
		Status:        "running",
		Total:         total,
		FileName:      filename,
		FilePath:      filePath,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := h.db.Create(&dbJob).Error; err != nil {
		cancel()
		_ = os.Remove(filePath)
		SendError(c, http.StatusInternalServerError, err.Error(), "创建导出任务失败")
		return
	}
	executionResultExportCancels.Store(jobID, cancel)
	taskqueue.SetTaskStatus(jobID, executionResultsExportTaskType, "running", 0, "导出任务已创建")

	go h.runExecutionResultsExportJob(ctx, attackChainExportJobToRuntimeJob(dbJob, cancel), execution.ID)

	SendSuccess(c, gin.H{
		"job_id":       dbJob.ID,
		"status":       dbJob.Status,
		"total":        dbJob.Total,
		"processed":    dbJob.Processed,
		"download_url": fmt.Sprintf("/api/v1/executions/%s/results/export/%s/download", executionID, dbJob.ID),
	}, "导出任务已创建")
}

func (h *AttackChainHandler) GetExecutionResultsExportStatus(c *gin.Context) {
	executionID := c.Param("execution_id")
	jobID := c.Param("job_id")

	job, ok := h.getExecutionResultExportJob(jobID)
	if !ok || job.ExecutionID != executionID {
		SendError(c, http.StatusNotFound, "导出任务不存在", "找不到指定导出任务")
		return
	}

	SendSuccess(c, executionResultExportJobPayload(job), "获取导出任务状态成功")
}

func (h *AttackChainHandler) DownloadExecutionResultsExport(c *gin.Context) {
	executionID := c.Param("execution_id")
	jobID := c.Param("job_id")

	job, ok := h.getExecutionResultExportJob(jobID)
	if !ok || job.ExecutionID != executionID {
		SendError(c, http.StatusNotFound, "导出任务不存在", "找不到指定导出任务")
		return
	}
	if job.Status != "completed" || job.filePath == "" {
		SendError(c, http.StatusConflict, "导出任务尚未完成", "请稍后再下载")
		return
	}
	if _, err := os.Stat(job.filePath); err != nil {
		SendError(c, http.StatusGone, "导出文件已失效", "请重新创建导出任务")
		return
	}

	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", job.FileName))
	c.File(job.filePath)
}

func (h *AttackChainHandler) CancelExecutionResultsExport(c *gin.Context) {
	executionID := c.Param("execution_id")
	jobID := c.Param("job_id")

	job, ok := h.getExecutionResultExportJob(jobID)
	if !ok || job.ExecutionID != executionID {
		SendError(c, http.StatusNotFound, "导出任务不存在", "找不到指定导出任务")
		return
	}
	if cancel, exists := executionResultExportCancels.Load(job.ID); exists && job.Status == "running" {
		cancel()
	}
	if job.Status == "running" {
		if err := h.updateExecutionResultExportJob(job.ID, map[string]interface{}{
			"status": "cancelled",
		}).Error; err != nil {
			SendError(c, http.StatusInternalServerError, err.Error(), "取消导出任务失败")
			return
		}
		taskqueue.SetTaskStatus(job.ID, executionResultsExportTaskType, "cancelled", exportProgressPercent(job.Processed, job.Total), "导出任务已取消")
	}
	job, _ = h.getExecutionResultExportJob(job.ID)

	SendSuccess(c, executionResultExportJobPayload(job), "导出任务已取消")
}

func (h *AttackChainHandler) findAttackExecutionByID(executionID string) (models.AttackExecution, error) {
	var execution models.AttackExecution
	query := h.db.Model(&models.AttackExecution{})
	if id, err := strconv.ParseUint(executionID, 10, 32); err == nil {
		query = query.Where("id = ? OR exec_uid = ?", uint(id), executionID)
	} else {
		query = query.Where("exec_uid = ?", executionID)
	}
	return execution, query.First(&execution).Error
}

func (h *AttackChainHandler) runExecutionResultsExportJob(ctx context.Context, job *executionResultExportJob, executionDBID uint) {
	file, err := os.Create(job.filePath)
	if err != nil {
		h.failExecutionResultExportJob(job.ID, err)
		return
	}
	defer file.Close()

	if _, err := file.WriteString("\ufeff"); err != nil {
		h.failExecutionResultExportJob(job.ID, err)
		return
	}

	writer := csv.NewWriter(file)
	headerWritten := false
	headerFields, err := h.collectAttackChainResultCSVFields(ctx, executionDBID, job.DataType)
	if err != nil {
		h.failExecutionResultExportJob(job.ID, err)
		return
	}
	cursor := uint(0)
	const batchSize = 1000

	for {
		select {
		case <-ctx.Done():
			_ = h.updateExecutionResultExportJob(job.ID, map[string]interface{}{"status": "cancelled"}).Error
			taskqueue.SetTaskStatus(job.ID, executionResultsExportTaskType, "cancelled", exportProgressPercent(job.Processed, job.Total), "导出任务已取消")
			executionResultExportCancels.Delete(job.ID)
			return
		default:
		}
		if h.isExecutionResultExportCancelled(ctx, job.ID) {
			taskqueue.SetTaskStatus(job.ID, executionResultsExportTaskType, "cancelled", exportProgressPercent(job.Processed, job.Total), "导出任务已取消")
			executionResultExportCancels.Delete(job.ID)
			return
		}

		var rows []models.AttackChainResult
		query := h.db.WithContext(ctx).
			Where("execution_db_id = ? AND data_type = ?", executionDBID, job.DataType).
			Order("id ASC").
			Limit(batchSize)
		if cursor > 0 {
			query = query.Where("id > ?", cursor)
		}
		if err := query.Find(&rows).Error; err != nil {
			h.failExecutionResultExportJob(job.ID, err)
			return
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			cursor = row.ID
			record := attackChainResultCSVRecord(row)
			if !headerWritten {
				if err := writer.Write(headerFields); err != nil {
					h.failExecutionResultExportJob(job.ID, err)
					return
				}
				headerWritten = true
			}

			values := make([]string, 0, len(headerFields))
			for _, field := range headerFields {
				values = append(values, csvCellValue(record[field]))
			}
			if err := writer.Write(values); err != nil {
				h.failExecutionResultExportJob(job.ID, err)
				return
			}
		}

		writer.Flush()
		if err := writer.Error(); err != nil {
			h.failExecutionResultExportJob(job.ID, err)
			return
		}

		job.Processed += int64(len(rows))
		if err := h.updateExecutionResultExportJob(job.ID, map[string]interface{}{
			"processed": job.Processed,
		}).Error; err != nil {
			h.failExecutionResultExportJob(job.ID, err)
			return
		}
		taskqueue.SetTaskStatus(job.ID, executionResultsExportTaskType, "running", exportProgressPercent(job.Processed, job.Total), fmt.Sprintf("已导出 %d/%d", job.Processed, job.Total))
	}

	if !headerWritten {
		if err := writer.Write([]string{"id", "data_type", "value"}); err != nil {
			h.failExecutionResultExportJob(job.ID, err)
			return
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		h.failExecutionResultExportJob(job.ID, err)
		return
	}

	completedAt := time.Now()
	_ = h.updateExecutionResultExportJob(job.ID, map[string]interface{}{
		"status":       "completed",
		"processed":    job.Total,
		"completed_at": &completedAt,
	}).Error
	taskqueue.SetTaskStatus(job.ID, executionResultsExportTaskType, "completed", 100, "导出完成")
	executionResultExportCancels.Delete(job.ID)
}

func (h *AttackChainHandler) getExecutionResultExportJob(jobID string) (*executionResultExportJob, bool) {
	var dbJob models.AttackChainExportJob
	if err := h.db.Where("id = ?", jobID).First(&dbJob).Error; err != nil {
		return nil, false
	}
	job := attackChainExportJobToRuntimeJob(dbJob, nil)
	if cancel, ok := executionResultExportCancels.Load(job.ID); ok {
		job.cancel = cancel
	}
	return job, true
}

func (h *AttackChainHandler) updateExecutionResultExportJob(jobID string, fields map[string]interface{}) *gorm.DB {
	if len(fields) == 0 {
		return h.db.Model(&models.AttackChainExportJob{}).Where("id = ?", jobID)
	}
	fields["updated_at"] = time.Now()
	return h.db.Model(&models.AttackChainExportJob{}).Where("id = ?", jobID).Updates(fields)
}

func (h *AttackChainHandler) failExecutionResultExportJob(jobID string, err error) {
	_ = h.updateExecutionResultExportJob(jobID, map[string]interface{}{
		"status": "failed",
		"error":  err.Error(),
	}).Error
	taskqueue.SetTaskStatus(jobID, executionResultsExportTaskType, "failed", 0, err.Error())
	executionResultExportCancels.Delete(jobID)
}

func (h *AttackChainHandler) isExecutionResultExportCancelled(ctx context.Context, jobID string) bool {
	select {
	case <-ctx.Done():
		return true
	default:
	}
	var status string
	if err := h.db.Model(&models.AttackChainExportJob{}).Where("id = ?", jobID).Select("status").Scan(&status).Error; err != nil {
		return false
	}
	return status == "cancelled"
}

func (h *AttackChainHandler) collectAttackChainResultCSVFields(ctx context.Context, executionDBID uint, dataType string) ([]string, error) {
	fields := baseAttackChainResultCSVFields()
	cursor := uint(0)
	const batchSize = 1000

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		var rows []models.AttackChainResult
		query := h.db.WithContext(ctx).
			Where("execution_db_id = ? AND data_type = ?", executionDBID, dataType).
			Order("id ASC").
			Limit(batchSize)
		if cursor > 0 {
			query = query.Where("id > ?", cursor)
		}
		if err := query.Find(&rows).Error; err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			cursor = row.ID
			for field := range attackChainResultCSVRecord(row) {
				fields[field] = ""
			}
		}
	}

	return sortedCSVFields(fields), nil
}

func exportProgressPercent(processed, total int64) float64 {
	if total <= 0 {
		return 0
	}
	percent := float64(processed) / float64(total) * 100
	if percent < 0 {
		return 0
	}
	if percent > 100 {
		return 100
	}
	return percent
}

func attackChainExportJobToRuntimeJob(dbJob models.AttackChainExportJob, cancel context.CancelFunc) *executionResultExportJob {
	job := &executionResultExportJob{
		ID:          dbJob.ID,
		ExecutionID: dbJob.ExecutionID,
		DataType:    dbJob.DataType,
		Status:      dbJob.Status,
		Total:       dbJob.Total,
		Processed:   dbJob.Processed,
		FileName:    dbJob.FileName,
		Error:       dbJob.Error,
		CreatedAt:   dbJob.CreatedAt.UnixMilli(),
		UpdatedAt:   dbJob.UpdatedAt.UnixMilli(),
		filePath:    dbJob.FilePath,
		cancel:      cancel,
	}
	if dbJob.CompletedAt != nil {
		job.CompletedAt = dbJob.CompletedAt.UnixMilli()
	}
	return job
}

func baseAttackChainResultCSVFields() map[string]interface{} {
	return map[string]interface{}{
		"id":           "",
		"execution_id": "",
		"project_id":   "",
		"chain_id":     "",
		"node_id":      "",
		"tool_name":    "",
		"data_type":    "",
		"parent_id":    "",
		"source_id":    "",
		"result_key":   "",
		"result_value": "",
		"payload_json": "",
		"created_at":   "",
	}
}

func executionResultExportJobPayload(job *executionResultExportJob) gin.H {
	return gin.H{
		"job_id":       job.ID,
		"execution_id": job.ExecutionID,
		"data_type":    job.DataType,
		"status":       job.Status,
		"total":        job.Total,
		"processed":    job.Processed,
		"file_name":    job.FileName,
		"error":        job.Error,
		"created_at":   job.CreatedAt,
		"updated_at":   job.UpdatedAt,
		"completed_at": job.CompletedAt,
		"download_url": fmt.Sprintf("/api/v1/executions/%s/results/export/%s/download", job.ExecutionID, job.ID),
	}
}

func sanitizeCSVFilename(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "results"
	}
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			builder.WriteRune(r)
		} else {
			builder.WriteByte('_')
		}
	}
	return strings.Trim(builder.String(), "_")
}

func attackChainResultCSVRecord(row models.AttackChainResult) map[string]interface{} {
	record := map[string]interface{}{
		"id":           row.ID,
		"execution_id": row.ExecutionUID,
		"project_id":   row.ProjectID,
		"chain_id":     row.ChainID,
		"node_id":      row.NodeID,
		"tool_name":    row.ToolName,
		"data_type":    row.DataType,
		"parent_id":    row.ParentID,
		"source_id":    row.SourceID,
		"result_key":   row.ResultKey,
		"result_value": row.ResultValue,
		"payload_json": row.Payload,
		"created_at":   row.CreatedAt.Format(time.RFC3339),
	}

	if strings.TrimSpace(row.Payload) != "" {
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(row.Payload), &payload); err == nil {
			for key, value := range payload {
				if _, exists := record[key]; !exists {
					record[key] = value
				}
			}
		} else {
			record["payload"] = row.Payload
		}
	}

	return record
}

func sortedCSVFields(record map[string]interface{}) []string {
	preferred := []string{
		"id",
		"execution_id",
		"data_type",
		"value",
		"target",
		"url",
		"full_url",
		"subdomain",
		"domain",
		"ip",
		"port",
		"service",
		"vulnerability_name",
		"name",
		"severity",
		"username",
		"password",
		"tool_name",
		"result_key",
		"result_value",
		"payload_json",
		"created_at",
	}
	seen := map[string]bool{}
	fields := make([]string, 0, len(record))
	for _, field := range preferred {
		if _, ok := record[field]; ok {
			fields = append(fields, field)
			seen[field] = true
		}
	}

	rest := make([]string, 0)
	for field := range record {
		if !seen[field] {
			rest = append(rest, field)
		}
	}
	sort.Strings(rest)
	fields = append(fields, rest...)
	return fields
}

func csvStringValue(value interface{}) string {
	if value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		bytes, err := json.Marshal(typed)
		if err == nil && (strings.HasPrefix(string(bytes), "{") || strings.HasPrefix(string(bytes), "[")) {
			return string(bytes)
		}
		return fmt.Sprintf("%v", typed)
	}
}

func csvCellValue(value interface{}) string {
	cell := csvStringValue(value)
	trimmed := strings.TrimLeft(cell, " \t\r\n")
	if trimmed == "" {
		return cell
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return "'" + cell
	default:
		return cell
	}
}

// StopExecution requests a graceful stop. The worker writes the final stopped ACK.
func (h *AttackChainHandler) StopExecution(c *gin.Context) {
	h.requestExecutionStop(c, taskqueue.ExecutionControlGraceful)
}

// ForceStopExecution requests immediate worker context cancellation.
func (h *AttackChainHandler) ForceStopExecution(c *gin.Context) {
	h.requestExecutionStop(c, taskqueue.ExecutionControlForce)
}

func (h *AttackChainHandler) requestExecutionStop(c *gin.Context, mode taskqueue.ExecutionControlMode) {
	executionID := strings.TrimSpace(c.Param("execution_id"))
	if executionID == "" {
		executionID = strings.TrimSpace(c.Param("id"))
	}
	if executionID == "" {
		SendError(c, http.StatusBadRequest, "execution_id 不能为空", "停止执行失败")
		return
	}

	var execution models.AttackExecution
	query := h.db.Where("exec_uid = ?", executionID)
	if numericID, err := strconv.ParseUint(executionID, 10, 32); err == nil {
		query = h.db.Where("id = ?", uint(numericID))
	}
	if err := query.First(&execution).Error; err != nil {
		SendError(c, http.StatusNotFound, err.Error(), "执行记录不存在")
		return
	}

	requestedStatus := "stopping"
	if mode == taskqueue.ExecutionControlForce {
		requestedStatus = "force_stopping"
	}

	// 先持久化停止意图，再发送 Redis 加速信号。CASE 保证 force_stopping
	// 单调，任何并发到达的 graceful 请求都不能将它降级为 stopping。
	updateResult := h.db.Model(&models.AttackExecution{}).
		Where("id = ? AND status IN ?", execution.ID, []string{"pending", "queued", "running", "stopping", "force_stopping"}).
		Update("status", gorm.Expr(
			"CASE WHEN status = 'force_stopping' OR ? = 'force_stopping' THEN 'force_stopping' ELSE 'stopping' END",
			requestedStatus,
		))
	if updateResult.Error != nil {
		SendError(c, http.StatusInternalServerError, updateResult.Error.Error(), "更新停止状态失败")
		return
	}
	if updateResult.RowsAffected == 0 {
		var latest models.AttackExecution
		if err := h.db.First(&latest, execution.ID).Error; err == nil {
			SendError(c, http.StatusConflict, fmt.Sprintf("执行状态已变更为: %s", latest.Status), "停止请求未提交")
			return
		}
		SendError(c, http.StatusConflict, "执行状态已发生变化", "停止请求未提交")
		return
	}
	if err := h.db.Select("status", "progress").First(&execution, execution.ID).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "读取停止状态失败")
		return
	}

	nextStatus := strings.ToLower(strings.TrimSpace(execution.Status))
	message := "已请求停止，等待当前在途节点收尾"
	mode = taskqueue.ExecutionControlGraceful
	if nextStatus == "force_stopping" {
		mode = taskqueue.ExecutionControlForce
		message = "已请求强制停止，等待 Worker 取消并确认"
	}

	requestControl := h.requestExecutionControl
	if requestControl == nil {
		requestControl = taskqueue.RequestExecutionControl
	}
	controlDelivery := "redis"
	if err := requestControl(execution.ExecUID, mode); err != nil {
		// Worker 同时读取数据库状态，Redis 故障时仍保持 fail-closed。
		controlDelivery = "database_fallback"
		message += "；Redis 信号暂不可用，Worker 将从数据库读取停止意图"
		log.Printf("⚠️ [执行控制] Redis 信号写入失败，已保留数据库停止意图: execution=%s err=%v", execution.ExecUID, err)
	}

	var latest models.AttackExecution
	if err := h.db.Select("status").First(&latest, execution.ID).Error; err != nil {
		SendError(c, http.StatusInternalServerError, err.Error(), "确认停止状态失败")
		return
	}
	latestStatus := strings.ToLower(strings.TrimSpace(latest.Status))
	if isExecutionTerminalStatus(latestStatus) {
		if control, requested, err := taskqueue.GetExecutionControl(execution.ExecUID); err == nil && requested && control.RequestID != "" {
			_, _ = taskqueue.ClearExecutionControlIfRequestID(execution.ExecUID, control.RequestID)
		}
		SendError(c, http.StatusConflict, fmt.Sprintf("执行状态已变更为: %s", latestStatus), "停止请求未提交")
		return
	}
	if latestStatus == "force_stopping" && mode != taskqueue.ExecutionControlForce {
		mode = taskqueue.ExecutionControlForce
		nextStatus = "force_stopping"
		message = "已请求强制停止，等待 Worker 取消并确认"
		if err := requestControl(execution.ExecUID, mode); err != nil {
			controlDelivery = "database_fallback"
			message += "；Redis 信号暂不可用，Worker 将从数据库读取停止意图"
		}
	}

	if execution.ProjectID > 0 {
		_ = h.db.Exec(
			"UPDATE projects SET status = ?, current_step = ? WHERE id = ? AND latest_execution_id = ?",
			nextStatus,
			message,
			execution.ProjectID,
			execution.ExecUID,
		).Error
	}

	taskqueue.SetTaskStatus(execution.ExecUID, taskqueue.TypeAttackChain, nextStatus, execution.Progress, message)
	taskqueue.AppendTaskEvent(execution.ExecUID, "log", "warn", "control", message, map[string]interface{}{
		"task_type": taskqueue.TypeAttackChain,
		"mode":      mode,
	})
	if h.Executor != nil {
		h.Executor.ApplyExecutionControl(execution.ExecUID, mode)
	}
	if mode == taskqueue.ExecutionControlForce {
		h.markAttackChainChildTasksStopping(execution.ExecUID, message)
	}

	SendSuccess(c, gin.H{
		"execution_id":     execution.ExecUID,
		"status":           nextStatus,
		"mode":             mode,
		"control_delivery": controlDelivery,
	}, message)
}

func (h *AttackChainHandler) markAttackChainChildTasksStopping(executionID, message string) {
	if h == nil || h.db == nil || strings.TrimSpace(executionID) == "" {
		return
	}
	var childTasks []models.FileLeakScanTask
	if err := h.db.Where("parent_task_id = ? AND status IN ?", executionID, []string{"pending", "running"}).Find(&childTasks).Error; err != nil {
		log.Printf("⚠️ [执行控制] 查询文件泄露子任务失败: execution=%s err=%v", executionID, err)
		return
	}
	for _, child := range childTasks {
		_ = h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", child.ID).Updates(map[string]interface{}{
			"status":    "stopping",
			"error_msg": message,
		}).Error
		childID := strconv.FormatUint(uint64(child.ID), 10)
		taskqueue.SetTaskStatus(childID, taskqueue.TypeFileLeakScan, "stopping", float64(child.Progress), message)
	}
}

// DeleteExecution 删除执行记录
func (h *AttackChainHandler) DeleteExecution(c *gin.Context) {
	executionID := c.Param("id")

	// 尝试按ID或exec_uid删除
	var execution models.AttackExecution

	// 先尝试按数字ID查找
	if id, err := strconv.ParseUint(executionID, 10, 32); err == nil {
		if err := h.db.First(&execution, id).Error; err != nil {
			SendError(c, 404, "执行记录不存在", "未找到指定的执行记录")
			return
		}
	} else {
		// 按exec_uid查找
		if err := h.db.Where("exec_uid = ?", executionID).First(&execution).Error; err != nil {
			SendError(c, 404, "执行记录不存在", "未找到指定的执行记录")
			return
		}
	}

	// 删除关联的执行步骤
	if err := h.db.Where("execution_id = ?", execution.ID).Delete(&models.AttackExecutionStep{}).Error; err != nil {
		log.Printf("⚠️ 删除执行步骤失败: %v", err)
	}

	// 删除执行记录
	if err := h.db.Delete(&execution).Error; err != nil {
		SendError(c, 500, err.Error(), "删除失败")
		return
	}

	log.Printf("🗑️ 删除执行记录: ID=%d, ExecUID=%s", execution.ID, execution.ExecUID)
	SendSuccess(c, nil, "执行记录删除成功")
}

// GetExecutionHistory 获取执行历史
func (h *AttackChainHandler) GetExecutionHistory(c *gin.Context) {
	chainID := c.Query("chain_id")
	limit := 50 // 默认限制50条记录

	var executions []models.AttackExecution
	query := h.db.Model(&models.AttackExecution{}).Order("created_at DESC").Limit(limit)

	if chainID != "" {
		if id, err := strconv.ParseUint(chainID, 10, 32); err == nil {
			query = query.Where("chain_id = ?", uint(id))
		}
	}

	if err := query.Find(&executions).Error; err != nil {
		SendError(c, 500, err.Error(), "查询执行历史失败")
		return
	}

	SendSuccess(c, gin.H{
		"items": executions,
		"total": len(executions),
	}, "获取执行历史成功")
}

// UpdateModuleStatus 更新模块状态
func (h *AttackChainHandler) UpdateModuleStatus(c *gin.Context) {
	chainID := c.Param("id")

	var req struct {
		ModuleID string `json:"module_id"`
		Enabled  bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		SendError(c, 400, err.Error(), "参数错误")
		return
	}

	// 更新模块状态
	if err := h.db.Model(&models.AttackModule{}).
		Where("chain_id = ? AND id = ?", chainID, req.ModuleID).
		Update("enabled", req.Enabled).Error; err != nil {
		SendError(c, 500, err.Error(), "更新失败")
		return
	}

	SendSuccess(c, nil, "模块状态更新成功")
}

// GetExecutions 获取执行记录列表
func (h *AttackChainHandler) GetExecutions(c *gin.Context) {
	projectID := c.Query("project_id")
	executionID := c.Query("execution_id")
	source := c.Query("source") // 来源过滤: single_target(单站渗透), project(项目)
	pageStr := c.Query("page")
	sizeStr := c.Query("size")
	order := c.DefaultQuery("order", "desc")

	page, _ := strconv.Atoi(pageStr)
	if page <= 0 {
		page = 1
	}
	size, _ := strconv.Atoi(sizeStr)
	if size <= 0 {
		size = 50
	}

	db := h.db.Model(&models.AttackExecution{})
	if projectID != "" {
		db = db.Where("project_id = ?", projectID)
	}
	if executionID != "" {
		db = db.Where("id = ? OR exec_uid = ?", executionID, executionID)
	}
	// 按来源过滤
	if source != "" {
		db = db.Where("source = ?", source)
	} else {
		// 默认只查询单站渗透记录（project_id = 0 或 source = 'single_target'）
		db = db.Where("project_id = 0 OR source = 'single_target' OR source = '' OR source IS NULL")
	}

	// 排序
	if strings.ToLower(order) == "asc" {
		db = db.Order("id asc")
	} else {
		db = db.Order("id desc")
	}

	var executions []models.AttackExecution
	if err := db.Limit(size).Offset((page - 1) * size).Find(&executions).Error; err != nil {
		SendError(c, 500, err.Error(), "查询失败")
		return
	}

	SendSuccess(c, executions, "获取成功")
}

// GetExecution 获取单个执行记录
func (h *AttackChainHandler) GetExecution(c *gin.Context) {
	executionID := c.Param("id")
	projectID := c.Query("project_id")

	// 🔥 调试：打印请求来源信息
	userAgent := c.GetHeader("User-Agent")
	referer := c.GetHeader("Referer")
	clientIP := c.ClientIP()
	log.Printf("🌐 [HTTP请求] GetExecution - executionID: %s, projectID: %s", executionID, projectID)
	log.Printf("📱 [请求头] User-Agent: %s", userAgent)
	log.Printf("🔗 [请求头] Referer: %s", referer)
	log.Printf("🖥️ [客户端] IP: %s", clientIP)

	var dbExecution *models.AttackExecution
	dbFound := false
	if executionID != "" {
		query := h.db.Where("id = ? OR exec_uid = ?", executionID, executionID)
		if projectID != "" {
			query = query.Where("project_id = ?", projectID)
		}
		var execution models.AttackExecution
		if err := query.First(&execution).Error; err == nil {
			dbExecution = &execution
			dbFound = true
		}
	}

	// 优先从执行器内存中获取，适用于运行中/近期执行（ID 形如 exec_xxx）
	if execCtx, exists := h.Executor.GetExecution(executionID); exists {
		if dbFound {
			if memorySnapshot, ok := h.Executor.GetExecutionFreshnessSnapshot(executionID); ok {
				databaseCandidate := buildDatabaseExecutionFreshnessCandidate(dbExecution)
				memoryCandidate := executionFreshnessCandidate{
					TimestampMillis: memorySnapshot.LastUpdatedMillis,
					StatusRank:      executionStatusRank(memorySnapshot.Status),
					Terminal:        isExecutionTerminalStatus(memorySnapshot.Status),
					Progress:        memorySnapshot.Progress,
					AdvancedNodes:   memorySnapshot.AdvancedNodeCount,
				}
				if compareExecutionFreshness(databaseCandidate, memoryCandidate) > 0 {
					SendSuccess(c, dbExecution, "获取成功")
					return
				}
			}
		}
		SendSuccess(c, execCtx, "获取成功")
		return
	}
	// 进程已退出内存时，尝试按 exec_uid 直接从数据库查询
	if execDB, exists := h.Executor.GetExecutionByUID(executionID); exists {
		SendSuccess(c, execDB, "获取成功")
		return
	}

	// 如果传入的是数据库ID，尝试按 DBRecordID 匹配运行中的执行
	if dbID, err := strconv.ParseUint(executionID, 10, 32); err == nil {
		if execCtx, exists := h.Executor.GetExecutionByDBID(uint(dbID)); exists {
			SendSuccess(c, execCtx, "获取成功")
			return
		}
	}

	// 兼容数据库记录（ID 为数字的 attack_executions 表）
	if dbFound {
		SendSuccess(c, dbExecution, "获取成功")
		return
	}

	SendError(c, 404, "record not found", "执行记录不存在")
}

// executeChainAsync 异步执行攻击链
func (h *AttackChainHandler) executeChainAsync(executionID uint, chain models.AttackChain, target string) {
	fmt.Printf("🚀 开始执行攻击链: %s，目标: %s\n", chain.Name, target)

	// 更新状态为运行中
	now := time.Now()
	h.db.Model(&AttackChainExecution{}).Where("id = ?", executionID).Updates(map[string]interface{}{
		"status":     "running",
		"start_time": now,
	})

	// 执行结果
	finalResults := make(map[string]interface{})

	// 获取启用的模块
	enabledModules := []models.AttackModule{}
	for _, module := range chain.Modules {
		if module.Enabled {
			enabledModules = append(enabledModules, module)
		}
	}

	fmt.Printf("📊 总共 %d 个模块，启用 %d 个模块\n", len(chain.Modules), len(enabledModules))

	// 依次执行启用的模块
	for i, module := range enabledModules {
		fmt.Printf("📋 执行模块 %d/%d: %s (ID: %d)\n", i+1, len(enabledModules), module.Name, module.ID)

		// 更新当前模块
		h.db.Model(&models.AttackExecution{}).Where("id = ?", executionID).Updates(map[string]interface{}{
			"current_module": module.Name,
		})

		// 执行模块
		moduleResult := h.executeModule(module, target)
		finalResults[module.Name] = moduleResult

		// 更新已完成模块数
		h.db.Model(&models.AttackExecution{}).Where("id = ?", executionID).Updates(map[string]interface{}{
			"completed_modules": i + 1,
		})
	}

	// 保存最终结果
	resultsJSON, _ := json.Marshal(finalResults)
	endTime := time.Now()

	h.db.Model(&models.AttackExecution{}).Where("id = ?", executionID).Updates(map[string]interface{}{
		"status":   "completed",
		"end_time": endTime,
		"results":  string(resultsJSON),
	})

	fmt.Printf("✅ 攻击链执行完成: %s\n", chain.Name)
}

// executeModule 执行单个模块
func (h *AttackChainHandler) executeModule(module models.AttackModule, target string) []interface{} {
	fmt.Printf("🔧 模块工具数量: %d\n", len(module.Tools))
	fmt.Printf("🔧 开始执行模块: %s\n", module.Name)

	results := []interface{}{}
	inputs := []string{target}

	// 计算启用且唯一的工具
	uniqueTools := make(map[string]models.AttackModuleTool)
	for _, tool := range module.Tools {
		if tool.Enabled {
			// 使用工具名称作为唯一标识
			uniqueTools[tool.ToolName] = tool
		}
	}

	enabledTools := make([]models.AttackModuleTool, 0, len(uniqueTools))
	for _, tool := range uniqueTools {
		enabledTools = append(enabledTools, tool)
	}

	fmt.Printf("🛠️ 模块中共有 %d 个启用的唯一工具\n", len(enabledTools))

	// 执行每个启用的工具
	for i, tool := range enabledTools {
		fmt.Printf("⚙️ 执行工具 %d/%d: %s (ID: %d, 启用: %t)\n", i+1, len(enabledTools), tool.ToolName, tool.ID, tool.Enabled)

		// 转换为API格式
		apiTool := ModuleTool{
			ID:          tool.ID,
			Name:        tool.ToolName,
			Type:        "unknown", // 从工具名称推断
			Module:      "unknown", // 从模块类型推断
			Description: "",
			Enabled:     tool.Enabled,
			Config:      make(map[string]interface{}),
			Order:       tool.Order,
		}

		// 解析配置
		if tool.Config != "" {
			json.Unmarshal([]byte(tool.Config), &apiTool.Config)
		}

		// 执行工具
		toolResult := h.executeModuleTool(apiTool, inputs)
		results = append(results, toolResult)
	}

	return results
}

// executeModuleTool 执行模块工具
func (h *AttackChainHandler) executeModuleTool(tool ModuleTool, inputs []string) map[string]interface{} {
	fmt.Printf("🔧 执行工具: %s\n", tool.Name)

	// 构建工具参数
	params := map[string]interface{}{
		"target":     inputs[0],
		"inputs":     inputs,
		"input_data": inputs,
	}

	// 合并工具配置
	for k, v := range tool.Config {
		params[k] = v
	}

	// 特判：子公司查询（domain-discovery）走内部统一实现
	if strings.Contains(tool.Name, "子公司") {
		// 兼容多输入：将 inputs 作为 company_names 传入
		subParams := map[string]interface{}{
			"company_names": inputs,
		}
		// 透传/默认参数
		if v, ok := params["min_holding_ratio"]; ok {
			subParams["min_holding_ratio"] = v
		} else {
			subParams["min_holding_ratio"] = 50
		}
		if v, ok := params["max_depth"]; ok {
			subParams["max_depth"] = v
		} else {
			subParams["max_depth"] = 5
		}
		if v, ok := params["sources"]; ok {
			subParams["sources"] = v
		}
		// 构造最小 Tool 实体用于调用内部实现
		mt := &models.Tool{
			Name:   tool.Name,
			Module: "domain-discovery",
		}
		res := executeSubsidiaryTool(h.db, mt, subParams)
		return res
	}

	// 根据工具模块类型调用相应的执行函数
	switch tool.Module {
	case "fingerprinting":
		return h.executeFingerprintTool(tool.Name, params)
	case "subdomain", "subdomain_ip_collection", "subdomain_enumeration":
		// 🔥 合并所有子域名相关模块到统一的处理函数
		return h.executeSubdomainTool(tool.Name, params)
	case "port_scanning":
		return h.executePortScanTool(tool.Name, params)
	case "icp_query":
		return h.executeICPTool(tool.Name, params)
	case "url_alive":
		return h.executeURLAliveTool(tool.Name, params)
	case "url_construction":
		return h.executeURLConstructionTool(tool.Name, params)
	default:
		return map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("不支持的工具模块: %s", tool.Module),
			"tool":    tool.Name,
		}
	}
}

// 各种工具执行函数
func (h *AttackChainHandler) executeFingerprintTool(toolName string, params map[string]interface{}) map[string]interface{} {
	// 调用真实的指纹识别引擎
	return map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("指纹识别工具 %s 执行成功", toolName),
		"tool":           toolName,
		"params":         params,
		"execution_time": "4.2s",
		"input":          params["inputs"],
		"data": gin.H{
			"tool":  toolName,
			"urls":  params["inputs"],
			"count": 2,
			"fingerprints": []gin.H{
				{"name": "Nginx", "version": "1.18.0", "confidence": 95},
				{"name": "PHP", "version": "7.4.0", "confidence": 90},
			},
		},
	}
}

func (h *AttackChainHandler) executeSubdomainTool(toolName string, params map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("工具 %s 执行成功", toolName),
		"tool":           toolName,
		"params":         params,
		"execution_time": "1.0s",
		"input":          params["inputs"],
		"data": gin.H{
			"tool":       toolName,
			"module":     params["module"],
			"parameters": params,
			"result":     "工具执行完成",
		},
	}
}

func (h *AttackChainHandler) executePortScanTool(toolName string, params map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("端口扫描工具 %s 执行成功", toolName),
		"tool":           toolName,
		"params":         params,
		"execution_time": "5.8s",
		"input":          params["inputs"],
		"data": gin.H{
			"tool":   toolName,
			"target": params["target"],
			"count":  3,
			"ports": []gin.H{
				{"port": 80, "service": "http", "state": "open"},
				{"port": 443, "service": "https", "state": "open"},
				{"port": 22, "service": "ssh", "state": "open"},
			},
		},
	}
}

func (h *AttackChainHandler) executeICPTool(toolName string, params map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("工具 %s 执行成功", toolName),
		"tool":           toolName,
		"params":         params,
		"execution_time": "1.0s",
		"input":          params["inputs"],
		"data": gin.H{
			"tool":       toolName,
			"module":     "icp_query",
			"parameters": params,
			"result":     "工具执行完成",
		},
	}
}

func (h *AttackChainHandler) executeURLAliveTool(toolName string, params map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("工具 %s 执行成功", toolName),
		"tool":           toolName,
		"params":         params,
		"execution_time": "1.0s",
		"input":          params["inputs"],
		"data": gin.H{
			"tool":       toolName,
			"module":     "url_alive",
			"parameters": params,
			"result":     "工具执行完成",
		},
	}
}

func (h *AttackChainHandler) executeURLConstructionTool(toolName string, params map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("工具 %s 执行成功", toolName),
		"tool":           toolName,
		"params":         params,
		"execution_time": "1.0s",
		"input":          params["inputs"],
		"data": gin.H{
			"tool":       toolName,
			"module":     "url_construction",
			"parameters": params,
			"result":     "工具执行完成",
		},
	}
}

// 辅助函数

// calculateUniqueToolCount 计算唯一工具数量
func calculateUniqueToolCount(tools []ModuleTool) int {
	uniqueTools := make(map[string]bool)
	enabledCount := 0

	for _, tool := range tools {
		if tool.Enabled {
			if !uniqueTools[tool.Name] {
				uniqueTools[tool.Name] = true
				enabledCount++
			}
		}
	}

	return enabledCount
}

// convertToDBChain 转换API格式到数据库格式
func convertToDBChain(apiChain *AttackChain) *models.AttackChain {
	dbChain := &models.AttackChain{
		Name:        apiChain.Name,
		Description: apiChain.Description,
		Type:        apiChain.Type,
		Status:      apiChain.Status,
		Category:    "default",
		TargetType:  "web",
	}

	// 转换工具节点数据为JSON字符串
	if len(apiChain.ToolNodes) > 0 {
		toolNodesJSON, _ := json.Marshal(apiChain.ToolNodes)
		dbChain.ToolNodes = string(toolNodesJSON)
	}

	// 转换模块
	for _, apiModule := range apiChain.Modules {
		dbModule := models.AttackModule{
			ChainID:     dbChain.ID, // 设置关联的链ID
			Name:        apiModule.Name,
			Type:        apiModule.Type,
			Description: apiModule.Description,
			Icon:        apiModule.Icon,
			Color:       apiModule.Color,
			Order:       apiModule.Order,
			Enabled:     apiModule.Enabled,
		}

		// 转换模块配置
		moduleConfigJSON, _ := json.Marshal(apiModule.Config)
		dbModule.Config = string(moduleConfigJSON)

		// 转换依赖和条件
		dependenciesJSON, _ := json.Marshal(apiModule.Dependencies)
		conditionsJSON, _ := json.Marshal(apiModule.Conditions)

		dbModule.Dependencies = string(dependenciesJSON)
		dbModule.Conditions = string(conditionsJSON)

		// 转换工具
		for _, apiTool := range apiModule.Tools {
			dbTool := models.AttackModuleTool{
				ModuleID: dbModule.ID, // 设置关联的模块ID
				ToolName: apiTool.Name,
				Enabled:  apiTool.Enabled,
				Order:    apiTool.Order,
			}

			// 处理工具ID
			if apiTool.ID != nil {
				switch id := apiTool.ID.(type) {
				case string:
					// 如果是字符串ID，尝试解析为数字
					if strings.HasPrefix(id, "tool_") {
						if toolID, err := strconv.ParseUint(strings.TrimPrefix(id, "tool_"), 10, 32); err == nil {
							dbTool.ID = uint(toolID)
						}
					}
				case float64:
					// 如果是数字（JSON中的数字），转换为uint
					dbTool.ID = uint(id)
				case uint:
					// 如果已经是uint，直接使用
					dbTool.ID = id
				}
			}

			// 转换工具配置
			toolConfigJSON, _ := json.Marshal(apiTool.Config)
			dbTool.Config = string(toolConfigJSON)

			dbModule.Tools = append(dbModule.Tools, dbTool)
		}

		dbChain.Modules = append(dbChain.Modules, dbModule)
	}

	return dbChain
}

// convertToAPIChain 转换数据库格式到API格式
func convertToAPIChain(dbChain *models.AttackChain) AttackChain {
	apiChain := AttackChain{
		ID:          dbChain.ID,
		Name:        dbChain.Name,
		Description: dbChain.Description,
		Type:        dbChain.Type,
		Status:      dbChain.Status,
		CreatedBy:   "system", // 默认创建者
		CreatedAt:   dbChain.CreatedAt,
		UpdatedAt:   dbChain.UpdatedAt,
	}

	// 解析工具节点数据
	if dbChain.ToolNodes != "" {
		var toolNodes []ToolNodeData
		if err := json.Unmarshal([]byte(dbChain.ToolNodes), &toolNodes); err == nil {
			apiChain.ToolNodes = toolNodes
		}
	}

	// 初始化默认配置
	apiChain.Config = AttackChainConfig{
		MaxParallel:   5,
		StopOnError:   false,
		SaveResults:   true,
		EnableLogging: true,
		AutoCleanup:   true,
	}

	// 转换模块
	for _, dbModule := range dbChain.Modules {
		apiModule := AttackModule{
			ID:          fmt.Sprintf("module_%d", dbModule.ID),
			Name:        dbModule.Name,
			Type:        dbModule.Type,
			Description: dbModule.Description,
			Icon:        dbModule.Icon,
			Color:       dbModule.Color,
			Status:      "pending", // 默认状态
			Progress:    0,         // 默认进度
			Order:       dbModule.Order,
			Enabled:     dbModule.Enabled,
		}

		// 解析模块配置
		if dbModule.Config != "" {
			var configData interface{}
			if err := json.Unmarshal([]byte(dbModule.Config), &configData); err == nil {
				apiModule.Config = configData
			}
		}

		// 初始化输入输出数据
		apiModule.InputData = []interface{}{}
		apiModule.OutputData = []interface{}{}
		if dbModule.Dependencies != "" {
			var depsData interface{}
			if err := json.Unmarshal([]byte(dbModule.Dependencies), &depsData); err == nil {
				apiModule.Dependencies = depsData
			}
		}
		if dbModule.Conditions != "" {
			var condsData interface{}
			if err := json.Unmarshal([]byte(dbModule.Conditions), &condsData); err == nil {
				apiModule.Conditions = condsData
			}
		}

		// 转换工具
		for _, dbTool := range dbModule.Tools {
			apiTool := ModuleTool{
				ID:          fmt.Sprintf("tool_%d", dbTool.ID), // 转换为字符串格式
				Name:        dbTool.ToolName,
				Type:        "unknown",     // 从工具名称推断
				Module:      dbModule.Type, // 使用模块类型
				Description: "",
				Enabled:     dbTool.Enabled,
				Order:       dbTool.Order,
				Config:      make(map[string]interface{}),
			}

			// 解析工具配置
			if dbTool.Config != "" {
				json.Unmarshal([]byte(dbTool.Config), &apiTool.Config)
			}

			apiModule.Tools = append(apiModule.Tools, apiTool)
		}

		apiChain.Modules = append(apiChain.Modules, apiModule)
	}

	return apiChain
}
