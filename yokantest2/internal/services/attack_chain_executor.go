package services

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/assets"
	"yokantest2/internal/auth"
	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ToolDataChannel 工具数据传递通道定义
type ToolDataChannel struct {
	InputType   string `json:"input_type"`   // 输入数据类型：domain, ip, url, company等
	OutputType  string `json:"output_type"`  // 输出数据类型
	DataMapping string `json:"data_mapping"` // 数据字段映射规则
}

// 工具数据通道映射表 - 定义每个工具模块的输入输出关系
var ToolDataChannelMap = map[string]ToolDataChannel{
	"domain-discovery": {
		InputType:   "any",
		OutputType:  "classified_targets", // 输出分类后的目标
		DataMapping: "value->targets",
	},
	"subdomain": {
		InputType:   "domain",
		OutputType:  "subdomain_list",
		DataMapping: "domain->subdomains",
	},
	"port_scanning": {
		InputType:   "ip",
		OutputType:  "port_list",
		DataMapping: "ip->open_ports",
	},
	"url-alive": {
		InputType:   "url",
		OutputType:  "alive_urls",
		DataMapping: "url->status",
	},
	"fingerprint": {
		InputType:   "url",
		OutputType:  "fingerprint_info",
		DataMapping: "url->tech_stack",
	},
}

// AttackChainExecutor 攻击链执行器
type AttackChainExecutor struct {
	db                    *gorm.DB
	toolService           *ToolService
	mutex                 sync.RWMutex
	executions            map[string]*ExecutionContext
	jobQueue              chan *ExecutionContext // 🔥 保留用于兼容，asynq 模式下不再使用
	workerCount           int
	execTimeout           time.Duration
	TaskClient            *taskqueue.TaskClient  // 🔥 asynq 任务客户端
	TaskEnqueuer          taskqueue.TaskEnqueuer // 可替换入队接口，便于攻击链子任务复用/测试
	incrementalUpdateChan chan IncrementalUpdate
	subscribers           map[string]map[chan IncrementalUpdate]struct{}
	subscriberLastActive  map[string]map[chan IncrementalUpdate]time.Time // 🔥 订阅者最后活跃时间
	internalServiceToken  string                                          // 🔥 缓存的内部服务JWT令牌
	internalTokenMutex    sync.Mutex                                      // 🔥 保护内部服务令牌缓存
	dbMutex               sync.Mutex                                      // 🔥 数据库操作互斥锁，确保连接健康检查的线程安全
	httpClientPool        map[time.Duration]*http.Client                  // 🔥 HTTP客户端池，按超时时间分类
	httpClientPoolMutex   sync.RWMutex                                    // 🔥 HTTP客户端池互斥锁
	toolCache             map[string]*toolCacheEntry                      // 🔥 工具查询缓存
	toolCacheMutex        sync.RWMutex                                    // 🔥 工具缓存互斥锁
	lastPersistTime       map[string]time.Time                            // 🔥 数据池最后持久化时间
	lastPersistMutex      sync.RWMutex                                    // 🔥 持久化时间互斥锁
	cleanupTicker         *time.Ticker                                    // 🔥 清理定时器
	stopCleanup           chan struct{}                                   // 🔥 停止清理信号
	stopCleanupOnce       sync.Once                                       // 🔥 防止重复关闭 stopCleanup
	// 🔥 AC-P1-4: SSE批处理相关字段
	updateBatchBuffer  map[string][]IncrementalUpdate // 🔥 按执行ID分组的更新缓冲区
	updateBatchMutex   sync.Mutex                     // 🔥 批处理缓冲区互斥锁
	batchFlushTicker   *time.Ticker                   // 🔥 批处理刷新定时器
	stopBatchFlush     chan struct{}                  // 🔥 停止批处理刷新信号
	stopBatchFlushOnce sync.Once                      // 🔥 防止重复关闭 stopBatchFlush
	// 🔥 异步DB写入队列：persistDataPool 不再阻塞调用方
	persistQueue chan persistTask
	// 结构化结果异步写入队列：大结果不再只依赖单行 JSON。
	structuredResultQueue chan models.AttackChainResult
	// 🔥 AC-P2/P3: 高级优化组件
	resultProcessor         *ResultProcessor         // 🔥 AC-P2-1: 异步结果处理管道
	timeoutCalculator       *TimeoutCalculator       // 🔥 AC-P2-2: 智能超时计算器
	serializer              *OptimizedSerializer     // 🔥 AC-P2-3: 优化的序列化器
	nodeExecutorPool        *NodeExecutorPool        // 🔥 AC-P3-1: Goroutine池化节点执行器
	resultDeduplicator      *ResultDeduplicator      // 🔥 AC-P3-2: 结果去重器
	healthMonitor           *ConnectionHealthMonitor // 🔥 AC-P3-4: 连接健康监控器
	executionControlReader  func(string) (taskqueue.ExecutionControl, bool, error)
	executionControlClearer func(string) error
	fileLeakStopAckTimeout  time.Duration
}

var (
	errExecutionStopped             = errors.New("attack chain execution stopped")
	errExecutionStopPendingChildAck = errors.New("attack chain stop pending child acknowledgement")
)

// toolCacheEntry 工具缓存条目
type toolCacheEntry struct {
	tool      *models.Tool
	timestamp time.Time
}

// persistTask 异步DB写入任务
type persistTask struct {
	dbRecordID  uint
	executionID string
	resultsJSON string
}

const persistedDisplayDataPoolLimit = 500

type IncrementalUpdate struct {
	ExecutionID string      `json:"execution_id"`
	ProjectID   uint        `json:"project_id"`
	DataType    string      `json:"data_type"`
	Payload     interface{} `json:"payload"`
	Timestamp   int64       `json:"timestamp"`
}

type ExecutionFreshnessSnapshot struct {
	LastUpdatedMillis int64   `json:"last_updated_millis"`
	Status            string  `json:"status"`
	Progress          float64 `json:"progress"`
	AdvancedNodeCount int     `json:"advanced_node_count"`
}

// ExecutionContext 执行上下文
type ExecutionContext struct {
	ID           string                 `json:"id"`
	ChainID      uint                   `json:"chain_id"`
	ProjectID    uint                   `json:"project_id"`   // 关联的项目ID
	DBRecordID   uint                   `json:"db_record_id"` // 数据库记录ID，用于更新
	Status       string                 `json:"status"`       // pending, running, completed, failed, stopped
	StartTime    time.Time              `json:"start_time"`
	EndTime      *time.Time             `json:"end_time,omitempty"`
	CurrentStep  int                    `json:"current_step"`
	TotalSteps   int                    `json:"total_steps"`
	Progress     float64                `json:"progress"`
	Input        string                 `json:"input"`
	Results      map[string]interface{} `json:"results"`
	Nodes        []ToolNodeExecution    `json:"nodes"`
	NodeResults  map[string]*NodeResult `json:"node_results"`
	ErrorMessage string                 `json:"error_message,omitempty"`
	Options      map[string]interface{} `json:"-"` // 执行选项（不序列化）
	// 新增统计信息
	Statistics         ExecutionStatistics `json:"statistics"`
	Summary            ExecutionSummary    `json:"summary"`
	cancelFunc         context.CancelFunc
	ctx                context.Context
	IncrementalUpdates []IncrementalUpdate `json:"incremental_updates"`
	lastUpdate         time.Time
	// 🔥 实时数据池：只保留展示快照，工具调度仍使用 executeAttackChain 中的全量 globalDataPool。
	// 结算页通过 SnapshotDataPool() 读取这里，避免运行中把全量数据一次性塞给前端。
	LiveDataPool       map[string][]interface{} `json:"-"`
	LiveDataPoolCounts map[string]int           `json:"-"`
	liveDataPoolMu     sync.RWMutex
}

// UpdateLiveDataPool 写入时加写锁，将 globalDataPool 转成有界展示快照。
// 注意：这里不能保存全量数据；全量工具通信仍由调用栈中的 globalDataPool 和结构化结果表承载。
func (ec *ExecutionContext) UpdateLiveDataPool(src map[string][]interface{}) {
	ec.liveDataPoolMu.Lock()
	defer ec.liveDataPoolMu.Unlock()

	counts := make(map[string]int, len(src))
	for k, v := range src {
		counts[k] = len(v)
	}

	ec.LiveDataPool = buildDisplayDataPool(src)
	ec.LiveDataPoolCounts = counts
}

// SnapshotDataPool 读取时加读锁，返回安全的快照供 API 层遍历
func (ec *ExecutionContext) SnapshotDataPool() map[string]interface{} {
	ec.liveDataPoolMu.RLock()
	defer ec.liveDataPoolMu.RUnlock()
	if ec.LiveDataPool == nil {
		return nil
	}
	snapshot := make(map[string]interface{}, len(ec.LiveDataPool))
	for k, v := range ec.LiveDataPool {
		dst := make([]interface{}, len(v))
		copy(dst, v)
		snapshot[k] = dst
	}
	return snapshot
}

// SnapshotDataPoolCounts 返回全量数据池计数，不携带数据本体。
// 这样 summary 可以显示真实数量，同时避免结算页加载全量 data_pool。
func (ec *ExecutionContext) SnapshotDataPoolCounts() map[string]int {
	ec.liveDataPoolMu.RLock()
	defer ec.liveDataPoolMu.RUnlock()
	if ec.LiveDataPoolCounts == nil {
		return nil
	}
	counts := make(map[string]int, len(ec.LiveDataPoolCounts))
	for k, v := range ec.LiveDataPoolCounts {
		counts[k] = v
	}
	return counts
}

// ExecutionStatistics 执行统计
type ExecutionStatistics struct {
	TotalTargets     int            `json:"total_targets"`
	ProcessedTargets int            `json:"processed_targets"`
	TotalResults     int            `json:"total_results"`
	ResultsByType    map[string]int `json:"results_by_type"`
	NodesCompleted   int            `json:"nodes_completed"`
	NodesFailed      int            `json:"nodes_failed"`
	ExecutionTime    string         `json:"execution_time"`
	ThroughputPerSec float64        `json:"throughput_per_sec"`
}

// ExecutionSummary 执行总结
type ExecutionSummary struct {
	SuccessRate      float64                `json:"success_rate"`
	TopResults       []interface{}          `json:"top_results"`
	FailedNodes      []string               `json:"failed_nodes"`
	PerformanceStats map[string]interface{} `json:"performance_stats"`
	Recommendations  []string               `json:"recommendations"`
}

// ToolNodeExecution 工具节点执行信息
type ToolNodeProgressDetail struct {
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
	Message   string `json:"message,omitempty"`
}

type ToolNodeExecution struct {
	ID             string                  `json:"id"`
	Name           string                  `json:"name"`
	Type           string                  `json:"type"`
	Status         string                  `json:"status"` // pending, running, completed, failed, skipped
	StartTime      *time.Time              `json:"start_time,omitempty"`
	EndTime        *time.Time              `json:"end_time,omitempty"`
	InputData      []interface{}           `json:"input_data"`
	OutputData     []interface{}           `json:"output_data"`
	Config         map[string]interface{}  `json:"config"`
	Children       []string                `json:"children"`
	ParentID       string                  `json:"parent_id,omitempty"`
	Dependencies   string                  `json:"dependencies,omitempty"` // JSON数组，依赖的节点名称
	Error          string                  `json:"error,omitempty"`
	Progress       float64                 `json:"progress"`
	ProgressDetail *ToolNodeProgressDetail `json:"progress_detail,omitempty"`
	AcceptedTypes  []string                `json:"accepted_types"`
	OutputTypes    []string                `json:"output_types"`
	StepDBID       uint                    `json:"-"`
}

// NodeResult 节点执行结果
type NodeResult struct {
	Success   bool                   `json:"success"`
	Data      []interface{}          `json:"data"`
	InputData []interface{}          `json:"input_data"` // 添加输入数据字段
	Output    string                 `json:"output"`     // 添加格式化输出字段
	Error     string                 `json:"error,omitempty"`
	Metadata  map[string]interface{} `json:"metadata"`
	StartTime time.Time              `json:"start_time"`
	EndTime   time.Time              `json:"end_time"`
	Duration  time.Duration          `json:"duration"`
}

// ToolExecutionResponse 工具执行响应结构
type ToolExecutionResponse struct {
	Success bool                   `json:"success"`
	Message string                 `json:"message"`
	Data    map[string]interface{} `json:"data"`
}

// NewAttackChainExecutor 创建攻击链执行器
func NewAttackChainExecutor(db *gorm.DB, toolService *ToolService) *AttackChainExecutor {
	executor := &AttackChainExecutor{
		db:                    db,
		toolService:           toolService,
		executions:            make(map[string]*ExecutionContext),
		jobQueue:              make(chan *ExecutionContext, 50),
		workerCount:           5,
		execTimeout:           0, // 不使用总超时，由各工具步骤自行控制
		incrementalUpdateChan: make(chan IncrementalUpdate, 1024),
		subscribers:           make(map[string]map[chan IncrementalUpdate]struct{}),
		subscriberLastActive:  make(map[string]map[chan IncrementalUpdate]time.Time),
		httpClientPool:        make(map[time.Duration]*http.Client),
		toolCache:             make(map[string]*toolCacheEntry),
		lastPersistTime:       make(map[string]time.Time),
		cleanupTicker:         time.NewTicker(5 * time.Minute),
		stopCleanup:           make(chan struct{}),
		// 🔥 AC-P1-4: 初始化SSE批处理相关字段
		updateBatchBuffer: make(map[string][]IncrementalUpdate),
		batchFlushTicker:  time.NewTicker(100 * time.Millisecond), // 100ms批处理窗口
		stopBatchFlush:    make(chan struct{}),
		// 🔥 异步DB写入队列：容量32，写满时降级为同步写（不丢数据）
		persistQueue:          make(chan persistTask, 32),
		structuredResultQueue: make(chan models.AttackChainResult, 4096),
	}

	// 🔥 AC-P2/P3: 初始化高级优化组件
	executor.resultProcessor = NewResultProcessor(db, executor, 3)          // 3个worker处理结果
	executor.timeoutCalculator = NewTimeoutCalculator(24 * time.Hour)       // 基础超时设为24小时（实际由各工具步骤控制）     // 默认30分钟基础超时
	executor.serializer = NewOptimizedSerializer(false)                     // 不包含大对象
	executor.nodeExecutorPool = NewNodeExecutorPool(5, 10)                  // 5个worker，最大10个并发
	executor.resultDeduplicator = NewResultDeduplicator(10000)              // 缓存10000个结果哈希
	executor.healthMonitor = NewConnectionHealthMonitor(db, 30*time.Second) // 30秒健康检查间隔

	executor.startWorkers()
	go executor.handleIncrementalUpdates()

	// 🔥 启动定期清理goroutine
	go executor.startCleanupRoutine()

	// 🔥 AC-P1-4: 启动批处理刷新goroutine
	go executor.startBatchFlushRoutine()

	// 🔥 启动异步DB写入worker（独立goroutine，不占用HTTP handler的DB连接）
	go executor.startPersistWorker()
	go executor.startStructuredResultWorker()

	return executor
}

// startPersistWorker 异步消费 persistQueue，串行写DB，不阻塞调用方
func (e *AttackChainExecutor) startPersistWorker() {
	log.Printf("💾 [异步持久化] persistWorker 已启动")
	for task := range e.persistQueue {
		err := e.db.Model(&models.AttackExecution{}).
			Where("id = ?", task.dbRecordID).
			Update("results", task.resultsJSON).Error
		if err != nil {
			log.Printf("❌ [异步持久化] 写DB失败 (ID=%d, execID=%s): %v", task.dbRecordID, task.executionID, err)
		} else {
			log.Printf("✅ [异步持久化] 成功写DB (ID=%d, execID=%s)", task.dbRecordID, task.executionID)
		}
	}
}

func (e *AttackChainExecutor) startStructuredResultWorker() {
	log.Printf("🧱 [结构化结果] structuredResultWorker 已启动")

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]models.AttackChainResult, 0, 256)

	flush := func() {
		if len(batch) == 0 || e.db == nil {
			return
		}

		rows := make([]models.AttackChainResult, len(batch))
		copy(rows, batch)
		batch = batch[:0]

		err := e.db.Clauses(clause.OnConflict{DoNothing: true}).
			CreateInBatches(rows, 200).Error
		if err != nil {
			log.Printf("❌ [结构化结果] 批量写入失败: %v", err)
			return
		}

		log.Printf("✅ [结构化结果] 已批量写入 %d 条结果", len(rows))
	}

	for {
		select {
		case row, ok := <-e.structuredResultQueue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, row)
			if len(batch) >= 200 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// startCleanupRoutine 启动定期清理例程
func (e *AttackChainExecutor) startCleanupRoutine() {
	log.Printf("🧹 [内存管理] 启动定期清理例程，间隔=5分钟")

	for {
		select {
		case <-e.cleanupTicker.C:
			e.cleanupOldExecutions()
			e.cleanupInactiveSubscribers()
			e.cleanupToolCache()
		case <-e.stopCleanup:
			e.cleanupTicker.Stop()
			log.Printf("🧹 [内存管理] 清理例程已停止")
			return
		}
	}
}

// cleanupOldExecutions 清理旧的执行上下文（防止内存泄漏）
func (e *AttackChainExecutor) cleanupOldExecutions() {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	cutoff := time.Now().Add(-2 * time.Hour) // 保留2小时内的执行（之前是24小时，太长导致内存泄漏）
	cleanedCount := 0

	for id, exec := range e.executions {
		// 只清理已完成且超过2小时的执行
		if exec.EndTime != nil && exec.EndTime.Before(cutoff) {
			// 🔥 释放大内存字段，帮助 GC 回收
			exec.Results = nil
			exec.NodeResults = nil
			exec.IncrementalUpdates = nil
			exec.LiveDataPool = nil
			exec.LiveDataPoolCounts = nil
			exec.Nodes = nil
			delete(e.executions, id)
			delete(e.subscribers, id)
			delete(e.subscriberLastActive, id)
			e.lastPersistMutex.Lock()
			delete(e.lastPersistTime, id)
			e.lastPersistMutex.Unlock()
			cleanedCount++
		}
	}

	if cleanedCount > 0 {
		log.Printf("🧹 [内存管理] 清理了 %d 个旧执行上下文，当前保留 %d 个", cleanedCount, len(e.executions))
	}
}

// cleanupInactiveSubscribers 清理不活跃的订阅者（防止channel泄漏）
func (e *AttackChainExecutor) cleanupInactiveSubscribers() {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	cutoff := time.Now().Add(-2 * time.Minute) // 2分钟不活跃则清理（之前是10分钟，太慢）
	cleanedCount := 0

	for execID, subs := range e.subscribers {
		lastActiveMap := e.subscriberLastActive[execID]
		if lastActiveMap == nil {
			continue
		}

		for ch, lastActive := range lastActiveMap {
			if lastActive.Before(cutoff) {
				// 关闭channel并从map中删除
				close(ch)
				delete(subs, ch)
				delete(lastActiveMap, ch)
				cleanedCount++
			}
		}

		// 如果该执行的所有订阅者都被清理了，删除整个条目
		if len(subs) == 0 {
			delete(e.subscribers, execID)
			delete(e.subscriberLastActive, execID)
		}
	}

	if cleanedCount > 0 {
		log.Printf("🧹 [内存管理] 清理了 %d 个不活跃订阅者", cleanedCount)
	}
}

func (e *AttackChainExecutor) snapshotSubscribers(executionID string) []chan IncrementalUpdate {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	subs, exists := e.subscribers[executionID]
	if !exists || len(subs) == 0 {
		return nil
	}

	copies := make([]chan IncrementalUpdate, 0, len(subs))
	for ch := range subs {
		copies = append(copies, ch)
	}
	return copies
}

func (e *AttackChainExecutor) markSubscriberActivities(executionID string, channels []chan IncrementalUpdate) {
	if len(channels) == 0 {
		return
	}

	now := time.Now()
	e.mutex.Lock()
	defer e.mutex.Unlock()

	lastActive := e.subscriberLastActive[executionID]
	if lastActive == nil {
		return
	}

	for _, ch := range channels {
		if _, exists := lastActive[ch]; exists {
			lastActive[ch] = now
		}
	}
}

// cleanupToolCache 清理过期的工具缓存
func (e *AttackChainExecutor) cleanupToolCache() {
	e.toolCacheMutex.Lock()
	defer e.toolCacheMutex.Unlock()

	cutoff := time.Now().Add(-5 * time.Minute) // 缓存5分钟过期
	cleanedCount := 0

	for name, entry := range e.toolCache {
		if entry.timestamp.Before(cutoff) {
			delete(e.toolCache, name)
			cleanedCount++
		}
	}

	if cleanedCount > 0 {
		log.Printf("🧹 [内存管理] 清理了 %d 个过期工具缓存条目", cleanedCount)
	}
}

// StopCleanup 停止清理例程（用于优雅关闭）
func (e *AttackChainExecutor) StopCleanup() {
	e.stopCleanupOnce.Do(func() {
		close(e.stopCleanup)
	})

	// 🔥 AC-P2/P3: 停止高级优化组件
	if e.resultProcessor != nil {
		e.resultProcessor.Stop()
		log.Printf("🔥 [优化] 结果处理器已停止")
	}
	if e.nodeExecutorPool != nil {
		e.nodeExecutorPool.Stop()
		log.Printf("🔥 [优化] 节点执行池已停止")
	}
	if e.healthMonitor != nil {
		e.healthMonitor.Stop()
		log.Printf("🔥 [优化] 连接健康监控已停止")
	}
}

// 🔥 AC-P1-4: startBatchFlushRoutine 启动批处理刷新例程
func (e *AttackChainExecutor) startBatchFlushRoutine() {
	log.Printf("📦 [SSE批处理] 启动批处理刷新例程，间隔=100ms")

	for {
		select {
		case <-e.batchFlushTicker.C:
			e.flushBatchUpdates()
		case <-e.stopBatchFlush:
			e.batchFlushTicker.Stop()
			// 最后一次刷新所有待发送的更新
			e.flushBatchUpdates()
			log.Printf("📦 [SSE批处理] 批处理刷新例程已停止")
			return
		}
	}
}

// 🔥 AC-P1-4: flushBatchUpdates 刷新所有待发送的批处理更新
func (e *AttackChainExecutor) flushBatchUpdates() {
	e.updateBatchMutex.Lock()
	defer e.updateBatchMutex.Unlock()

	if len(e.updateBatchBuffer) == 0 {
		return
	}

	totalFlushed := 0
	for executionID, updates := range e.updateBatchBuffer {
		if len(updates) == 0 {
			continue
		}

		subscriberCopies := e.snapshotSubscribers(executionID)
		delivered := make([]chan IncrementalUpdate, 0, len(subscriberCopies))
		for _, ch := range subscriberCopies {
			deliveredOne := false
			for _, update := range updates {
				select {
				case ch <- update:
					deliveredOne = true
				default:
					log.Printf("⚠️ [SSE批处理] 订阅者channel已满，跳过更新")
				}
			}
			if deliveredOne {
				delivered = append(delivered, ch)
			}
		}
		e.markSubscriberActivities(executionID, delivered)

		totalFlushed += len(updates)
		// 清空该执行的缓冲区
		delete(e.updateBatchBuffer, executionID)
	}

	if totalFlushed > 0 {
		log.Printf("📦 [SSE批处理] 刷新了 %d 条增量更新", totalFlushed)
	}
}

// 🔥 AC-P1-4: StopBatchFlush 停止批处理刷新例程（用于优雅关闭）
func (e *AttackChainExecutor) StopBatchFlush() {
	e.stopBatchFlushOnce.Do(func() {
		close(e.stopBatchFlush)
	})
}

// startWorkers 启动固定数量的 worker 处理队列
func (e *AttackChainExecutor) startWorkers() {
	for i := 0; i < e.workerCount; i++ {
		go func(workerID int) {
			for exec := range e.jobQueue {
				// 不设置总超时，每个工具步骤有自己的超时控制
				ctx, cancel := context.WithCancel(context.Background())
				exec.ctx = ctx
				exec.cancelFunc = cancel
				exec.Status = "running"
				exec.StartTime = time.Now()

				// 同步到内存映射（已存在时直接更新）
				e.mutex.Lock()
				e.executions[exec.ID] = exec
				e.mutex.Unlock()

				// 更新数据库状态为运行中
				if exec.DBRecordID > 0 {
					e.db.Model(&models.AttackExecution{}).
						Where("id = ?", exec.DBRecordID).
						Updates(map[string]interface{}{
							"status":     "running",
							"start_time": exec.StartTime,
						})
				}

				log.Printf("👷 worker-%d 开始执行: %s", workerID, exec.ID)
				e.executeChainAsync(exec)
				log.Printf("👷 worker-%d 完成执行: %s", workerID, exec.ID)
			}
		}(i + 1)
	}
}

func (e *AttackChainExecutor) handleIncrementalUpdates() {
	for update := range e.incrementalUpdateChan {
		log.Printf("[incremental] 增量更新: 执行=%s 类型=%s", update.ExecutionID, update.DataType)
	}
}

func (e *AttackChainExecutor) Subscribe(executionID string) chan IncrementalUpdate {
	ch := make(chan IncrementalUpdate, 100)
	e.mutex.Lock()
	defer e.mutex.Unlock()

	if e.subscribers[executionID] == nil {
		e.subscribers[executionID] = make(map[chan IncrementalUpdate]struct{})
	}
	e.subscribers[executionID][ch] = struct{}{}

	// 🔥 记录订阅者的最后活跃时间
	if e.subscriberLastActive[executionID] == nil {
		e.subscriberLastActive[executionID] = make(map[chan IncrementalUpdate]time.Time)
	}
	e.subscriberLastActive[executionID][ch] = time.Now()

	return ch
}

// UpdateSubscriberActivity 更新订阅者活跃时间（在发送消息时调用）
func (e *AttackChainExecutor) UpdateSubscriberActivity(executionID string, ch chan IncrementalUpdate) {
	e.markSubscriberActivities(executionID, []chan IncrementalUpdate{ch})
}

func (e *AttackChainExecutor) Unsubscribe(executionID string, ch chan IncrementalUpdate) {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	if subs, exists := e.subscribers[executionID]; exists {
		if _, ok := subs[ch]; ok {
			delete(subs, ch)
			close(ch)
		}
		if len(subs) == 0 {
			delete(e.subscribers, executionID)
		}
	}

	// 🔥 同时清理订阅者活跃时间记录
	if lastActive, exists := e.subscriberLastActive[executionID]; exists {
		delete(lastActive, ch)
		if len(lastActive) == 0 {
			delete(e.subscriberLastActive, executionID)
		}
	}
}

// ExecuteChain 执行攻击链
func (e *AttackChainExecutor) ExecuteChain(chainID uint, input string, options map[string]interface{}) (*ExecutionContext, error) {
	log.Printf("🚀 开始执行攻击链: chainID=%d, input=%s", chainID, input)
	options = cloneExecutionOptions(options)

	// 从options中提取项目ID
	var projectID uint
	if options != nil {
		if pid, exists := options["project_id"]; exists {
			if pidFloat, ok := pid.(float64); ok {
				projectID = uint(pidFloat)
			} else if pidUint, ok := pid.(uint); ok {
				projectID = pidUint
			} else if pidInt, ok := pid.(int); ok {
				projectID = uint(pidInt)
			}
			log.Printf("🔍 提取到项目ID: %d", projectID)
		}
	}

	// 更新项目状态为"running"
	if projectID > 0 {
		if err := e.db.Model(&assets.Project{}).Where("id = ?", projectID).Updates(map[string]interface{}{
			"status":       "running",
			"current_step": "开始执行攻击链...",
		}).Error; err != nil {
			log.Printf("⚠️ 更新项目状态失败: %v", err)
		} else {
			log.Printf("✅ 项目 %d 状态更新为 running", projectID)
		}
	}

	// 加载攻击链数据
	var chain models.AttackChain
	if err := e.db.Preload("Modules.Tools").First(&chain, chainID).Error; err != nil {
		return nil, fmt.Errorf("加载攻击链失败: %v", err)
	}

	// 如果options中包含攻击链配置，优先使用它
	if options != nil {
		if attackChainConfig, exists := options["attack_chain_config"]; exists {
			log.Printf("🔍 使用传入的攻击链配置: %+v", attackChainConfig)
			if configMap, ok := attackChainConfig.(map[string]interface{}); ok {
				// 如果有tool_nodes配置，使用它
				if toolNodesRaw, exists := configMap["tool_nodes"]; exists {
					if toolNodesBytes, err := json.Marshal(toolNodesRaw); err == nil {
						chain.ToolNodes = string(toolNodesBytes)
						log.Printf("✅ 更新攻击链工具节点配置")
					}
				}
			}
		}
	}

	// 解析工具节点
	var toolNodes []ToolNodeExecution
	if chain.ToolNodes != "" {
		var rawNodes []map[string]interface{}
		if err := json.Unmarshal([]byte(chain.ToolNodes), &rawNodes); err != nil {
			return nil, fmt.Errorf("解析工具节点失败: %v", err)
		}

		// 转换为执行节点
		for _, rawNode := range rawNodes {
			node := ToolNodeExecution{
				ID:       rawNode["id"].(string),
				Name:     rawNode["name"].(string),
				Type:     rawNode["type"].(string),
				Status:   "pending",
				Config:   rawNode["config"].(map[string]interface{}),
				Children: []string{},
				Progress: 0,
			}

			if toolMeta, err := e.getToolByName(node.Name); err == nil {
				node.AcceptedTypes = effectiveAcceptedTypesForTool(node.Name, parseDataTypeString(toolMeta.AcceptedDataTypes))
				node.OutputTypes = normalizeTypeList(parseDataTypeString(toolMeta.OutputDataTypes))
			} else {
				log.Printf("⚠️ 无法加载工具 %s 的类型配置: %v", node.Name, err)
			}

			if parentID, ok := rawNode["parent_id"].(string); ok {
				node.ParentID = parentID
			}

			// 处理children字段
			if children, ok := rawNode["children"]; ok {
				if childrenSlice, isSlice := children.([]interface{}); isSlice {
					for _, child := range childrenSlice {
						if childStr, isString := child.(string); isString {
							node.Children = append(node.Children, childStr)
						}
					}
				}
			}

			// 处理dependencies字段
			if dependencies, ok := rawNode["dependencies"]; ok {
				if depStr, isString := dependencies.(string); isString {
					node.Dependencies = depStr
				} else if depSlice, isSlice := dependencies.([]interface{}); isSlice {
					// 如果是数组，转换为JSON字符串
					if depBytes, err := json.Marshal(depSlice); err == nil {
						node.Dependencies = string(depBytes)
					}
				}
			}

			toolNodes = append(toolNodes, node)
		}

		// 🔧 关键修复：从children关系反推parent_id关系
		log.Printf("🔧 开始从children关系反推依赖关系（支持多父节点）")
		// 首先收集每个节点的所有父节点
		childToParents := make(map[string][]string) // child ID -> parent names
		idToNode := make(map[string]*ToolNodeExecution)

		for i := range toolNodes {
			idToNode[toolNodes[i].ID] = &toolNodes[i]
		}

		for i := range toolNodes {
			for _, childID := range toolNodes[i].Children {
				childToParents[childID] = append(childToParents[childID], toolNodes[i].Name)
				log.Printf("🔧 收集父子关系: %s (%s) -> child(%s)",
					toolNodes[i].Name, toolNodes[i].ID, childID)
			}
		}

		// 将收集到的父节点设置为Dependencies
		for childID, parentNames := range childToParents {
			if childNode, exists := idToNode[childID]; exists {
				// 如果已经有Dependencies，合并
				existingDeps := make(map[string]bool)
				if childNode.Dependencies != "" && childNode.Dependencies != "[]" {
					var deps []string
					if err := json.Unmarshal([]byte(childNode.Dependencies), &deps); err == nil {
						for _, dep := range deps {
							existingDeps[dep] = true
						}
					}
				}

				// 添加新的依赖
				for _, parentName := range parentNames {
					existingDeps[parentName] = true
				}

				// 转换为数组
				var allDeps []string
				for dep := range existingDeps {
					allDeps = append(allDeps, dep)
				}

				// 序列化为JSON
				if len(allDeps) > 0 {
					depsJSON, _ := json.Marshal(allDeps)
					childNode.Dependencies = string(depsJSON)
					log.Printf("🔧 设置节点 %s 的依赖: %v", childNode.Name, allDeps)
				}

				// 保持ParentID为第一个父节点（向后兼容）
				if childNode.ParentID == "" && len(parentNames) > 0 {
					if parentNode, ok := idToNode[childNode.ParentID]; ok {
						childNode.ParentID = parentNode.ID
					} else {
						// 找到第一个父节点的ID
						for i := range toolNodes {
							if toolNodes[i].Name == parentNames[0] {
								childNode.ParentID = toolNodes[i].ID
								break
							}
						}
					}
				}
			}
		}
	}

	// 创建执行上下文
	ctx, cancel := context.WithCancel(context.Background())
	executionID := fmt.Sprintf("exec_%d_%d", chainID, time.Now().UnixNano())
	_ = taskqueue.ClearExecutionControl(executionID)
	optionsSnapshot, _ := json.Marshal(options)
	graphSnapshot, _ := json.Marshal(toolNodes)

	execution := &ExecutionContext{
		ID:          executionID,
		ChainID:     chainID,
		ProjectID:   projectID,
		Status:      "queued",
		Input:       input,
		Results:     make(map[string]interface{}),
		Nodes:       toolNodes,
		NodeResults: make(map[string]*NodeResult),
		TotalSteps:  len(toolNodes),
		Options:     options,
		cancelFunc:  cancel,
		ctx:         ctx,
	}

	// 保存执行上下文
	e.mutex.Lock()
	e.executions[executionID] = execution
	e.mutex.Unlock()

	// 保存到数据库
	// 根据是否有项目ID来设置来源
	source := "single_target"
	if projectID > 0 {
		source = "project"
	}
	dbExecution := &models.AttackExecution{
		ExecUID:         executionID,
		ProjectID:       projectID,
		Source:          source,
		ChainID:         chainID,
		ChainName:       chain.Name,
		Target:          input,
		OptionsSnapshot: string(optionsSnapshot),
		GraphSnapshot:   string(graphSnapshot),
		Status:          "queued",
		TotalSteps:      len(toolNodes),
		Progress:        0,
	}

	if err := e.db.Create(dbExecution).Error; err != nil {
		log.Printf("❌ 保存执行记录失败: %v", err)
	} else {
		// 保存数据库记录ID到执行上下文中，用于后续更新
		execution.DBRecordID = dbExecution.ID
		log.Printf("✅ 创建执行记录，数据库ID: %d", dbExecution.ID)

		// 更新项目 latest_execution_id 为执行上下文ID（exec_xxx），便于前端实时进度查询
		if projectID > 0 {
			if err := e.db.Model(&assets.Project{}).
				Where("id = ?", projectID).
				Update("latest_execution_id", executionID).Error; err != nil {
				log.Printf("⚠️ 更新项目latest_execution_id失败: %v", err)
			} else {
				log.Printf("✅ 项目 %d 的latest_execution_id已更新为: %s", projectID, executionID)
			}
		}
	}

	// 入队等待执行
	if e.TaskClient != nil {
		// 🔥 通过 asynq + Redis 队列调度（持久化，重启不丢）
		payload, _ := json.Marshal(taskqueue.AttackChainPayload{
			TaskID:    executionID,
			ChainID:   chainID,
			Input:     input,
			ProjectID: projectID,
			Options:   options,
		})
		_, err := e.TaskClient.EnqueueTask(taskqueue.TypeAttackChain, payload,
			asynq.MaxRetry(0),
			asynq.Timeout(24*time.Hour),
			asynq.Queue("critical"),
		)
		if err != nil {
			log.Printf("⚠️ asynq 入队失败，回退到内存队列: %v", err)
			select {
			case e.jobQueue <- execution:
				log.Printf("📩 执行已入队(内存): %s", execution.ID)
			default:
				log.Printf("⚠️ 内存队列也满了，直接启动: %s", execution.ID)
				go e.executeChainAsync(execution)
			}
		} else {
			log.Printf("📩 执行已入队(asynq): %s", execution.ID)
		}
	} else {
		// 无 asynq 客户端，回退到内存队列
		select {
		case e.jobQueue <- execution:
			log.Printf("📩 执行已入队(内存): %s", execution.ID)
		default:
			log.Printf("⚠️ 执行队列已满，直接启动执行: %s", execution.ID)
			go e.executeChainAsync(execution)
		}
	}

	return execution, nil
}

// ExecuteChainByTaskID 供 asynq Worker 回调的执行方法
// asynq Worker 拿到任务后调用此方法，将 asynq 的 context 透传到底层模块
func (e *AttackChainExecutor) ExecuteChainByTaskID(ctx context.Context, chainID uint, input string, options map[string]interface{}) error {
	// 查找已创建的 ExecutionContext（ExecuteChain 入队前已创建）
	taskID := ""
	if options != nil {
		if tid, ok := options["_asynq_task_id"].(string); ok {
			taskID = tid
		}
	}

	// 🔥 分布式锁：防止 asynq 重投导致并发执行同一任务
	lockTTL := 30 * time.Minute
	lockID := taskID
	if lockID == "" {
		lockID = fmt.Sprintf("chain_%d_%s", chainID, input)
	}
	acquired, lockValue, lockErr := taskqueue.TryAcquireExecutionLock(lockID, lockTTL)
	if lockErr != nil {
		log.Printf("⚠️ [asynq] 获取分布式锁异常: %v，继续执行", lockErr)
	} else if !acquired {
		log.Printf("🔒 [asynq] 任务 %s 已被其他 Worker 执行，跳过", lockID)
		return nil // 不返回 error，避免 asynq 重试
	}
	// 执行完毕后释放锁
	defer taskqueue.ReleaseExecutionLock(lockID, lockValue)

	// 🔥 启动自动续期 goroutine（每隔 TTL/3 自动续期，防止长任务锁过期）
	lockRefreshStop := taskqueue.StartAutoRefreshLock(lockID, lockValue, lockTTL)
	defer close(lockRefreshStop)

	// 保存 lockValue 到 options，供 executeChainAsync 中备用
	if options == nil {
		options = make(map[string]interface{})
	}
	options["_lock_id"] = lockID
	options["_lock_value"] = lockValue

	// 🔥 防御终态：检查 DB 中是否已经完成/失败，避免重复执行
	if taskID != "" {
		var dbRecord models.AttackExecution
		if err := e.db.Where("exec_uid = ?", taskID).First(&dbRecord).Error; err == nil {
			if dbRecord.Status == "completed" || dbRecord.Status == "failed" || dbRecord.Status == "stopped" {
				log.Printf("🛑 [asynq] 任务 %s 已处于终态(%s)，跳过执行", taskID, dbRecord.Status)
				return nil
			}
		}
	}

	// 通过 taskID 查找内存中的 execution
	if taskID != "" {
		e.mutex.RLock()
		exec, exists := e.executions[taskID]
		e.mutex.RUnlock()
		if exists {
			log.Printf("🔗 [asynq] 找到已有执行上下文: %s，透传 asynq context", taskID)
			// 🔥 关键：用 asynq 的 ctx 替换 execution 的 ctx，实现级联取消
			asynqCtx, asynqCancel := context.WithCancel(ctx)
			exec.ctx = asynqCtx
			exec.cancelFunc = asynqCancel
			exec.Options = options
			e.executeChainAsync(exec)
			return nil
		}
	}

	// 🔥 断点续传：尝试从 DB 恢复执行上下文
	if taskID != "" {
		exec, restoreErr := e.restoreExecutionFromDB(ctx, taskID, options)
		if restoreErr != nil {
			log.Printf("⚠️ [asynq] 断点恢复失败: %v，将重新创建", restoreErr)
		} else if exec != nil {
			log.Printf("🔄 [asynq] 成功从 DB 恢复执行上下文: %s，进度: %.1f%%", taskID, exec.Progress)
			e.mutex.Lock()
			e.executions[exec.ID] = exec
			e.mutex.Unlock()
			e.executeChainAsync(exec)
			return nil
		}
	}

	// 如果内存中没有且无法恢复，重新创建并执行
	log.Printf("🔗 [asynq] 未找到执行上下文，重新创建: chain=%d", chainID)
	savedClient := e.TaskClient
	e.TaskClient = nil
	exec, err := e.ExecuteChain(chainID, input, options)
	e.TaskClient = savedClient
	if err != nil {
		return err
	}

	// 🔥 替换 ctx 为 asynq 的 ctx
	asynqCtx, asynqCancel := context.WithCancel(ctx)
	exec.ctx = asynqCtx
	exec.cancelFunc = asynqCancel
	_ = exec
	return nil
}

// restoreExecutionFromDB 从数据库恢复执行上下文（断点续传的核心）
func (e *AttackChainExecutor) restoreExecutionFromDB(ctx context.Context, execUID string, options map[string]interface{}) (*ExecutionContext, error) {
	var record models.AttackExecution
	if err := e.db.Where("exec_uid = ?", execUID).First(&record).Error; err != nil {
		return nil, fmt.Errorf("DB 查询失败: %w", err)
	}

	// stopping/force_stopping 也要恢复，让 worker 消费控制信号并确认 stopped。
	if record.Status != "running" && record.Status != "pending" && record.Status != "queued" &&
		record.Status != "stopping" && record.Status != "force_stopping" {
		return nil, fmt.Errorf("执行状态为 %s，不需要恢复", record.Status)
	}
	if len(options) == 0 && strings.TrimSpace(record.OptionsSnapshot) != "" {
		var restoredOptions map[string]interface{}
		if err := json.Unmarshal([]byte(record.OptionsSnapshot), &restoredOptions); err == nil {
			options = restoredOptions
		}
	}

	var toolNodes []ToolNodeExecution
	if strings.TrimSpace(record.GraphSnapshot) != "" {
		if err := json.Unmarshal([]byte(record.GraphSnapshot), &toolNodes); err != nil {
			return nil, fmt.Errorf("解析执行图快照失败: %w", err)
		}
	}

	// 旧执行没有图快照时，兼容读取当前攻击链定义。
	if len(toolNodes) == 0 {
		var chain models.AttackChain
		if err := e.db.Preload("Modules.Tools").First(&chain, record.ChainID).Error; err != nil {
			return nil, fmt.Errorf("加载攻击链失败: %w", err)
		}
		if chain.ToolNodes == "" {
			return nil, fmt.Errorf("攻击链 %d 没有可恢复的工具节点", record.ChainID)
		}
		var rawNodes []map[string]interface{}
		if err := json.Unmarshal([]byte(chain.ToolNodes), &rawNodes); err != nil {
			return nil, fmt.Errorf("解析工具节点失败: %v", err)
		}
		for _, rawNode := range rawNodes {
			node := ToolNodeExecution{
				ID:       rawNode["id"].(string),
				Name:     rawNode["name"].(string),
				Type:     rawNode["type"].(string),
				Status:   "pending",
				Config:   rawNode["config"].(map[string]interface{}),
				Children: []string{},
			}
			if toolMeta, err := e.getToolByName(node.Name); err == nil {
				node.AcceptedTypes = effectiveAcceptedTypesForTool(node.Name, parseDataTypeString(toolMeta.AcceptedDataTypes))
				node.OutputTypes = normalizeTypeList(parseDataTypeString(toolMeta.OutputDataTypes))
			}
			if parentID, ok := rawNode["parent_id"].(string); ok {
				node.ParentID = parentID
			}
			if children, ok := rawNode["children"]; ok {
				if childrenSlice, isSlice := children.([]interface{}); isSlice {
					for _, child := range childrenSlice {
						if childStr, isString := child.(string); isString {
							node.Children = append(node.Children, childStr)
						}
					}
				}
			}
			if dependencies, ok := rawNode["dependencies"]; ok {
				if depStr, isString := dependencies.(string); isString {
					node.Dependencies = depStr
				} else if depSlice, isSlice := dependencies.([]interface{}); isSlice {
					if depBytes, err := json.Marshal(depSlice); err == nil {
						node.Dependencies = string(depBytes)
					}
				}
			}
			toolNodes = append(toolNodes, node)
		}

		// 从 children 反推 parent_id（与 ExecuteChain 中相同）
		idToNode := make(map[string]*ToolNodeExecution)
		childToParents := make(map[string][]string)
		for i := range toolNodes {
			idToNode[toolNodes[i].ID] = &toolNodes[i]
		}
		for i := range toolNodes {
			for _, childID := range toolNodes[i].Children {
				childToParents[childID] = append(childToParents[childID], toolNodes[i].Name)
			}
		}
		for childID, parentNames := range childToParents {
			if childNode, exists := idToNode[childID]; exists {
				existingDeps := make(map[string]bool)
				if childNode.Dependencies != "" && childNode.Dependencies != "[]" {
					var deps []string
					if err := json.Unmarshal([]byte(childNode.Dependencies), &deps); err == nil {
						for _, dep := range deps {
							existingDeps[dep] = true
						}
					}
				}
				for _, pn := range parentNames {
					existingDeps[pn] = true
				}
				var allDeps []string
				for dep := range existingDeps {
					allDeps = append(allDeps, dep)
				}
				if len(allDeps) > 0 {
					depsJSON, _ := json.Marshal(allDeps)
					childNode.Dependencies = string(depsJSON)
				}
				if childNode.ParentID == "" && len(parentNames) > 0 {
					for i := range toolNodes {
						if toolNodes[i].Name == parentNames[0] {
							childNode.ParentID = toolNodes[i].ID
							break
						}
					}
				}
			}
		}
	}

	// 创建执行上下文
	asynqCtx, asynqCancel := context.WithCancel(ctx)
	execution := &ExecutionContext{
		ID:          record.ExecUID,
		ChainID:     record.ChainID,
		ProjectID:   record.ProjectID,
		DBRecordID:  record.ID,
		Status:      "running",
		Input:       record.Target,
		Results:     make(map[string]interface{}),
		Nodes:       toolNodes,
		NodeResults: make(map[string]*NodeResult),
		TotalSteps:  len(toolNodes),
		Progress:    record.Progress,
		Options:     options,
		cancelFunc:  asynqCancel,
		ctx:         asynqCtx,
	}

	// 🔥 断点续传核心：从 nodes_snapshot 恢复已完成节点状态
	if record.NodesSnapshot != "" {
		var snapshot map[string]interface{}
		if err := json.Unmarshal([]byte(record.NodesSnapshot), &snapshot); err == nil {
			if nodesRaw, ok := snapshot["nodes"]; ok {
				nodesBytes, _ := json.Marshal(nodesRaw)
				var savedNodes []ToolNodeExecution
				if err := json.Unmarshal(nodesBytes, &savedNodes); err == nil {
					// 用 DB 中保存的节点状态覆盖新创建的节点
					savedMap := make(map[string]*ToolNodeExecution)
					for i := range savedNodes {
						savedMap[savedNodes[i].ID] = &savedNodes[i]
					}
					for i := range execution.Nodes {
						if saved, ok := savedMap[execution.Nodes[i].ID]; ok {
							execution.Nodes[i].Status = saved.Status
							execution.Nodes[i].Progress = saved.Progress
							execution.Nodes[i].OutputData = saved.OutputData
							execution.Nodes[i].Error = saved.Error
							execution.Nodes[i].StartTime = saved.StartTime
							execution.Nodes[i].EndTime = saved.EndTime
						}
					}
					log.Printf("🔄 已从 nodes_snapshot 恢复 %d 个节点状态", len(savedNodes))
				}
			}
		}
	}

	// 🔥 从 Results 中恢复 data_pool（断点续传后需要恢复全局数据池）
	if record.Results != "" {
		var savedResults map[string]interface{}
		if err := json.Unmarshal([]byte(record.Results), &savedResults); err == nil {
			execution.Results = savedResults
		}
	}

	return execution, nil
}

func (e *AttackChainExecutor) readExecutionControl(executionID string) (taskqueue.ExecutionControl, bool, error) {
	if e != nil && e.executionControlReader != nil {
		return e.executionControlReader(executionID)
	}
	return taskqueue.GetExecutionControl(executionID)
}

func (e *AttackChainExecutor) clearExecutionControl(executionID string) {
	if e != nil && e.executionControlClearer != nil {
		_ = e.executionControlClearer(executionID)
		return
	}
	if control, requested, err := taskqueue.GetExecutionControl(executionID); err == nil && requested && control.RequestID != "" {
		_, _ = taskqueue.ClearExecutionControlIfRequestID(executionID, control.RequestID)
		return
	}
	_ = taskqueue.ClearExecutionControl(executionID)
}

func (e *AttackChainExecutor) executionStopControl(executionID string) (taskqueue.ExecutionControl, bool) {
	redisControl, redisRequested, err := e.readExecutionControl(executionID)
	dbControl := taskqueue.ExecutionControl{}
	dbRequested := false
	if e != nil && e.db != nil {
		var execution models.AttackExecution
		if dbErr := e.db.Select("status").Where("exec_uid = ?", executionID).First(&execution).Error; dbErr == nil {
			switch strings.ToLower(strings.TrimSpace(execution.Status)) {
			case "force_stopping":
				dbControl = taskqueue.ExecutionControl{Mode: taskqueue.ExecutionControlForce}
				dbRequested = true
			case "stopping":
				dbControl = taskqueue.ExecutionControl{Mode: taskqueue.ExecutionControlGraceful}
				dbRequested = true
			}
		}
	}
	if err != nil {
		log.Printf("⚠️ [执行控制] 读取停止信号失败: execution=%s err=%v", executionID, err)
	}
	if (redisRequested && redisControl.Mode == taskqueue.ExecutionControlForce) ||
		(dbRequested && dbControl.Mode == taskqueue.ExecutionControlForce) {
		if redisRequested {
			redisControl.Mode = taskqueue.ExecutionControlForce
			return redisControl, true
		}
		return dbControl, true
	}
	if redisRequested {
		return redisControl, true
	}
	if dbRequested {
		return dbControl, true
	}
	return taskqueue.ExecutionControl{}, false
}

func cloneExecutionOptions(options map[string]interface{}) map[string]interface{} {
	if len(options) == 0 {
		return map[string]interface{}{}
	}
	raw, err := json.Marshal(options)
	if err == nil {
		var cloned map[string]interface{}
		if err := json.Unmarshal(raw, &cloned); err == nil {
			return cloned
		}
	}
	return cloneMap(options)
}

func executionStopMessage(control taskqueue.ExecutionControl) string {
	if control.Mode == taskqueue.ExecutionControlForce {
		return "用户已强制停止执行"
	}
	return "用户已请求停止，当前在途节点已收尾"
}

func (e *AttackChainExecutor) stopAtExecutionBoundary(execution *ExecutionContext) error {
	control, requested := e.executionStopControl(execution.ID)
	if !requested {
		return nil
	}
	execution.Status = "stopped"
	execution.ErrorMessage = executionStopMessage(control)
	return fmt.Errorf("%w: %s", errExecutionStopped, execution.ErrorMessage)
}

func (e *AttackChainExecutor) startExecutionControlWatcher(execution *ExecutionContext) func() {
	if execution == nil || execution.ID == "" {
		return func() {}
	}
	done := make(chan struct{})
	var once sync.Once
	check := func() {
		control, requested := e.executionStopControl(execution.ID)
		if !requested || control.Mode != taskqueue.ExecutionControlForce {
			return
		}
		if execution.cancelFunc != nil {
			execution.cancelFunc()
		}
	}
	check()
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				check()
			}
		}
	}()
	return func() {
		once.Do(func() { close(done) })
	}
}

func (e *AttackChainExecutor) finalizeStoppedExecution(execution *ExecutionContext, control taskqueue.ExecutionControl) {
	execution.Status = "stopped"
	execution.ErrorMessage = executionStopMessage(control)
	log.Printf("⏹️ 攻击链已由 worker 确认停止: %s mode=%s", execution.ID, control.Mode)
	e.updateCurrentProjectExecutionStatus(execution, "stopped", "执行已停止")
	e.publishIncrementalUpdate(execution, "execution_stopped", map[string]interface{}{
		"status": execution.Status,
		"mode":   control.Mode,
	})
	taskqueue.AppendTaskEvent(execution.ID, "log", "warn", "control", execution.ErrorMessage, map[string]interface{}{
		"task_type": taskqueue.TypeAttackChain,
		"mode":      control.Mode,
	})
}

func (e *AttackChainExecutor) updateCurrentProjectExecutionStatus(execution *ExecutionContext, status, currentStep string) {
	if e == nil || e.db == nil || execution == nil || execution.ProjectID == 0 || strings.TrimSpace(execution.ID) == "" {
		return
	}
	result := e.db.Model(&assets.Project{}).
		Where("id = ? AND latest_execution_id = ?", execution.ProjectID, execution.ID).
		Updates(map[string]interface{}{
			"status":       status,
			"current_step": currentStep,
		})
	if result.Error != nil {
		log.Printf("⚠️ 更新项目当前执行状态失败: project=%d execution=%s status=%s err=%v", execution.ProjectID, execution.ID, status, result.Error)
	}
}

// executeChainAsync 异步执行攻击链
func (e *AttackChainExecutor) executeChainAsync(execution *ExecutionContext) {
	defer func() {
		if r := recover(); r != nil {
			errMsg := fmt.Sprintf("执行异常: %v", r)
			log.Printf("🔥 攻击链执行 PANIC: %s\n%s", errMsg, string(debug.Stack()))
			execution.Status = "failed"
			execution.ErrorMessage = errMsg
			// 🔥 写入 Redis 状态，确保前端能感知到失败
			taskqueue.SetTaskStatus(execution.ID, taskqueue.TypeAttackChain, "failed", execution.Progress, errMsg)
			e.finishExecutionProcess(execution)
		}
	}()

	log.Printf("🔄 开始异步执行攻击链: %s", execution.ID)
	stopControlWatcher := e.startExecutionControlWatcher(execution)
	defer stopControlWatcher()

	// 解析输入数据
	var inputData []interface{}
	if execution.Input != "" {
		// 支持多种分隔符：逗号、换行符、分号
		var items []string

		// 首先按换行符分割
		lines := strings.Split(execution.Input, "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" {
				// 如果行中还包含逗号或分号，进一步分割
				if strings.Contains(line, ",") {
					for _, item := range strings.Split(line, ",") {
						if item = strings.TrimSpace(item); item != "" {
							items = append(items, item)
						}
					}
				} else if strings.Contains(line, ";") {
					for _, item := range strings.Split(line, ";") {
						if item = strings.TrimSpace(item); item != "" {
							items = append(items, item)
						}
					}
				} else {
					items = append(items, line)
				}
			}
		}

		// 为每个项目创建数据结构
		for _, item := range items {
			if item != "" {
				inputData = append(inputData, map[string]interface{}{
					"type":  "initial_input",
					"value": item,
				})
			}
		}

		log.Printf("📥 解析输入数据: 原始输入长度=%d, 解析出%d个目标", len(execution.Input), len(inputData))
	}

	// 处理单站渗透传入的初始数据（从options中提取）
	if execution.Options != nil {
		if initialData, exists := execution.Options["initial_data"]; exists {
			if dataList, ok := initialData.([]interface{}); ok {
				for _, item := range dataList {
					if dataMap, ok := item.(map[string]interface{}); ok {
						inputData = append(inputData, dataMap)
						log.Printf("📍 添加初始数据到数据池: type=%v, value=%v", dataMap["type"], dataMap["value"])
					}
				}
				log.Printf("📥 从options添加了 %d 条初始数据", len(dataList))
			}
		}
	}

	// 🔧 调试日志：打印所有输入项
	log.Printf("🔧 [调试] 原始输入 execution.Input: %s", execution.Input)
	log.Printf("🔧 [调试] 数据池总数: %d", len(inputData))
	for i, data := range inputData {
		log.Printf("🔧 [调试] inputData[%d]: %+v", i, data)
	}

	// 构建执行图
	executionGraph := e.buildExecutionGraph(execution.Nodes)

	// 按拓扑顺序执行节点
	runErr := e.executeNodes(execution, executionGraph, inputData)
	control, stopRequested := e.executionStopControl(execution.ID)
	if errors.Is(runErr, errExecutionStopPendingChildAck) {
		status := "force_stopping"
		if control.Mode == taskqueue.ExecutionControlGraceful {
			status = "stopping"
		}
		execution.Status = status
		execution.ErrorMessage = runErr.Error()
		taskqueue.SetTaskStatus(execution.ID, taskqueue.TypeAttackChain, status, execution.Progress, execution.ErrorMessage)
		e.publishIncrementalUpdate(execution, "execution_status", map[string]interface{}{
			"status":  status,
			"message": execution.ErrorMessage,
		})
		log.Printf("⏳ 攻击链等待子任务停止 ACK，保留过渡状态: execution=%s status=%s", execution.ID, status)
		return
	}
	if errors.Is(runErr, errExecutionStopped) || stopRequested {
		e.finalizeStoppedExecution(execution, control)
	} else if runErr != nil {
		execution.Status = "failed"
		execution.ErrorMessage = runErr.Error()
		log.Printf("❌ 攻击链执行失败: %v", runErr)

		e.updateCurrentProjectExecutionStatus(execution, "failed", "执行失败")
	} else {
		execution.Status = "completed"
		execution.Progress = 100
		log.Printf("✅ 攻击链执行完成: %s", execution.ID)

		// 旧执行晚到时不得覆盖同项目的新执行状态。
		if execution.ProjectID > 0 {
			e.updateCurrentProjectExecutionStatus(execution, "completed", "执行完成")
			log.Printf("✅ 项目 %d 状态更新为 completed", execution.ProjectID)
		}

		// 🔥 发布执行完成的增量更新
		e.publishIncrementalUpdate(execution, "execution_complete", map[string]interface{}{
			"status":   "completed",
			"progress": 100,
		})
	}

	e.finishExecutionProcess(execution)
}

// buildExecutionGraph 构建执行图
func (e *AttackChainExecutor) buildExecutionGraph(nodes []ToolNodeExecution) map[string][]string {
	graph := make(map[string][]string)

	// 构建节点名称到ID的映射
	nameToID := make(map[string]string)
	for _, node := range nodes {
		nameToID[node.Name] = node.ID
	}

	// 构建依赖关系图 - 使用Dependencies字段
	for _, node := range nodes {
		// 1. 处理ParentID依赖（旧方式，保持兼容性）
		if node.ParentID != "" {
			if _, exists := graph[node.ParentID]; !exists {
				graph[node.ParentID] = []string{}
			}
			graph[node.ParentID] = append(graph[node.ParentID], node.ID)
		}

		// 2. 处理Dependencies字段依赖（新方式，正确方式）
		if node.Dependencies != "" {
			var dependencies []string
			if err := json.Unmarshal([]byte(node.Dependencies), &dependencies); err == nil {
				log.Printf("🔗 节点 %s 的依赖关系: %v", node.Name, dependencies)

				// 为每个依赖建立关系
				for _, depName := range dependencies {
					if depID, exists := nameToID[depName]; exists {
						if _, graphExists := graph[depID]; !graphExists {
							graph[depID] = []string{}
						}
						graph[depID] = append(graph[depID], node.ID)
						log.Printf("🔗 建立依赖关系: %s (%s) -> %s (%s)", depName, depID, node.Name, node.ID)
					} else {
						log.Printf("⚠️ 找不到依赖节点: %s (被 %s 依赖)", depName, node.Name)
					}
				}
			} else if node.Dependencies != "[]" && node.Dependencies != "" {
				log.Printf("⚠️ 解析依赖关系失败: %s, 错误: %v", node.Dependencies, err)
			}
		}
	}

	return graph
}

// topologicalSort 基于Dependencies字段进行拓扑排序
func (e *AttackChainExecutor) topologicalSort(nodes []*ToolNodeExecution) []*ToolNodeExecution {
	// 构建节点名称到节点的映射
	nameToNode := make(map[string]*ToolNodeExecution)
	for _, node := range nodes {
		nameToNode[node.Name] = node
	}

	// 构建依赖图和入度统计
	inDegree := make(map[string]int)
	dependents := make(map[string][]string) // 依赖关系：被依赖的节点 -> 依赖它的节点列表

	// 初始化所有节点的入度为0
	for _, node := range nodes {
		inDegree[node.Name] = 0
	}

	// 构建节点ID到名称的映射
	idToName := make(map[string]string)
	for _, node := range nodes {
		idToName[node.ID] = node.Name
	}

	// 解析依赖关系 - 支持两种方式
	for _, node := range nodes {
		// 方式1：使用Dependencies字段
		if node.Dependencies != "" && node.Dependencies != "[]" {
			var dependencies []string
			if err := json.Unmarshal([]byte(node.Dependencies), &dependencies); err == nil {
				// 当前节点依赖这些节点，所以入度增加
				inDegree[node.Name] = len(dependencies)

				// 建立反向依赖关系
				for _, depName := range dependencies {
					if _, exists := nameToNode[depName]; exists {
						dependents[depName] = append(dependents[depName], node.Name)
						log.Printf("🔗 依赖关系(Dependencies): %s -> %s", depName, node.Name)
					} else {
						log.Printf("⚠️ 找不到依赖节点: %s (被 %s 依赖)", depName, node.Name)
					}
				}
			} else {
				log.Printf("⚠️ 解析依赖关系失败: %s, 错误: %v", node.Dependencies, err)
			}
		}

		// 方式2：使用ParentID字段（如果Dependencies为空）
		if (node.Dependencies == "" || node.Dependencies == "[]") && node.ParentID != "" {
			if parentName, exists := idToName[node.ParentID]; exists {
				inDegree[node.Name]++
				dependents[parentName] = append(dependents[parentName], node.Name)
				log.Printf("🔗 依赖关系(ParentID): %s -> %s", parentName, node.Name)
			}
		}
	}

	// Kahn算法进行拓扑排序
	var result []*ToolNodeExecution
	queue := make([]*ToolNodeExecution, 0)

	// 找到所有入度为0的节点（没有依赖的节点）
	for _, node := range nodes {
		if inDegree[node.Name] == 0 {
			queue = append(queue, node)
			log.Printf("🎯 根节点（无依赖）: %s", node.Name)
		}
	}

	// 如果没有根节点，说明有循环依赖，选择第一个节点作为起点
	if len(queue) == 0 {
		log.Printf("⚠️ 没有找到根节点，可能存在循环依赖，选择第一个节点作为起点")
		if len(nodes) > 0 {
			queue = append(queue, nodes[0])
		}
	}

	// 执行拓扑排序
	for len(queue) > 0 {
		// 取出队列中的第一个节点
		current := queue[0]
		queue = queue[1:]
		result = append(result, current)

		log.Printf("✅ 添加到执行序列: %s", current.Name)

		// 处理当前节点的所有依赖者
		for _, dependentName := range dependents[current.Name] {
			inDegree[dependentName]--
			if inDegree[dependentName] == 0 {
				// 依赖者的所有依赖都已满足，可以执行
				if dependentNode, exists := nameToNode[dependentName]; exists {
					queue = append(queue, dependentNode)
					log.Printf("🎯 依赖满足，加入队列: %s", dependentName)
				}
			}
		}
	}

	// 检查是否有未处理的节点（可能存在循环依赖）
	if len(result) < len(nodes) {
		log.Printf("⚠️ 拓扑排序未处理所有节点，可能存在循环依赖")
		for _, node := range nodes {
			found := false
			for _, sortedNode := range result {
				if sortedNode.Name == node.Name {
					found = true
					break
				}
			}
			if !found {
				result = append(result, node)
				log.Printf("⚠️ 强制添加未处理节点: %s", node.Name)
			}
		}
	}

	return result
}

// executeNodes 按拓扑顺序执行节点 - 简化可靠版本
func (e *AttackChainExecutor) executeNodes(execution *ExecutionContext, graph map[string][]string, inputData []interface{}) error {
	log.Printf("🚀 开始执行攻击链，采用简化执行模式")

	// 构建节点映射
	nodeMap := make(map[string]*ToolNodeExecution)
	for i := range execution.Nodes {
		nodeMap[execution.Nodes[i].ID] = &execution.Nodes[i]
	}

	// 🎯 使用拓扑排序进行顺序执行
	log.Printf("🎯 开始拓扑排序执行模式")

	// 构建节点指针数组
	var nodePointers []*ToolNodeExecution
	for i := range execution.Nodes {
		nodePointers = append(nodePointers, &execution.Nodes[i])
	}

	// 使用拓扑排序确定执行顺序
	sortedNodes := e.topologicalSort(nodePointers)
	log.Printf("🎯 拓扑排序完成，执行顺序: %v", func() []string {
		var names []string
		for _, node := range sortedNodes {
			names = append(names, node.Name)
		}
		return names
	}())

	// 🎯 建立全局数据池，按工具输出类型分类存储
	globalDataPool := make(map[string][]interface{})

	// 初始化数据池 - 将用户输入数据按类型分类
	log.Printf("🎯 初始化全局数据池，用户输入数据: %d 条", len(inputData))
	for _, data := range inputData {
		if dataMap, ok := data.(map[string]interface{}); ok {
			// 处理结构化数据
			if dataType, exists := dataMap["type"].(string); exists {
				globalDataPool[dataType] = append(globalDataPool[dataType], data)
				log.Printf("📥 初始数据入池: 类型=%s, 数据=%v", dataType, dataMap["value"])
			}
		} else if dataStr, ok := data.(string); ok {
			// 处理原始字符串输入（智能目标处理器的输入）
			stringData := map[string]interface{}{
				"type":   "user_input",
				"value":  dataStr,
				"source": "user",
			}
			globalDataPool["user_input"] = append(globalDataPool["user_input"], stringData)
			log.Printf("📥 初始字符串数据入池: 类型=user_input, 数据=%s", dataStr)
		}
	}

	// 🚀 按层级并发执行节点（同一层级的节点并发执行，不同层级串行执行）
	var allResults []interface{}
	executionLevels := e.buildNodeLevels(sortedNodes)

	log.Printf("🔍 攻击链分为 %d 个层级，将按层级并发执行", len(executionLevels))

	// 🔥 断点续传：从 execution.Results["data_pool"] 恢复全局数据池
	if savedPool, ok := execution.Results["data_pool"]; ok {
		if poolMap, ok := savedPool.(map[string]interface{}); ok {
			for k, v := range poolMap {
				if arr, ok := v.([]interface{}); ok {
					globalDataPool[k] = arr
					log.Printf("🔄 [断点恢复] 从 data_pool 恢复: %s = %d 条", k, len(arr))
				}
			}
		}
	}

	for levelIdx, levelNodes := range executionLevels {
		if err := e.stopAtExecutionBoundary(execution); err != nil {
			log.Printf("⏹️ 攻击链在第 %d 层开始前停止: %s", levelIdx+1, execution.ID)
			return err
		}
		// 🔥 检查 context 是否已取消（asynq 任务取消 / 用户手动停止）
		if execution.ctx != nil {
			select {
			case <-execution.ctx.Done():
				log.Printf("⏹️ 攻击链被取消（第 %d 层执行前）: %s", levelIdx+1, execution.ID)
				execution.Status = "stopped"
				execution.ErrorMessage = "任务被取消"
				return fmt.Errorf("%w: %v", errExecutionStopped, execution.ctx.Err())
			default:
			}
		}

		// 🔥 断点续传：跳过已完成的层级
		if e.isLevelAlreadyCompleted(execution, levelNodes) {
			log.Printf("⏭️ 跳过已完成层级 %d（%d 个工具均已完成）", levelIdx+1, len(levelNodes))
			// 即使跳过也要恢复 allResults（从节点的 OutputData 中收集）
			for _, node := range levelNodes {
				if node.OutputData != nil {
					allResults = append(allResults, node.OutputData...)
				}
			}
			execution.Progress = float64(levelIdx+1) / float64(len(executionLevels)) * 100
			continue
		}

		log.Printf("🎯 === 开始执行第 %d 层，共 %d 个工具 ===", levelIdx+1, len(levelNodes))

		// 🚀 如果同一层级有多个工具，并发执行
		if len(levelNodes) > 1 {
			log.Printf("⚡ 第 %d 层有 %d 个分支，并发执行！", levelIdx+1, len(levelNodes))
			levelResults, err := e.executeLevelConcurrently(execution, levelNodes, globalDataPool)
			if err != nil {
				log.Printf("❌ 第 %d 层执行失败: %v", levelIdx+1, err)
				return fmt.Errorf("第 %d 层执行失败: %v", levelIdx+1, err)
			}
			allResults = append(allResults, levelResults...)
		} else {
			// 只有一个工具，直接执行
			node := levelNodes[0]
			if err := e.stopAtExecutionBoundary(execution); err != nil {
				return err
			}
			if execution.ctx != nil {
				select {
				case <-execution.ctx.Done():
					return fmt.Errorf("%w: %v", errExecutionStopped, execution.ctx.Err())
				default:
				}
			}
			log.Printf("🎯 [层级%d] 开始执行工具: %s", levelIdx+1, node.Name)

			inputForCurrentNode := e.selectDataForTool(node, globalDataPool)
			log.Printf("🔍 工具 %s 输入数据: %d 条", node.Name, len(inputForCurrentNode))

			nodeResult, err := e.executeSingleNode(execution.ctx, execution, node, inputForCurrentNode)
			if err != nil {
				log.Printf("❌ 工具 %s 执行失败: %v", node.Name, err)
				return fmt.Errorf("工具 %s 执行失败: %w", node.Name, err)
			}

			e.addResultsToGlobalPool(execution, node, nodeResult, globalDataPool)
			execution.UpdateLiveDataPool(globalDataPool) // 🔥 实时同步到安全快照
			allResults = append(allResults, nodeResult...)
		}

		// 🔥 每层完成后强制持久化数据池（跳过防抖），确保刷新页面不会看到旧进度
		e.persistDataPool(execution, globalDataPool, true)
		if err := e.stopAtExecutionBoundary(execution); err != nil {
			log.Printf("⏹️ 攻击链在第 %d 层完成后停止: %s", levelIdx+1, execution.ID)
			return err
		}

		execution.Progress = float64(levelIdx+1) / float64(len(executionLevels)) * 100
		log.Printf("📊 总体进度: %.1f%%", execution.Progress)

		// 🔥 实时同步进度到 Redis（前端轮询可立即感知）
		taskqueue.SetTaskStatus(execution.ID, taskqueue.TypeAttackChain, "running",
			execution.Progress, fmt.Sprintf("第 %d/%d 层完成", levelIdx+1, len(executionLevels)))

		// 🔥 实时更新 DB 进度（防止重启丢失中间状态）+ 保存 nodes 快照
		if execution.DBRecordID > 0 {
			nodesJSON, _ := json.Marshal(execution.Nodes)
			e.db.Model(&models.AttackExecution{}).Where("id = ?", execution.DBRecordID).
				Updates(map[string]interface{}{
					"progress":       execution.Progress,
					"status":         "running",
					"nodes_snapshot": string(nodesJSON),
				})
		}

		// 🔥 分布式锁续期：每层完成后刷新锁 TTL，防止长时间执行导致锁过期
		if execution.Options != nil {
			if lockID, ok := execution.Options["_lock_id"].(string); ok {
				if lockVal, ok := execution.Options["_lock_value"].(string); ok {
					taskqueue.RefreshExecutionLock(lockID, lockVal, 30*time.Minute)
				}
			}
		}

		log.Printf("✅ === 第 %d 层执行完成 ===\n", levelIdx+1)
	}

	// 保存最终结果（限制内存中保留的结果数量）
	// 🔥 全部结果已通过 persistDataPool 写入 DB，内存中只保留摘要
	if len(allResults) > 5000 {
		log.Printf("⚠️ [内存优化] 结果集过大(%d条)，内存中只保留最后5000条", len(allResults))
		allResults = allResults[len(allResults)-5000:]
	}
	execution.Results["output_data"] = allResults
	// 🔥 关键修复：保存分类后的数据池到 data_pool，供前端结算报告使用（强制跳过防抖）
	e.persistDataPool(execution, globalDataPool, true)

	log.Printf("✅ 攻击链执行完成，最终数据: %d 条", len(allResults))
	log.Printf("🎯 数据池最终状态:")
	for dataType, dataList := range globalDataPool {
		log.Printf("  - %s: %d 条", dataType, len(dataList))
	}
	return nil
}

// buildNodeLevels 根据拓扑排序后的节点，构建执行层级（同一层级的节点可以并发执行）
func (e *AttackChainExecutor) buildNodeLevels(sortedNodes []*ToolNodeExecution) [][]*ToolNodeExecution {
	// 构建节点依赖映射
	nodeMap := make(map[string]*ToolNodeExecution)
	nameToID := make(map[string]string)           // name -> id
	idToName := make(map[string]string)           // id -> name
	dependsOn := make(map[string]map[string]bool) // node name -> {dependency names}

	// 第一遍：建立映射
	for _, node := range sortedNodes {
		nodeMap[node.Name] = node
		nameToID[node.Name] = node.ID
		idToName[node.ID] = node.Name
		dependsOn[node.Name] = make(map[string]bool)
	}

	// 第二遍：解析显式依赖关系（ParentID/Dependencies）
	for _, node := range sortedNodes {
		// 方式1：使用Dependencies字段
		if node.Dependencies != "" && node.Dependencies != "[]" {
			var dependencies []string
			if err := json.Unmarshal([]byte(node.Dependencies), &dependencies); err == nil {
				for _, dep := range dependencies {
					dependsOn[node.Name][dep] = true
					log.Printf("🔗 显式依赖(Dependencies): %s -> %s", dep, node.Name)
				}
			}
		}

		// 方式2：使用ParentID字段（如果Dependencies为空）
		if (node.Dependencies == "" || node.Dependencies == "[]") && node.ParentID != "" {
			if parentName, exists := idToName[node.ParentID]; exists {
				dependsOn[node.Name][parentName] = true
				log.Printf("🔗 显式依赖(ParentID): %s -> %s", parentName, node.Name)
			} else {
				log.Printf("⚠️ 找不到ParentID对应的节点: %s (被 %s 依赖)", node.ParentID, node.Name)
			}
		}
	}

	log.Printf("🔍 最终依赖关系汇总:")
	for nodeName, deps := range dependsOn {
		if len(deps) > 0 {
			depsSlice := make([]string, 0, len(deps))
			for dep := range deps {
				depsSlice = append(depsSlice, dep)
			}
			log.Printf("  %s 依赖: %v", nodeName, depsSlice)
		}
	}

	// 按层级分组节点
	var levels [][]*ToolNodeExecution
	processed := make(map[string]bool)

	for len(processed) < len(sortedNodes) {
		var currentLevel []*ToolNodeExecution

		// 找到所有依赖已满足的节点
		for _, node := range sortedNodes {
			if processed[node.Name] {
				continue
			}

			// 检查该节点的所有依赖是否都已处理
			allDepsSatisfied := true
			for dep := range dependsOn[node.Name] {
				if !processed[dep] {
					allDepsSatisfied = false
					break
				}
			}

			if allDepsSatisfied {
				currentLevel = append(currentLevel, node)
			}
		}

		// 如果没有找到可执行的节点，说明有循环依赖，强制添加第一个未处理的节点
		if len(currentLevel) == 0 {
			for _, node := range sortedNodes {
				if !processed[node.Name] {
					currentLevel = append(currentLevel, node)
					log.Printf("⚠️ 检测到可能的循环依赖，强制添加节点: %s", node.Name)
					break
				}
			}
		}

		// 标记当前层级的节点为已处理
		for _, node := range currentLevel {
			processed[node.Name] = true
		}

		levels = append(levels, currentLevel)
		log.Printf("🎯 层级 %d: %v", len(levels), func() []string {
			names := make([]string, len(currentLevel))
			for i, n := range currentLevel {
				names[i] = n.Name
			}
			return names
		}())
	}

	return levels
}

// isLevelAlreadyCompleted 检查某一层的所有节点是否均已完成（断点续传用）
func (e *AttackChainExecutor) isLevelAlreadyCompleted(execution *ExecutionContext, levelNodes []*ToolNodeExecution) bool {
	if len(levelNodes) == 0 {
		return false
	}
	for _, node := range levelNodes {
		// 在 execution.Nodes 中查找对应节点的实际状态
		found := false
		for i := range execution.Nodes {
			if execution.Nodes[i].ID == node.ID {
				found = true
				if execution.Nodes[i].Status != "completed" {
					return false
				}
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// executeLevelConcurrently 并发执行同一层级的所有节点（带全局数据池支持）
func (e *AttackChainExecutor) executeLevelConcurrently(execution *ExecutionContext, nodes []*ToolNodeExecution, globalDataPool map[string][]interface{}) ([]interface{}, error) {
	if len(nodes) == 0 {
		return nil, nil
	}

	var wg sync.WaitGroup
	var mutex sync.Mutex
	var allResults []interface{}
	var errors []error
	var stopErr error
	setStopErr := func(err error) {
		if err == nil {
			return
		}
		mutex.Lock()
		if stopErr == nil {
			stopErr = err
		}
		mutex.Unlock()
	}

	// 🔥 并发限制：最多 20 个 goroutine 同时执行，防止资源耗尽
	maxConcurrency := 20
	if len(nodes) < maxConcurrency {
		maxConcurrency = len(nodes)
	}
	semaphore := make(chan struct{}, maxConcurrency)

	// 为每个节点创建goroutine并发执行。信号量等待期间可能收到停止命令，
	// 因此在获取前、获取后和 goroutine 真正启动前都要检查一次。
	dispatchStopped := false
	for _, node := range nodes {
		if err := e.stopAtExecutionBoundary(execution); err != nil {
			setStopErr(err)
			break
		}
		if execution.ctx != nil {
			select {
			case <-execution.ctx.Done():
				setStopErr(fmt.Errorf("%w: %v", errExecutionStopped, execution.ctx.Err()))
				dispatchStopped = true
			default:
			}
			if dispatchStopped {
				break
			}
		}

		if execution.ctx != nil {
			select {
			case semaphore <- struct{}{}:
			case <-execution.ctx.Done():
				setStopErr(fmt.Errorf("%w: %v", errExecutionStopped, execution.ctx.Err()))
				dispatchStopped = true
			}
		} else {
			semaphore <- struct{}{}
		}
		if dispatchStopped {
			break
		}
		if err := e.stopAtExecutionBoundary(execution); err != nil {
			<-semaphore
			setStopErr(err)
			break
		}

		wg.Add(1)
		go func(n *ToolNodeExecution) {
			defer func() {
				<-semaphore // 释放信号量
				// 🔥 添加panic恢复，确保goroutine不会崩溃
				if r := recover(); r != nil {
					log.Printf("❌ [稳定性] 工具 %s 执行发生panic: %v\n%s", n.Name, r, string(debug.Stack()))
					mutex.Lock()
					errors = append(errors, fmt.Errorf("工具 %s 执行异常: %v", n.Name, r))
					mutex.Unlock()
				}
				wg.Done()
			}()

			if err := e.stopAtExecutionBoundary(execution); err != nil {
				setStopErr(err)
				return
			}
			if execution.ctx != nil {
				select {
				case <-execution.ctx.Done():
					setStopErr(fmt.Errorf("%w: %v", errExecutionStopped, execution.ctx.Err()))
					return
				default:
				}
			}

			log.Printf("⚡ [并发] 开始执行工具: %s", n.Name)

			// 从全局数据池中选择输入数据
			inputForNode := e.selectDataForTool(n, globalDataPool)
			log.Printf("🔍 [并发] 工具 %s 输入数据: %d 条", n.Name, len(inputForNode))

			// 🔥 根据工具名和输入数据量动态计算超时，替代硬编码的2小时
			var tool models.Tool
			if err := e.db.Where("name = ?", n.Name).First(&tool).Error; err != nil {
				tool.Timeout = 0
				tool.Concurrency = 0
				tool.ExecutionType = "internal_api"
			}
			dynamicParams := map[string]interface{}{"input": inputForNode}
			dynamicTimeout := e.calculateDynamicTimeout(n.Name, &tool, dynamicParams)
			log.Printf("⏱️ [并发] 工具 %s 动态超时: %d分钟 (输入%d条)", n.Name, int(dynamicTimeout.Minutes()), len(inputForNode))

			// 🔥 优先使用 execution 的 ctx（支持 asynq 级联取消），加上动态超时
			parentCtx := context.Background()
			if execution.ctx != nil {
				parentCtx = execution.ctx
			}
			ctx, cancel := context.WithTimeout(parentCtx, dynamicTimeout)
			defer cancel()

			nodeResult, err := e.executeSingleNode(ctx, execution, n, inputForNode)
			if ctx.Err() != nil && err != nil {
				log.Printf("⏱️ [稳定性] 工具 %s 执行超时/取消（%d分钟）: %v", n.Name, int(dynamicTimeout.Minutes()), err)
			}

			// 线程安全地保存结果
			mutex.Lock()
			if err != nil {
				log.Printf("❌ [并发] 工具 %s 执行失败: %v", n.Name, err)
				errors = append(errors, fmt.Errorf("工具 %s 失败: %v", n.Name, err))
				mutex.Unlock()
			} else {
				log.Printf("✅ [并发] 工具 %s 执行成功，产出 %d 条数据", n.Name, len(nodeResult))
				e.addResultsToGlobalPool(execution, n, nodeResult, globalDataPool)
				execution.UpdateLiveDataPool(globalDataPool) // 🔥 实时同步到安全快照
				allResults = append(allResults, nodeResult...)
				mutex.Unlock()
				// 🔥 mutex外持久化，避免持锁期间做慢速DB写入阻塞其他goroutine
				e.persistDataPool(execution, globalDataPool)
			}
		}(node)
	}

	// 等待所有goroutine完成
	wg.Wait()

	// 🔥 所有并发工具完成后强制持久化，确保数据池最终状态落盘
	e.persistDataPool(execution, globalDataPool, true)
	if stopErr != nil {
		return allResults, stopErr
	}

	// 🔥 修改：工具失败时只记录错误，不停止整个攻击链
	if len(errors) > 0 {
		for _, err := range errors {
			log.Printf("⚠️ [并发] 工具执行错误（已跳过）: %v", err)
		}
		// 不返回错误，继续执行后续工具
	}

	log.Printf("✅ [并发] 层级执行完成，共产出 %d 条数据，失败 %d 个工具", len(allResults), len(errors))
	return allResults, nil
}

// buildExecutionLevels 构建执行层级 - 重新设计以支持分支内顺序执行
func (e *AttackChainExecutor) buildExecutionLevels(nodes []ToolNodeExecution, nodeMap map[string]*ToolNodeExecution) [][]*ToolNodeExecution {
	log.Printf("🎯 开始构建执行层级，节点数量: %d", len(nodes))

	// 构建节点依赖图
	nodeMapByID := make(map[string]*ToolNodeExecution)
	childrenMap := make(map[string][]string)
	parentMap := make(map[string]string)

	for i := range nodes {
		node := &nodes[i]
		nodeMapByID[node.ID] = node
		parentID := node.ParentID

		// 构建父->子关系
		if _, exists := childrenMap[parentID]; !exists {
			childrenMap[parentID] = []string{}
		}
		childrenMap[parentID] = append(childrenMap[parentID], node.ID)

		// 构建子->父关系
		if parentID != "" {
			parentMap[node.ID] = parentID
		}
	}

	// 修复parent_id为空但在其他节点children中的节点
	for i := range nodes {
		node := &nodes[i]
		if node.ParentID == "" {
			// 查找是否有其他节点将此节点作为子节点
			for j := range nodes {
				otherNode := &nodes[j]
				for _, childID := range otherNode.Children {
					if childID == node.ID {
						log.Printf("🔧 修复节点依赖关系: %s 的父节点应该是 %s", node.Name, otherNode.Name)
						parentMap[node.ID] = otherNode.ID
						// 从原来的根节点列表中移除
						for k, rootChild := range childrenMap[""] {
							if rootChild == node.ID {
								childrenMap[""] = append(childrenMap[""][:k], childrenMap[""][k+1:]...)
								break
							}
						}
						break
					}
				}
			}
		}
	}

	log.Printf("🎯 节点依赖图构建完成: children=%v, parent=%v", childrenMap, parentMap)

	// 找到根节点（没有父节点的节点）
	rootNodes := []*ToolNodeExecution{}
	for i := range nodes {
		if nodes[i].ParentID == "" {
			rootNodes = append(rootNodes, &nodes[i])
		}
	}
	log.Printf("🎯 根节点: %v", rootNodes)

	// 找到汇聚点（有多个父节点的节点）
	convergenceNodes := []*ToolNodeExecution{}
	for i := range nodes {
		parentCount := 0
		for _, node := range nodes {
			for _, childID := range node.Children {
				if childID == nodes[i].ID {
					parentCount++
				}
			}
		}
		if parentCount > 1 {
			convergenceNodes = append(convergenceNodes, &nodes[i])
		}
	}
	log.Printf("🎯 汇聚点: %v", convergenceNodes)

	// 构建执行层级
	var levels [][]*ToolNodeExecution
	processedNodes := make(map[string]bool)

	// 第一层：根节点
	if len(rootNodes) > 0 {
		levels = append(levels, rootNodes)
		for _, node := range rootNodes {
			processedNodes[node.ID] = true
		}
		log.Printf("🎯 第1层（根节点）: %d个节点", len(rootNodes))
	}

	// 如果有汇聚点，构建分支执行层级
	if len(convergenceNodes) > 0 {
		// 构建从根节点到汇聚点的分支路径
		convergenceNodeIDs := make(map[string]bool)
		for _, node := range convergenceNodes {
			convergenceNodeIDs[node.ID] = true
		}

		// 简化处理：直接添加剩余节点
		log.Printf("🎯 使用简化分支处理")

		// 分层处理汇聚点：简化处理
		// 为每个汇聚点创建单独的层级
		for i, node := range convergenceNodes {
			if !processedNodes[node.ID] {
				levels = append(levels, []*ToolNodeExecution{node})
				processedNodes[node.ID] = true
				log.Printf("🎯 第%d层（汇聚点%d）: %s", len(levels), i+1, node.Name)
			}
		}

		// 添加汇聚点之后的节点
		e.addRemainingNodes(&levels, nodes, processedNodes, parentMap)
	} else {
		// 没有汇聚点，使用简单的拓扑排序
		e.addRemainingNodes(&levels, nodes, processedNodes, parentMap)
	}

	log.Printf("🎯 执行层级构建完成，共%d层", len(levels))
	return levels
}

// Branch 表示一个执行分支
type Branch struct {
	ID    string
	Nodes []*ToolNodeExecution
}

// addRemainingNodes 添加剩余的节点到执行层级
func (e *AttackChainExecutor) addRemainingNodes(levels *[][]*ToolNodeExecution, nodes []ToolNodeExecution, processedNodes map[string]bool, parentMap map[string]string) {
	for {
		nextLevelNodes := []*ToolNodeExecution{}

		// 找到当前可执行的节点（所有父节点都已处理）
		for i := range nodes {
			node := &nodes[i]
			if processedNodes[node.ID] {
				continue
			}

			canExecute := true
			if node.ParentID != "" {
				if !processedNodes[node.ParentID] {
					canExecute = false
				}
			}

			if canExecute {
				nextLevelNodes = append(nextLevelNodes, node)
			}
		}

		if len(nextLevelNodes) == 0 {
			break
		}

		*levels = append(*levels, nextLevelNodes)
		for _, node := range nextLevelNodes {
			processedNodes[node.ID] = true
		}
		log.Printf("🎯 第%d层: %d个节点", len(*levels), len(nextLevelNodes))
	}
}

// executeSingleNode 执行单个节点
func buildAttackChainToolProgressKey(executionID, nodeID string) string {
	return fmt.Sprintf("attack_chain_tool:%s:%s", executionID, nodeID)
}

func estimateNodeTargetTotal(inputData []interface{}) int {
	if len(inputData) == 0 {
		return 0
	}

	seen := make(map[string]struct{}, len(inputData))
	for idx, item := range inputData {
		key := ""
		switch typed := item.(type) {
		case map[string]interface{}:
			for _, field := range []string{"value", "url", "alive_url", "domain", "subdomain", "ip", "target", "main_ip", "organization"} {
				if raw, exists := typed[field]; exists {
					if normalized := strings.TrimSpace(fmt.Sprintf("%v", raw)); normalized != "" {
						key = field + ":" + strings.ToLower(normalized)
						break
					}
				}
			}
		case string:
			key = "string:" + strings.ToLower(strings.TrimSpace(typed))
		default:
			key = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", typed)))
		}

		if key == "" {
			key = fmt.Sprintf("idx:%d", idx)
		}
		seen[key] = struct{}{}
	}

	return len(seen)
}

func buildInitialNodeProgressDetail(inputData []interface{}) *ToolNodeProgressDetail {
	total := estimateNodeTargetTotal(inputData)
	if total <= 0 {
		return nil
	}
	return &ToolNodeProgressDetail{
		Completed: 0,
		Total:     total,
		Message:   fmt.Sprintf("0/%d", total),
	}
}

func isFileLeakToolName(toolName string) bool {
	return strings.Contains(toolName, "文件泄露") || strings.Contains(strings.ToLower(toolName), "file leak")
}

func (e *AttackChainExecutor) taskEnqueuer() taskqueue.TaskEnqueuer {
	if e == nil {
		return nil
	}
	if e.TaskEnqueuer != nil {
		return e.TaskEnqueuer
	}
	if e.TaskClient != nil {
		return e.TaskClient
	}
	return nil
}

func stringParamValue(raw interface{}) string {
	if raw == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("%v", raw))
}

func intParamValue(raw interface{}) int {
	switch v := raw.(type) {
	case int:
		return v
	case int8:
		return int(v)
	case int16:
		return int(v)
	case int32:
		return int(v)
	case int64:
		return int(v)
	case uint:
		return int(v)
	case uint8:
		return int(v)
	case uint16:
		return int(v)
	case uint32:
		return int(v)
	case uint64:
		return int(v)
	case float32:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		if parsed, err := strconv.Atoi(v.String()); err == nil {
			return parsed
		}
		if parsed, err := strconv.ParseFloat(v.String(), 64); err == nil {
			return int(parsed)
		}
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return parsed
		}
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return int(parsed)
		}
	}
	return 0
}

func boolParamValue(raw interface{}, fallback bool) bool {
	switch v := raw.(type) {
	case bool:
		return v
	case string:
		trimmed := strings.TrimSpace(strings.ToLower(v))
		if trimmed == "" {
			return fallback
		}
		switch trimmed {
		case "1", "true", "yes", "y", "on", "开启", "是":
			return true
		case "0", "false", "no", "n", "off", "关闭", "否":
			return false
		}
	}
	return fallback
}

func firstPositiveInt(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

func clampInt(value, minValue, maxValue int) int {
	if value < minValue {
		return minValue
	}
	if maxValue > 0 && value > maxValue {
		return maxValue
	}
	return value
}

func splitStringList(raw string, splitComma bool) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	splitter := func(r rune) bool {
		if r == '\n' || r == '\r' || r == '\t' {
			return true
		}
		return splitComma && (r == ',' || r == '，')
	}
	parts := strings.FieldsFunc(raw, splitter)
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		values = append(values, trimmed)
	}
	return values
}

func stringListParam(raw interface{}, splitComma bool) []string {
	values := make([]string, 0)
	switch v := raw.(type) {
	case []string:
		values = append(values, v...)
	case []interface{}:
		for _, item := range v {
			values = append(values, stringListParam(item, splitComma)...)
		}
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.HasPrefix(trimmed, "[") {
			var arr []interface{}
			if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
				for _, item := range arr {
					values = append(values, stringListParam(item, splitComma)...)
				}
				return deduplicateStrings(values)
			}
		}
		values = append(values, splitStringList(trimmed, splitComma)...)
	default:
		if raw != nil {
			if text := stringParamValue(raw); text != "" && text != "<nil>" {
				values = append(values, splitStringList(text, splitComma)...)
			}
		}
	}
	return deduplicateStrings(values)
}

func intListParam(raw interface{}) []int {
	values := make([]int, 0)
	switch v := raw.(type) {
	case []int:
		values = append(values, v...)
	case []interface{}:
		for _, item := range v {
			if parsed := intParamValue(item); parsed > 0 {
				values = append(values, parsed)
			}
		}
	case string:
		for _, item := range splitStringList(v, true) {
			if parsed := intParamValue(item); parsed > 0 {
				values = append(values, parsed)
			}
		}
	default:
		if parsed := intParamValue(raw); parsed > 0 {
			values = append(values, parsed)
		}
	}
	if len(values) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(values))
	unique := make([]int, 0, len(values))
	for _, value := range values {
		if value <= 0 {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func deduplicateStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, trimmed)
	}
	return unique
}

func proxySnapshotForTaskPayload() *taskqueue.ProxyConfigSnapshot {
	cfg := utils.LoadProxyConfig()
	if cfg == nil {
		return nil
	}
	return &taskqueue.ProxyConfigSnapshot{
		Configured: cfg.Configured,
		Enabled:    cfg.Enabled,
		HTTPProxy:  cfg.HTTPProxy,
		HTTPSProxy: cfg.HTTPSProxy,
	}
}

func collectToolPartialOutput(progressKey string, toolName string) []interface{} {
	if progressKey == "" {
		return nil
	}

	partials, _, err := taskqueue.GetPartialResults(progressKey, 0)
	if err != nil || len(partials) == 0 {
		return nil
	}

	output := make([]interface{}, 0, len(partials))
	for _, partial := range partials {
		var envelope struct {
			DataType string      `json:"data_type"`
			Payload  interface{} `json:"payload"`
		}
		if unmarshalErr := json.Unmarshal(partial, &envelope); unmarshalErr != nil || envelope.Payload == nil {
			continue
		}

		for _, item := range normalizePartialToolPayload(toolName, envelope.DataType, envelope.Payload) {
			output = append(output, item)
		}
	}

	return deduplicateNormalizedItems(output)
}

func normalizePartialToolPayload(toolName, dataType string, payload interface{}) []interface{} {
	normalizedType := normalizePartialDataType(dataType)

	switch typed := payload.(type) {
	case map[string]interface{}:
		return normalizePartialMapPayload(toolName, normalizedType, typed)
	}

	value := valueFromAny(payload)
	if value == "" {
		return nil
	}
	if normalizedType == "" {
		normalizedType = inferDataTypeFromValue(value)
	}
	if normalizedType == "" {
		return nil
	}

	item := buildTypedTargetItem(normalizedType, value)
	item["source"] = toolName
	return []interface{}{item}
}

func normalizePartialMapPayload(toolName, dataType string, payload map[string]interface{}) []interface{} {
	switch dataType {
	case "subdomain_result":
		return normalizePartialSubdomainPayload(toolName, payload)
	case "dns_result":
		if items := normalizePartialDNSPayload(toolName, payload); len(items) > 0 {
			return items
		}
	case "target_result":
		return normalizePartialTargetPayload(toolName, payload)
	case "url", "url_result":
		return normalizePartialURLPayload(toolName, payload)
	case "alive_url", "url_alive_result":
		return normalizePartialURLAlivePayload(toolName, payload)
	}

	cloned := cloneMap(payload)
	if dataType != "" {
		cloned["type"] = dataType
	} else if inferred := eInferDataTypeFromPartialPayload(cloned); inferred != "" {
		cloned["type"] = inferred
	}
	if valueFromAny(cloned["value"]) == "" {
		if built := buildStructuredResultValue(cloned); built != "" {
			cloned["value"] = built
		}
	}
	if valueFromAny(cloned["source"]) == "" {
		cloned["source"] = toolName
	}
	return []interface{}{cloned}
}

func normalizePartialDataType(dataType string) string {
	switch strings.ToLower(strings.TrimSpace(dataType)) {
	case "url_result":
		return "url"
	case "url_alive_result":
		return "alive_url"
	case "target_result":
		return "target_result"
	default:
		return strings.ToLower(strings.TrimSpace(dataType))
	}
}

func normalizePartialSubdomainPayload(toolName string, payload map[string]interface{}) []interface{} {
	domain := valueFromAny(payload["domain"])
	if domain == "" {
		domain = valueFromAny(payload["value"])
	}

	var items []interface{}
	appendSubdomain := func(raw interface{}) {
		subdomain := strings.TrimSpace(fmt.Sprintf("%v", raw))
		if subdomain == "" {
			return
		}
		item := map[string]interface{}{
			"type":      "subdomain_result",
			"subdomain": subdomain,
			"value":     subdomain,
			"source":    toolName,
		}
		if domain != "" {
			item["domain"] = domain
		}
		items = append(items, item)
	}

	switch subdomains := payload["subdomains"].(type) {
	case []interface{}:
		for _, subdomain := range subdomains {
			appendSubdomain(subdomain)
		}
	case []string:
		for _, subdomain := range subdomains {
			appendSubdomain(subdomain)
		}
	case string:
		for _, subdomain := range strings.FieldsFunc(subdomains, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' '
		}) {
			appendSubdomain(subdomain)
		}
	}

	if len(items) > 0 {
		return items
	}

	if subdomain := valueFromAny(payload["subdomain"]); subdomain != "" {
		return []interface{}{map[string]interface{}{
			"type":      "subdomain_result",
			"subdomain": subdomain,
			"domain":    domain,
			"value":     subdomain,
			"source":    toolName,
		}}
	}

	return normalizePartialMapPayload(toolName, "subdomain_result", cloneMapWithout(payload, "subdomains"))
}

func normalizePartialDNSPayload(toolName string, payload map[string]interface{}) []interface{} {
	var items []interface{}
	base := cloneMap(payload)
	base["type"] = "dns_result"
	base["source"] = toolName
	if valueFromAny(base["value"]) == "" {
		if domain := valueFromAny(base["domain"]); domain != "" {
			base["value"] = domain
		}
	}
	items = append(items, base)

	for _, ip := range collectIPsFromDNSItem(payload) {
		items = append(items, map[string]interface{}{
			"type":    "dns_result",
			"domain":  valueFromAny(payload["domain"]),
			"ip":      ip,
			"main_ip": ip,
			"value":   ip,
			"source":  toolName,
		})
	}

	return items
}

func normalizePartialTargetPayload(toolName string, payload map[string]interface{}) []interface{} {
	value := valueFromAny(payload["value"])
	if value == "" {
		return nil
	}

	switch valueFromAny(payload["label"]) {
	case "IP地址":
		item := buildTypedTargetItem("ip", value)
		item["source"] = toolName
		return []interface{}{item}
	case "主域名", "域名":
		item := buildTypedTargetItem("domain", value)
		item["source"] = toolName
		return []interface{}{item}
	case "URL":
		item := buildTypedTargetItem("url", value)
		item["source"] = toolName
		return []interface{}{item}
	case "组织机构名", "组织名", "公司名":
		item := buildTypedTargetItem("organization", value)
		item["source"] = toolName
		return []interface{}{item}
	}

	if output := valueFromAny(payload["output"]); output != "" {
		parsed := parseTargetProcessorOutput(output)
		parsed["source"] = toolName
		if valueFromAny(parsed["type"]) != "unknown" {
			return []interface{}{parsed}
		}
	}

	if inferred := inferDataTypeFromValue(value); inferred != "" {
		item := buildTypedTargetItem(inferred, value)
		item["source"] = toolName
		return []interface{}{item}
	}

	return []interface{}{map[string]interface{}{
		"type":   "target_result",
		"value":  value,
		"source": toolName,
		"output": valueFromAny(payload["output"]),
	}}
}

func normalizePartialURLPayload(toolName string, payload map[string]interface{}) []interface{} {
	urlValue := valueFromAny(payload["url"])
	if urlValue == "" {
		urlValue = valueFromAny(payload["value"])
	}
	if urlValue == "" {
		return nil
	}
	return []interface{}{map[string]interface{}{
		"type":   "url",
		"url":    urlValue,
		"value":  urlValue,
		"source": toolName,
		"output": valueFromAny(payload["output"]),
	}}
}

func normalizePartialURLAlivePayload(toolName string, payload map[string]interface{}) []interface{} {
	urlValue := valueFromAny(payload["url"])
	if urlValue == "" {
		urlValue = valueFromAny(payload["value"])
	}
	if urlValue == "" {
		return nil
	}

	cloned := cloneMap(payload)
	statusCode := parseToInt(cloned["status_code"])
	if statusCode > 0 && statusCode < 500 && statusCode != 400 && statusCode != 412 {
		cloned["type"] = "alive_url"
	} else {
		cloned["type"] = "url_probe_result"
	}
	cloned["url"] = urlValue
	cloned["value"] = urlValue
	cloned["source"] = toolName
	return []interface{}{cloned}
}

func eInferDataTypeFromPartialPayload(payload map[string]interface{}) string {
	if t := valueFromAny(payload["type"]); t != "" {
		return normalizePartialDataType(t)
	}
	if valueFromAny(payload["status_code"]) != "" && valueFromAny(payload["url"]) != "" {
		return "alive_url"
	}
	if valueFromAny(payload["url"]) != "" {
		return "url"
	}
	if valueFromAny(payload["subdomain"]) != "" {
		return "subdomain_result"
	}
	if valueFromAny(payload["domain"]) != "" || valueFromAny(payload["host"]) != "" {
		return "domain"
	}
	if valueFromAny(payload["ip"]) != "" || valueFromAny(payload["main_ip"]) != "" {
		return "ip"
	}
	return ""
}

func cloneMapWithout(data map[string]interface{}, keys ...string) map[string]interface{} {
	cloned := cloneMap(data)
	for _, key := range keys {
		delete(cloned, key)
	}
	return cloned
}

func (e *AttackChainExecutor) pollToolProgressSnapshot(
	execution *ExecutionContext,
	node *ToolNodeExecution,
	progressKey string,
	offset *int64,
) {
	if execution == nil || node == nil || progressKey == "" {
		return
	}

	changed := false

	if info, err := taskqueue.GetTaskStatus(progressKey); err == nil && info != nil {
		if info.Progress > node.Progress {
			node.Progress = info.Progress
			changed = true
		}

		if node.ProgressDetail == nil {
			node.ProgressDetail = &ToolNodeProgressDetail{}
		}

		if info.Message != "" && node.ProgressDetail.Message != info.Message {
			node.ProgressDetail.Message = info.Message
			changed = true
		}
	}

	if metrics, err := taskqueue.GetTaskMetrics(progressKey); err == nil && len(metrics) > 0 {
		parseIntMetric := func(key string) int {
			raw := strings.TrimSpace(metrics[key])
			if raw == "" {
				return 0
			}
			value, convErr := strconv.Atoi(raw)
			if convErr != nil {
				if floatVal, floatErr := strconv.ParseFloat(raw, 64); floatErr == nil {
					return int(floatVal)
				}
				return 0
			}
			return value
		}

		completed := parseIntMetric("completed_targets")
		total := parseIntMetric("total_targets")
		message := strings.TrimSpace(metrics["message"])
		if node.ProgressDetail == nil && total > 0 {
			node.ProgressDetail = &ToolNodeProgressDetail{}
		}
		if node.ProgressDetail != nil {
			nextCompleted := node.ProgressDetail.Completed
			if completed > nextCompleted {
				nextCompleted = completed
			}
			nextTotal := node.ProgressDetail.Total
			if total > nextTotal {
				nextTotal = total
			}
			if nextCompleted != node.ProgressDetail.Completed || nextTotal != node.ProgressDetail.Total {
				node.ProgressDetail.Completed = nextCompleted
				node.ProgressDetail.Total = nextTotal
				changed = true
			}
			if message != "" && node.ProgressDetail.Message != message {
				node.ProgressDetail.Message = message
				changed = true
			}
			if node.ProgressDetail.Total > 0 {
				progress := float64(node.ProgressDetail.Completed) / float64(node.ProgressDetail.Total) * 100
				if progress > node.Progress {
					node.Progress = progress
					changed = true
				}
			}
		}
	}

	partials, totalPartials, err := taskqueue.GetPartialResults(progressKey, *offset)
	if err == nil && len(partials) > 0 {
		*offset = totalPartials
		for _, partial := range partials {
			var envelope struct {
				DataType string      `json:"data_type"`
				Payload  interface{} `json:"payload"`
			}
			if unmarshalErr := json.Unmarshal(partial, &envelope); unmarshalErr != nil {
				continue
			}
			if envelope.Payload == nil {
				continue
			}

			node.OutputData = append(node.OutputData, envelope.Payload)
			if len(node.OutputData) > 200 {
				node.OutputData = node.OutputData[len(node.OutputData)-200:]
			}
			changed = true

			e.publishIncrementalUpdate(execution, "node_partial_result", map[string]interface{}{
				"node_id":   node.ID,
				"name":      node.Name,
				"data_type": envelope.DataType,
				"item":      envelope.Payload,
			})
		}
	}

	if changed {
		e.syncNodeStatusToDB(execution, node)
	}
}

func (e *AttackChainExecutor) startToolProgressMonitor(
	execution *ExecutionContext,
	node *ToolNodeExecution,
	progressKey string,
) func() {
	if execution == nil || node == nil || progressKey == "" {
		return func() {}
	}

	taskqueue.ResetTaskRuntime(progressKey)

	done := make(chan struct{})
	var once sync.Once
	var wg sync.WaitGroup
	var offset int64

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(800 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				e.pollToolProgressSnapshot(execution, node, progressKey, &offset)
			case <-done:
				e.pollToolProgressSnapshot(execution, node, progressKey, &offset)
				return
			}
		}
	}()

	return func() {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
	}
}

func (e *AttackChainExecutor) executeFileLeakViaWorker(
	ctx context.Context,
	execution *ExecutionContext,
	node *ToolNodeExecution,
	tool *models.Tool,
	params map[string]interface{},
	coreInputParams map[string]interface{},
	extractedValues []string,
	nodeThreads int,
) ([]interface{}, string, map[string]interface{}, error) {
	if execution == nil {
		return nil, "文件泄露扫描缺少执行上下文", coreInputParams, fmt.Errorf("文件泄露扫描缺少执行上下文")
	}
	if e == nil || e.db == nil {
		return nil, "文件泄露扫描缺少数据库连接", coreInputParams, fmt.Errorf("文件泄露扫描缺少数据库连接")
	}

	targetURLs := stringListParam(params["urls"], false)
	if len(targetURLs) == 0 {
		targetURLs = deduplicateStrings(extractedValues)
	}
	if len(targetURLs) == 0 {
		return nil, "未提供扫描目标URL", coreInputParams, fmt.Errorf("文件泄露扫描目标为空")
	}

	payload := buildAttackChainFileLeakPayload(0, targetURLs, params, tool, nodeThreads)
	scanModesJSON, _ := json.Marshal(payload.ScanModes)
	task := models.FileLeakScanTask{
		TaskName:     fmt.Sprintf("攻击链文件泄露扫描_%s", time.Now().Format("20060102_150405")),
		TargetURL:    targetURLs[0],
		Status:       "pending",
		TaskSource:   "attack_chain",
		ParentTaskID: execution.ID,
		Hidden:       true,
		ProjectID:    execution.ProjectID,
		ScanModes:    string(scanModesJSON),
		MaxDepth:     payload.MaxDepth,
		MaxWorkers:   payload.Concurrency,
		VerifyFiles:  payload.VerifyFiles,
		TotalPaths:   0,
		Progress:     0,
		ErrorMsg:     "",
	}
	if err := e.db.Create(&task).Error; err != nil {
		return nil, fmt.Sprintf("创建文件泄露子任务失败: %v", err), coreInputParams, fmt.Errorf("创建文件泄露子任务失败: %w", err)
	}
	payload.TaskID = task.ID
	progressKey := strconv.FormatUint(uint64(task.ID), 10)

	taskqueue.ResetTaskRuntime(progressKey)
	taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "pending", 0, "等待 Worker 执行")
	taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{
		"status":              "pending",
		"progress":            0,
		"total_targets":       len(targetURLs),
		"completed_targets":   0,
		"total_found":         0,
		"parent_execution_id": execution.ID,
		"parent_node_id":      node.ID,
	})
	taskqueue.AppendTaskEvent(progressKey, "log", "info", "queue", fmt.Sprintf("攻击链文件泄露子任务已创建：目标 %d 个", len(targetURLs)), map[string]interface{}{
		"task_type":           taskqueue.TypeFileLeakScan,
		"parent_execution_id": execution.ID,
		"parent_node_id":      node.ID,
		"total_targets":       len(targetURLs),
		"global_concurrency":  payload.GlobalConcurrency,
		"mode_concurrency":    payload.Concurrency,
	})
	if err := e.stopAtExecutionBoundary(execution); err != nil {
		errMsg := "父级攻击链已停止，文件泄露子任务未入队"
		_ = e.db.Model(&models.FileLeakScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
			"status":    "stopped",
			"progress":  100,
			"error_msg": errMsg,
		}).Error
		taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "stopped", 100, errMsg)
		return nil, errMsg, coreInputParams, err
	}
	if ctx != nil {
		select {
		case <-ctx.Done():
			errMsg := "父级攻击链已取消，文件泄露子任务未入队"
			_ = e.db.Model(&models.FileLeakScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
				"status":    "stopped",
				"progress":  100,
				"error_msg": errMsg,
			}).Error
			taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "stopped", 100, errMsg)
			return nil, errMsg, coreInputParams, fmt.Errorf("%w: %v", errExecutionStopped, ctx.Err())
		default:
		}
	}

	enqueuer := e.taskEnqueuer()
	var lazyClient *taskqueue.TaskClient
	if enqueuer == nil {
		lazyClient = taskqueue.NewTaskClient(taskqueue.GetRedisOpt())
		defer lazyClient.Close()
		enqueuer = lazyClient
	}
	payloadJSON, _ := json.Marshal(payload)
	childTimeout := time.Duration(payload.TargetTimeout*len(payload.TargetURLs)+600) * time.Second
	if childTimeout < time.Hour {
		childTimeout = time.Hour
	}
	if childTimeout > 24*time.Hour {
		childTimeout = 24 * time.Hour
	}
	if _, err := enqueuer.EnqueueTask(taskqueue.TypeFileLeakScan, payloadJSON,
		asynq.MaxRetry(0),
		asynq.Timeout(childTimeout),
		asynq.Queue("critical"),
	); err != nil {
		errMsg := fmt.Sprintf("文件泄露子任务入队失败: %v", err)
		_ = e.db.Model(&models.FileLeakScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
			"status":    "failed",
			"error_msg": errMsg,
		}).Error
		taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "failed", 0, errMsg)
		taskqueue.AppendTaskEvent(progressKey, "log", "error", "queue", errMsg, map[string]interface{}{
			"task_type":           taskqueue.TypeFileLeakScan,
			"parent_execution_id": execution.ID,
		})
		return nil, errMsg, coreInputParams, fmt.Errorf("%s", errMsg)
	}

	log.Printf("🚀 [攻击链][文件泄露] 已改走 Worker 子任务: execution=%s node=%s child_task=%d targets=%d",
		execution.ID, node.Name, task.ID, len(targetURLs))
	taskqueue.AppendTaskEvent(execution.ID, "log", "info", "tool", fmt.Sprintf("工具 %s 已提交文件泄露 Worker 子任务 #%d，目标 %d 个", node.Name, task.ID, len(targetURLs)), map[string]interface{}{
		"tool":          node.Name,
		"child_task_id": task.ID,
		"task_type":     taskqueue.TypeFileLeakScan,
	})

	return e.waitForFileLeakWorkerTask(ctx, execution, node, task.ID, progressKey, targetURLs, coreInputParams)
}

func buildAttackChainFileLeakPayload(taskID uint, targetURLs []string, params map[string]interface{}, tool *models.Tool, nodeThreads int) taskqueue.FileLeakScanPayload {
	scanModes := stringListParam(params["scan_modes"], true)
	if len(scanModes) == 0 {
		// 对齐旧的 executeFileLeakTool：攻击链默认只跑智能字典 + 备份文件，不额外扩展 crawler/wayback。
		scanModes = []string{"smart_dict", "backup"}
	}

	toolTimeout := 0
	if tool != nil {
		toolTimeout = tool.Timeout
	}
	concurrency := firstPositiveInt(
		intParamValue(params["concurrency"]),
		intParamValue(params["threads"]),
		intParamValue(params["max_workers"]),
		nodeThreads,
		50,
	)
	globalConcurrency := firstPositiveInt(intParamValue(params["global_concurrency"]), 80)
	targetTimeout := firstPositiveInt(intParamValue(params["target_timeout"]), 600)
	requestTimeout := firstPositiveInt(
		intParamValue(params["request_timeout"]),
		intParamValue(params["timeout"]),
		toolTimeout,
		8,
	)
	maxDepth := firstPositiveInt(intParamValue(params["max_depth"]), 3)

	return taskqueue.FileLeakScanPayload{
		TaskID:             taskID,
		TargetURLs:         deduplicateStrings(targetURLs),
		ScanModes:          scanModes,
		MaxDepth:           clampInt(maxDepth, 1, 10),
		Concurrency:        clampInt(concurrency, 1, 500),
		GlobalConcurrency:  clampInt(globalConcurrency, 1, 200),
		TargetTimeout:      clampInt(targetTimeout, 1, 3600),
		RequestTimeout:     clampInt(requestTimeout, 1, 60),
		VerifyFiles:        boolParamValue(params["verify_files"], true),
		CustomDict:         stringListParam(params["custom_dict"], false),
		DictCategory:       stringParamValue(params["dict_category"]),
		ExcludeExtensions:  NormalizeExtensionsList(stringListParam(params["exclude_extensions"], true)),
		ExcludeStatusCodes: intListParam(params["exclude_status_codes"]),
		EnableAIFilter:     false,
		CustomHeaders:      stringParamValue(params["custom_headers"]),
		BaseApiPath:        stringParamValue(params["base_api_path"]),
		ProxyConfig:        proxySnapshotForTaskPayload(),
	}
}

func (e *AttackChainExecutor) waitForFileLeakWorkerTask(
	ctx context.Context,
	execution *ExecutionContext,
	node *ToolNodeExecution,
	childTaskID uint,
	progressKey string,
	targetURLs []string,
	coreInputParams map[string]interface{},
) ([]interface{}, string, map[string]interface{}, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var eventOffset int64
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		e.bridgeFileLeakWorkerEvents(execution, node, childTaskID, progressKey, &eventOffset)
		terminal, status, errText := e.refreshFileLeakWorkerNodeProgress(execution, node, childTaskID, progressKey, len(targetURLs))
		if terminal {
			results, outputText, err := e.loadFileLeakWorkerResults(childTaskID, targetURLs, status, errText)
			if err != nil {
				return results, outputText, coreInputParams, err
			}
			return results, outputText, coreInputParams, nil
		}

		select {
		case <-ctx.Done():
			errMsg := fmt.Sprintf("文件泄露子任务 #%d 因父级攻击链取消/超时而停止: %v", childTaskID, ctx.Err())
			e.markFileLeakWorkerTaskStopping(childTaskID, progressKey, errMsg)
			ackTimeout := e.fileLeakStopAckTimeout
			if ackTimeout <= 0 {
				ackTimeout = 8 * time.Second
			}
			if e.waitForFileLeakWorkerStopAck(childTaskID, progressKey, ackTimeout) {
				errMsg += "；子任务已确认停止"
				return nil, errMsg, coreInputParams, fmt.Errorf("%w: %s", errExecutionStopped, errMsg)
			} else {
				errMsg += "；等待子任务确认超时，父执行将保留停止中状态"
			}
			return nil, errMsg, coreInputParams, fmt.Errorf("%w: %s", errExecutionStopPendingChildAck, errMsg)
		case <-ticker.C:
		}
	}
}

func (e *AttackChainExecutor) waitForFileLeakWorkerStopAck(childTaskID uint, progressKey string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if info, err := taskqueue.GetTaskStatus(progressKey); err == nil && info != nil && isTerminalFileLeakStatus(info.Status) {
			return true
		}
		if e != nil && e.db != nil && childTaskID > 0 {
			var task models.FileLeakScanTask
			if err := e.db.Select("status").First(&task, childTaskID).Error; err == nil && isTerminalFileLeakStatus(task.Status) {
				return true
			}
		}
		select {
		case <-deadline.C:
			return false
		case <-ticker.C:
		}
	}
}

func (e *AttackChainExecutor) bridgeFileLeakWorkerEvents(execution *ExecutionContext, node *ToolNodeExecution, childTaskID uint, progressKey string, offset *int64) {
	if execution == nil || execution.ID == "" || progressKey == "" || offset == nil {
		return
	}
	events, total, err := taskqueue.GetTaskEvents(progressKey, *offset, 100)
	if err != nil {
		return
	}
	*offset = total
	for _, raw := range events {
		var event taskqueue.TaskRuntimeEvent
		if err := json.Unmarshal(raw, &event); err != nil {
			continue
		}
		data := cloneMap(event.Data)
		data["tool"] = node.Name
		data["child_task_id"] = childTaskID
		data["task_type"] = taskqueue.TypeFileLeakScan
		stage := strings.Trim(strings.TrimSpace(event.Stage), "/")
		if stage == "" {
			stage = "file_leak"
		} else {
			stage = "file_leak/" + stage
		}
		message := strings.TrimSpace(event.Message)
		if message == "" {
			message = stage
		}
		taskqueue.AppendTaskEvent(execution.ID, event.Type, event.Level, stage, fmt.Sprintf("%s（文件泄露子任务 #%d）", message, childTaskID), data)
	}
}

func (e *AttackChainExecutor) refreshFileLeakWorkerNodeProgress(execution *ExecutionContext, node *ToolNodeExecution, childTaskID uint, progressKey string, targetTotal int) (bool, string, string) {
	status := ""
	message := ""
	errText := ""
	progress := node.Progress
	completedTargets := 0
	totalTargets := targetTotal

	if info, err := taskqueue.GetTaskStatus(progressKey); err == nil && info != nil {
		status = strings.TrimSpace(info.Status)
		message = strings.TrimSpace(info.Message)
		if info.Progress > progress {
			progress = info.Progress
		}
	}
	if metrics, err := taskqueue.GetTaskMetrics(progressKey); err == nil && len(metrics) > 0 {
		if parsed := intParamValue(metrics["completed_targets"]); parsed > completedTargets {
			completedTargets = parsed
		}
		if parsed := intParamValue(metrics["total_targets"]); parsed > totalTargets {
			totalTargets = parsed
		}
		if parsedProgress := intParamValue(metrics["progress"]); float64(parsedProgress) > progress {
			progress = float64(parsedProgress)
		}
		if msg := strings.TrimSpace(metrics["message"]); msg != "" {
			message = msg
		}
	}

	var task models.FileLeakScanTask
	if err := e.db.First(&task, childTaskID).Error; err == nil {
		if strings.TrimSpace(task.Status) != "" {
			status = strings.TrimSpace(task.Status)
		}
		if float64(task.Progress) > progress {
			progress = float64(task.Progress)
		}
		if task.ErrorMsg != "" {
			errText = task.ErrorMsg
			if message == "" {
				message = task.ErrorMsg
			}
		}
	}

	terminal := isTerminalFileLeakStatus(status)
	if terminal && strings.EqualFold(status, "completed") {
		progress = 100
		if totalTargets > 0 {
			completedTargets = totalTargets
		}
	}
	if totalTargets > 0 && completedTargets == 0 && progress > 0 {
		completedTargets = int(progress * float64(totalTargets) / 100)
		if completedTargets > totalTargets {
			completedTargets = totalTargets
		}
	}
	if message == "" && totalTargets > 0 {
		message = fmt.Sprintf("%d/%d", completedTargets, totalTargets)
	}

	changed := false
	if progress > node.Progress {
		node.Progress = progress
		changed = true
	}
	if node.ProgressDetail == nil && totalTargets > 0 {
		node.ProgressDetail = &ToolNodeProgressDetail{}
		changed = true
	}
	if node.ProgressDetail != nil {
		if totalTargets > node.ProgressDetail.Total {
			node.ProgressDetail.Total = totalTargets
			changed = true
		}
		if completedTargets > node.ProgressDetail.Completed {
			node.ProgressDetail.Completed = completedTargets
			changed = true
		}
		if message != "" && node.ProgressDetail.Message != message {
			node.ProgressDetail.Message = message
			changed = true
		}
	}
	if errText != "" && node.Error != errText && terminal && !strings.EqualFold(status, "completed") {
		node.Error = errText
		changed = true
	}
	if changed {
		e.syncNodeStatusToDB(execution, node)
	}

	return terminal, strings.ToLower(status), errText
}

func isTerminalFileLeakStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped", "cancelled", "canceled":
		return true
	default:
		return false
	}
}

func (e *AttackChainExecutor) markFileLeakWorkerTaskStopping(childTaskID uint, progressKey, message string) {
	if e != nil && e.db != nil && childTaskID > 0 {
		_ = e.db.Model(&models.FileLeakScanTask{}).
			Where("id = ? AND status IN ?", childTaskID, []string{"pending", "running"}).
			Updates(map[string]interface{}{
				"status":    "stopping",
				"error_msg": message,
			}).Error
	}
	taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "stopping", 0, message)
	taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{"status": "stopping", "message": message})
	taskqueue.AppendTaskEvent(progressKey, "log", "warn", "worker", message, map[string]interface{}{
		"task_type": taskqueue.TypeFileLeakScan,
	})
}

func (e *AttackChainExecutor) loadFileLeakWorkerResults(childTaskID uint, targetURLs []string, status, errText string) ([]interface{}, string, error) {
	var results []models.FileLeakResult
	if e != nil && e.db != nil && childTaskID > 0 {
		if err := e.db.Where("task_id = ?", childTaskID).Order("id ASC").Find(&results).Error; err != nil {
			return nil, fmt.Sprintf("读取文件泄露子任务 #%d 结果失败: %v", childTaskID, err), fmt.Errorf("读取文件泄露子任务结果失败: %w", err)
		}
	}

	items := make([]interface{}, 0, len(results))
	outputLines := make([]string, 0, len(results))
	target := ""
	if len(targetURLs) > 0 {
		target = targetURLs[0]
	}
	for _, result := range results {
		item := map[string]interface{}{
			"type":            "file_leak_result",
			"value":           result.FullURL,
			"target":          target,
			"task_id":         result.TaskID,
			"file_path":       result.FilePath,
			"full_url":        result.FullURL,
			"url":             result.URL,
			"file_type":       result.FileType,
			"source":          result.Source,
			"risk_level":      result.RiskLevel,
			"is_verified":     result.IsVerified,
			"status_code":     result.StatusCode,
			"content_type":    result.ContentType,
			"content_size":    result.ContentSize,
			"content_preview": result.ContentPreview,
		}
		if item["value"] == "" {
			item["value"] = result.URL
		}
		items = append(items, item)
		if result.FullURL != "" {
			outputLines = append(outputLines, result.FullURL)
		} else if result.URL != "" {
			outputLines = append(outputLines, result.URL)
		}
	}

	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed":
		if len(outputLines) == 0 {
			return items, fmt.Sprintf("文件泄露扫描完成，未发现可访问敏感文件（子任务 #%d）", childTaskID), nil
		}
		return items, strings.Join(outputLines, "\n"), nil
	case "stopped", "cancelled", "canceled":
		msg := fmt.Sprintf("文件泄露扫描已停止（子任务 #%d），已回收 %d 条结果", childTaskID, len(items))
		if len(items) > 0 {
			return items, msg, nil
		}
		return nil, msg, fmt.Errorf("%s", msg)
	default:
		if errText == "" {
			errText = fmt.Sprintf("文件泄露扫描失败（子任务 #%d）", childTaskID)
		}
		return items, errText, fmt.Errorf("%s", errText)
	}
}

func (e *AttackChainExecutor) executeSingleNode(ctx context.Context, execution *ExecutionContext, node *ToolNodeExecution, inputData []interface{}) ([]interface{}, error) {
	// 执行节点
	if ctx != nil {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", errExecutionStopped, ctx.Err())
		default:
		}
	}
	if err := e.stopAtExecutionBoundary(execution); err != nil {
		return nil, err
	}

	// 更新节点状态
	node.Status = "running"
	node.InputData = inputData
	node.ProgressDetail = buildInitialNodeProgressDetail(inputData)
	now := time.Now()
	node.StartTime = &now

	// 🔥 实时同步节点状态到数据库
	e.syncNodeStatusToDB(execution, node)
	e.persistExecutionStepStart(execution, node)

	// 执行工具节点（传递 execution 以便使用统一的会话目录）
	result, err := e.executeToolNode(ctx, execution, node, inputData)
	if err != nil {
		endTime := time.Now()
		node.Status = "failed"
		node.Error = err.Error()
		node.EndTime = &endTime
		e.syncNodeStatusToDB(execution, node)
		e.persistExecutionStepEnd(execution, node)
		return nil, fmt.Errorf("节点执行失败 %s: %w", node.Name, err)
	}

	// 更新节点结果
	endTime := time.Now()
	node.EndTime = &endTime
	node.Status = "completed"
	// 优先使用result.InputData（实际API参数），如果没有则使用原始inputData
	if len(result.InputData) > 0 {
		node.InputData = result.InputData
	} else {
		node.InputData = inputData
	}
	// 设置输出数据，确保包含output字段以便前端正确显示
	// 包装成包含output字段的单个对象
	node.OutputData = []interface{}{
		map[string]interface{}{
			"data":   result.Data,
			"output": result.Output, // 保存纯文本输出，与工具管理页面格式一致
		},
	}
	node.Progress = 100
	if node.ProgressDetail != nil {
		node.ProgressDetail.Completed = node.ProgressDetail.Total
		node.ProgressDetail.Message = fmt.Sprintf("%d/%d", node.ProgressDetail.Total, node.ProgressDetail.Total)
	}

	// 保存结果
	execution.NodeResults[node.ID] = result // result是*NodeResult类型，可以直接赋值
	execution.CurrentStep++

	// 🔥 实时同步节点完成状态到数据库
	e.syncNodeStatusToDB(execution, node)
	e.persistExecutionStepEnd(execution, node)

	// 🔥 发布节点结果增量更新（包含 input_data）
	e.publishIncrementalUpdate(execution, "node_result", map[string]interface{}{
		"node_id":         node.ID,
		"name":            node.Name,
		"success":         result.Success,
		"progress":        100,
		"progress_detail": node.ProgressDetail,
		"output_data":     node.OutputData,
		"input_data":      node.InputData,
		"data":            result.Data,
	})

	// 只保留关键的错误和重要状态
	if len(result.Data) == 0 {
		log.Printf("⚠️ 节点 %s 无输出数据", node.Name)
	}

	return result.Data, nil // 返回result.Data，它是[]interface{}类型
}

// executeParallelNodes 执行并行节点 - 真正的并发执行（同一层级的节点同时执行）
func (e *AttackChainExecutor) executeParallelNodes(execution *ExecutionContext, nodes []*ToolNodeExecution, inputData []interface{}) ([]interface{}, error) {
	log.Printf("⚡ 开始并行执行 %d 个节点", len(nodes))

	// 🚀 真正的并发执行（带并发限制）
	var wg sync.WaitGroup
	var mutex sync.Mutex
	var allResults []interface{}
	var errors []error

	// 🔥 并发限制
	maxConcurrency := 20
	if len(nodes) < maxConcurrency {
		maxConcurrency = len(nodes)
	}
	semaphore := make(chan struct{}, maxConcurrency)

	// 为每个节点创建goroutine并发执行
	for _, node := range nodes {
		wg.Add(1)
		semaphore <- struct{}{}
		go func(n *ToolNodeExecution) {
			defer func() {
				<-semaphore
				if r := recover(); r != nil {
					log.Printf("❌ [并发] 工具 %s panic: %v\n%s", n.Name, r, string(debug.Stack()))
					mutex.Lock()
					errors = append(errors, fmt.Errorf("工具 %s 执行异常: %v", n.Name, r))
					mutex.Unlock()
				}
				wg.Done()
			}()

			log.Printf("⚡ [并发] 开始执行工具: %s", n.Name)

			// 执行工具
			nodeResult, err := e.executeSingleNode(execution.ctx, execution, n, inputData)

			// 线程安全地保存结果
			mutex.Lock()
			defer mutex.Unlock()

			if err != nil {
				log.Printf("❌ [并发] 工具 %s 执行失败: %v", n.Name, err)
				errors = append(errors, fmt.Errorf("工具 %s 失败: %v", n.Name, err))
			} else {
				log.Printf("✅ [并发] 工具 %s 执行成功，产出 %d 条数据", n.Name, len(nodeResult))
				allResults = append(allResults, nodeResult...)
			}
		}(node)
	}

	// 等待所有goroutine完成
	wg.Wait()

	// 检查是否有错误
	if len(errors) > 0 {
		return nil, fmt.Errorf("并行执行失败: %v", errors[0])
	}

	log.Printf("✅ [并发] 并行执行完成，共产出 %d 条数据", len(allResults))
	return allResults, nil
}

// 各种工具类型的执行方法

// filterInputDataByType 根据工具配置的接受数据类型过滤输入数据
func (e *AttackChainExecutor) filterInputDataByType(inputData []interface{}, toolName string) []interface{} {
	// 显示输入数据
	for i, data := range inputData {
		log.Printf("🔍 输入数据 %d: %+v", i, data)
	}

	// 获取工具配置
	tool, err := e.getToolByName(toolName)
	if err != nil {
		log.Printf("⚠️ 获取工具配置失败: %s, 使用原始数据", toolName)
		return inputData
	}

	// 如果工具没有配置接受的数据类型，返回所有数据
	if tool.AcceptedDataTypes == "" {
		log.Printf("🔄 工具 %s 未配置数据类型过滤，传递所有数据", toolName)
		return inputData
	}

	// 解析接受的数据类型
	var acceptedTypes []string
	if err := json.Unmarshal([]byte(tool.AcceptedDataTypes), &acceptedTypes); err != nil {
		log.Printf("⚠️ 解析工具 %s 的数据类型配置失败: %v, 使用原始数据", toolName, err)
		return inputData
	}
	acceptedTypes = effectiveAcceptedTypesForTool(toolName, acceptedTypes)

	// 如果配置了"any"类型，返回所有数据
	for _, t := range acceptedTypes {
		if t == "any" || t == "*" {
			log.Printf("🔄 工具 %s 配置为接受任意类型数据", toolName)
			return inputData
		}
	}

	// 过滤数据
	var filteredData []interface{}
	for i, data := range inputData {
		log.Printf("🔍 检查数据 %d: %+v", i, data)
		if dataMap, ok := data.(map[string]interface{}); ok {
			var dataType string
			var matched bool = false

			// 首先检查是否有明确的type字段
			if typeField, exists := dataMap["type"]; exists {
				dataType = fmt.Sprintf("%v", typeField)
				log.Printf("🔍 数据类型: %s, 期望类型: %v", dataType, acceptedTypes)
			} else {
				// 🔧 关键修复：如果没有type字段，通过内容推断数据类型
				dataType = e.inferDataTypeFromContent(dataMap)
				log.Printf("🔧 推断数据类型: %s (来源: 内容推断), 期望类型: %v", dataType, acceptedTypes)
			}

			// 检查主要类型是否匹配
			for _, acceptedType := range acceptedTypes {
				if dataType == acceptedType {
					log.Printf("✅ 类型匹配: %s", dataType)
					filteredData = append(filteredData, data)
					matched = true
					break
				}
			}

			// 🎯 如果主要类型不匹配，检查compatible_types字段
			if !matched {
				if compatibleTypes, exists := dataMap["compatible_types"]; exists {
					if compatibleArray, ok := compatibleTypes.([]string); ok {
						for _, compatibleType := range compatibleArray {
							for _, acceptedType := range acceptedTypes {
								if compatibleType == acceptedType {
									log.Printf("✅ 兼容类型匹配: %s", compatibleType)
									filteredData = append(filteredData, data)
									matched = true
									break
								}
							}
							if matched {
								break
							}
						}
					}
				}
			}

			if !matched {
				log.Printf("❌ 数据类型不匹配: %s (数据被过滤)", dataType)
			}
		}
	}

	log.Printf("🔄 工具 %s 数据过滤: %d -> %d 条数据 (接受类型: %v)",
		toolName, len(inputData), len(filteredData), acceptedTypes)

	return filteredData
}

// parseTargetProcessorOutput 解析智能目标处理器的输出格式: "目标 [类型]"
func parseTargetProcessorOutput(output string) map[string]interface{} {
	// 匹配格式: "目标 [类型]"
	re := regexp.MustCompile(`^(.+?)\s+\[(.+?)\]$`)
	matches := re.FindStringSubmatch(output)

	if len(matches) == 3 {
		value := strings.TrimSpace(matches[1])
		typeLabel := strings.TrimSpace(matches[2])

		// 创建结构化数据
		result := map[string]interface{}{
			"value":  value,
			"source": "target_classifier",
			"output": fmt.Sprintf("%s [%s]", value, typeLabel),
		}

		// 根据类型标签设置正确的类型
		switch typeLabel {
		case "IP地址":
			result["type"] = "ip"
			result["ip"] = value
		case "主域名":
			result["type"] = "domain"
			result["domain"] = value
		case "URL":
			result["type"] = "url"
			result["url"] = value
		case "组织机构名":
			result["type"] = "organization"
			result["organization"] = value
		default:
			result["type"] = "unknown"
		}

		return result
	}

	// 如果解析失败，返回原始值
	return map[string]interface{}{
		"value":  output,
		"type":   "unknown",
		"source": "target_classifier",
		"output": output,
	}
}

func normalizeToolExecutionOutput(toolName string, response map[string]interface{}) ([]interface{}, string) {
	outputText := valueFromAny(response["output"])
	if !strings.Contains(toolName, "智能目标处理器") {
		return nil, outputText
	}

	normalized := normalizeSmartTargetPayload("", response["data"])
	if len(normalized) == 0 {
		normalized = normalizeSmartTargetPayload("", response)
	}

	if len(normalized) == 0 && outputText != "" {
		for _, line := range strings.Split(outputText, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			normalized = append(normalized, parseTargetProcessorOutput(trimmed))
		}
	}

	return deduplicateNormalizedItems(normalized), outputText
}

func normalizeSmartTargetPayload(sourceKey string, raw interface{}) []interface{} {
	switch v := raw.(type) {
	case map[string]interface{}:
		if existingType := valueFromAny(v["type"]); existingType != "" {
			cloned := cloneMap(v)
			if valueFromAny(cloned["value"]) == "" {
				if built := buildStructuredResultValue(cloned); built != "" {
					cloned["value"] = built
				}
			}
			return []interface{}{cloned}
		}

		var normalized []interface{}
		preferredKeys := []string{
			"ips",
			"domains",
			"main_domains",
			"urls",
			"organizations",
			"companies",
			"results",
			"items",
			"list",
			"data",
			"payload",
			"result",
		}
		for _, key := range preferredKeys {
			if child, exists := v[key]; exists {
				normalized = append(normalized, normalizeSmartTargetPayload(key, child)...)
			}
		}
		return normalized
	case []interface{}:
		var normalized []interface{}
		for _, item := range v {
			normalized = append(normalized, normalizeSmartTargetPayload(sourceKey, item)...)
		}
		return normalized
	case []string:
		var normalized []interface{}
		for _, item := range v {
			normalized = append(normalized, normalizeSmartTargetPayload(sourceKey, item)...)
		}
		return normalized
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil
		}

		switch sourceKey {
		case "ips":
			return []interface{}{buildTypedTargetItem("ip", trimmed)}
		case "domains", "main_domains":
			return []interface{}{buildTypedTargetItem("domain", trimmed)}
		case "urls":
			return []interface{}{buildTypedTargetItem("url", trimmed)}
		case "organizations", "companies":
			return []interface{}{buildTypedTargetItem("organization", trimmed)}
		}

		if strings.Contains(trimmed, "[") && strings.Contains(trimmed, "]") {
			return []interface{}{parseTargetProcessorOutput(trimmed)}
		}

		if inferred := inferDataTypeFromValue(trimmed); inferred != "" {
			return []interface{}{buildTypedTargetItem(inferred, trimmed)}
		}
	}

	return nil
}

func buildTypedTargetItem(dataType string, value string) map[string]interface{} {
	typeLabel := map[string]string{
		"ip":           "IP地址",
		"domain":       "主域名",
		"url":          "URL",
		"organization": "组织机构名",
	}[dataType]
	if typeLabel == "" {
		typeLabel = "未知"
	}

	item := map[string]interface{}{
		"type":   dataType,
		"value":  value,
		"source": "智能目标处理器",
		"output": fmt.Sprintf("%s [%s]", value, typeLabel),
	}

	switch dataType {
	case "ip":
		item["ip"] = value
	case "domain":
		item["domain"] = value
	case "url":
		item["url"] = value
	case "organization":
		item["organization"] = value
	}

	return item
}

func deduplicateNormalizedItems(items []interface{}) []interface{} {
	if len(items) <= 1 {
		return items
	}

	unique := make([]interface{}, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		dataMap, ok := item.(map[string]interface{})
		if !ok {
			unique = append(unique, item)
			continue
		}

		key := fmt.Sprintf("%s|%s", valueFromAny(dataMap["type"]), buildStructuredResultValue(dataMap))
		if key == "|" {
			key = fmt.Sprintf("%v", dataMap)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, dataMap)
	}

	return unique
}

// getToolByName 根据工具名称获取工具配置 - 🔥 优化：使用缓存减少数据库查询
func (e *AttackChainExecutor) getToolByName(toolName string) (*models.Tool, error) {
	// 🔥 先尝试从缓存读取
	e.toolCacheMutex.RLock()
	if entry, exists := e.toolCache[toolName]; exists {
		// 检查缓存是否过期（5分钟）
		if time.Since(entry.timestamp) < 5*time.Minute {
			e.toolCacheMutex.RUnlock()
			return entry.tool, nil
		}
	}
	e.toolCacheMutex.RUnlock()

	// 🔥 缓存未命中或已过期，查询数据库
	var tool models.Tool
	err := e.db.Where("name = ? AND enabled = true", toolName).First(&tool).Error
	if err != nil {
		return nil, fmt.Errorf("工具 %s 不存在或未启用: %v", toolName, err)
	}

	// 🔥 更新缓存
	e.toolCacheMutex.Lock()
	e.toolCache[toolName] = &toolCacheEntry{
		tool:      &tool,
		timestamp: time.Now(),
	}
	e.toolCacheMutex.Unlock()

	log.Printf("🔧 [工具缓存] 缓存工具配置: %s", toolName)
	return &tool, nil
}

// executeToolNode 执行工具节点
func (e *AttackChainExecutor) executeToolNode(ctx context.Context, execution *ExecutionContext, node *ToolNodeExecution, inputData []interface{}) (*NodeResult, error) {
	startTime := time.Now()

	result := &NodeResult{
		StartTime: startTime,
		Data:      make([]interface{}, 0),
		Metadata:  make(map[string]interface{}),
	}

	// 数据过滤：根据工具配置过滤输入数据
	filteredInputData := e.filterInputDataByType(inputData, node.Name)

	// 根据节点类型执行相应的工具
	var outputData []interface{}
	var outputText string
	var err error

	// 移除特殊处理，让智能目标处理器也通过正常的工具API调用
	{
		// 调用真正的工具执行API（传递 execution 以使用统一的会话目录）
		var actualParams map[string]interface{}
		outputData, outputText, actualParams, err = e.executeRealToolAPI(ctx, execution, node, filteredInputData)

		// 🔧 关键修改：保存与工具管理页面输入框格式一致的纯文本输入数据
		if actualParams != nil {
			// 将API参数转换为工具管理页面输入框的纯文本格式
			inputText := e.convertAPIParamsToInputText(node.Name, actualParams)
			result.InputData = []interface{}{inputText}
		}
	}

	endTime := time.Now()
	result.EndTime = endTime
	result.Duration = endTime.Sub(startTime)

	if err != nil {
		result.Success = false
		result.Error = err.Error()
		return result, err
	}

	result.Success = true
	result.Data = outputData
	result.Output = outputText // 保存格式化输出
	log.Printf("🔍 设置result.Output: '%s' (长度: %d)", outputText, len(outputText))
	result.Metadata["input_count"] = len(inputData)

	return result, nil
}

// executeRealToolAPI 调用真正的工具执行API
func (e *AttackChainExecutor) executeRealToolAPI(ctx context.Context, execution *ExecutionContext, node *ToolNodeExecution, inputData []interface{}) ([]interface{}, string, map[string]interface{}, error) {
	// 查找对应的工具记录
	var tool models.Tool
	err := e.db.Where("name = ? AND enabled = ?", node.Name, true).First(&tool).Error
	if err != nil {
		log.Printf("❌ 未找到工具: %s, 错误: %v", node.Name, err)
		// 如果找不到工具，使用回退逻辑
		return []interface{}{}, "工具未找到，无法执行", nil, fmt.Errorf("工具 %s 不存在或未启用", node.Name)
	}

	// 提取输入数据并准备参数 - 使用与工具管理页面完全一致的格式
	var params map[string]interface{}
	toolName := node.Name // 🔧 提前定义工具名称变量

	// 从输入数据中提取有效值
	acceptedTypes := effectiveAcceptedTypesForTool(node.Name, node.AcceptedTypes)
	if len(acceptedTypes) == 0 {
		acceptedTypes = []string{"*"}
	}

	var extractedValues []string
	log.Printf("🔍 开始提取字段，输入数据数量: %d", len(inputData))
	for _, data := range inputData {
		if dataMap, ok := data.(map[string]interface{}); ok {
			dataType := ""
			if t, exists := dataMap["type"].(string); exists {
				dataType = t
			} else {
				dataType = e.inferDataTypeFromContent(dataMap)
			}

			if !shouldAcceptType(acceptedTypes, dataType) {
				continue
			}
			if isURLConstructorToolName(toolName) && dataType == "port_scan_result" && !portScanItemCanProduceURL(dataMap) {
				log.Printf("⏭️ [URL资产构造器] 跳过非Web端口结果: %v", dataMap["value"])
				continue
			}

			var valueStr string

			// 🔥 根据工具接受的数据类型，智能选择提取字段
			// 如果工具只接受 ip 类型，优先提取 ip 字段
			// 如果工具只接受 domain 类型，优先提取 domain 字段
			var fieldPriority []string
			if containsType(acceptedTypes, "ip") && !containsType(acceptedTypes, "domain") {
				// 端口扫描等只接受IP的工具：优先提取 ip 字段
				fieldPriority = []string{"ip", "main_ip", "value", "host", "target"}
				log.Printf("🔍 工具接受IP类型，使用IP优先字段顺序")
			} else if containsType(acceptedTypes, "domain") && !containsType(acceptedTypes, "ip") {
				// 子域名收集等只接受域名的工具：优先提取 domain 字段
				fieldPriority = []string{"domain", "subdomain", "value", "host", "target"}
				log.Printf("🔍 工具接受Domain类型，使用Domain优先字段顺序")
			} else {
				// 其他工具：使用默认顺序
				fieldPriority = []string{"value", "url", "alive_url", "target_url", "full_url", "ip", "domain", "host", "target", "subdomain", "main_ip"}
			}

			for _, field := range fieldPriority {
				if value, exists := dataMap[field]; exists {
					candidateValue := fmt.Sprintf("%v", value)
					if candidateValue == "" || candidateValue == "default_value" {
						continue
					}

					if field == "domain" && dataMap["subdomain"] != nil {
						continue
					}

					valueStr = candidateValue
					log.Printf("🔍 从字段 '%s' 提取值: %s", field, valueStr)
					break
				}
			}

			if valueStr != "" {
				extractedValues = append(extractedValues, valueStr)
			}
			continue
		}

		candidateValue := fmt.Sprintf("%v", data)
		if candidateValue == "" || candidateValue == "default_value" {
			continue
		}

		inferred := inferDataTypeFromValue(candidateValue)
		if shouldAcceptType(acceptedTypes, inferred) {
			extractedValues = append(extractedValues, candidateValue)
		}
	}

	if len(extractedValues) > 0 {
		seenValues := make(map[string]bool, len(extractedValues))
		uniqueValues := make([]string, 0, len(extractedValues))
		for _, value := range extractedValues {
			normalized := strings.TrimSpace(value)
			if normalized == "" {
				continue
			}
			if seenValues[normalized] {
				continue
			}
			seenValues[normalized] = true
			uniqueValues = append(uniqueValues, normalized)
		}
		extractedValues = uniqueValues
	}

	if len(extractedValues) == 0 && (strings.Contains(toolName, "端口扫描") || strings.Contains(toolName, "Nmap")) {
		for _, data := range inputData {
			for _, ip := range collectIPsFromDNSItem(data) {
				extractedValues = append(extractedValues, ip)
			}
		}
		if len(extractedValues) > 0 {
			log.Printf("🔁 [端口扫描] 从 DNS 结构中提取 IP: %d 条", len(extractedValues))
		}
	}

	// 根据工具类型准备参数 - 与工具管理页面格式完全一致
	inputText := strings.Join(extractedValues, "\n")

	log.Printf("✅ 字段提取完成: %d 条数据 → %d 个有效值", len(inputData), len(extractedValues))
	if len(extractedValues) > 0 {
		log.Printf("📋 提取的值示例: %s (共%d个)", extractedValues[0], len(extractedValues))
	}

	if inputText == "" {
		log.Printf("❌ 字段提取失败：未找到有效值")
		return []interface{}{}, "没有找到合适的输入数据", nil, fmt.Errorf("no suitable input data for tool %s", node.Name)
	}

	// 🔧 按照工具管理页面的convertSimpleParamsToExecution逻辑准备参数
	if strings.Contains(toolName, "FOFA") || strings.Contains(toolName, "Hunter") ||
		strings.Contains(toolName, "Quark") || strings.Contains(toolName, "Shodan") ||
		strings.Contains(toolName, "ZoomEye") {
		// 搜索引擎：只需要query参数，其他参数从预设中读取
		params = map[string]interface{}{
			"query": inputText,
		}
	} else if strings.Contains(toolName, "DNS解析") || strings.Contains(toolName, "域名解析") {
		params = map[string]interface{}{
			"domain": inputText,
		}
	} else if strings.Contains(toolName, "智能目标处理器") {
		params = map[string]interface{}{
			"targets": inputText,
		}
	} else if strings.Contains(toolName, "子域名") {
		// 🎯 修改：子域名收集工具现在支持批量处理，传递所有域名
		params = map[string]interface{}{
			"domain": inputText, // 直接传递所有域名，工具内部会处理换行符分隔
		}
		log.Printf("🎯 子域名收集传递所有域名: %s", inputText)
	} else if strings.Contains(toolName, "端口扫描") || strings.Contains(toolName, "Nmap") {
		// 🔧 端口扫描：需要处理target和ports参数
		params = map[string]interface{}{
			"target": inputText,
		}

		// 🔥 从节点配置中获取端口参数
		if node.Config != nil {
			portsMode := fmt.Sprintf("%v", node.Config["ports"])
			if portsMode == "custom" {
				// 只有明确选择custom模式时，才使用customPorts
				if customPorts, exists := node.Config["customPorts"]; exists && customPorts != nil {
					portsStr := fmt.Sprintf("%v", customPorts)
					if portsStr != "" {
						params["ports"] = portsStr
						log.Printf("🎯 使用自定义端口: %s", portsStr)
					}
				}
			} else if portsMode != "" && portsMode != "<nil>" {
				// 使用预定义模式（top1000, web, quick等）
				params["ports"] = portsMode
				log.Printf("🎯 使用端口模式: %s", portsMode)
			}
		}
	} else if strings.Contains(toolName, "指纹识别") {
		// 🔧 修改：与工具管理页面一致，直接使用输入文本，不自动添加http://
		params = map[string]interface{}{
			"url": inputText,
		}
	} else if strings.Contains(toolName, "ICP") {
		// ICP查询的逻辑保持不变，因为工具管理页面也有类型判断
		var query string = inputText
		var queryType string = "auto"

		// 智能识别查询类型（与工具管理页面逻辑一致）
		if strings.Contains(query, ".") {
			queryType = "domain"
		} else if strings.Contains(query, "ICP") || strings.Contains(query, "备") {
			queryType = "icp_number"
		} else {
			queryType = "company"
		}

		params = map[string]interface{}{
			"query_value": query,
			"query_type":  queryType,
			"search_mode": "comprehensive",
		}
	} else if strings.Contains(toolName, "URL资产构造器") || strings.Contains(toolName, "URL构造") {
		params = map[string]interface{}{
			"input": inputText,
		}
	} else if strings.Contains(toolName, "URL存活") || strings.Contains(toolName, "URL测活") {
		// 🔧 修改：与工具管理页面一致，直接使用输入文本，不进行URL过滤
		params = map[string]interface{}{
			"urls": inputText,
		}
	} else if isFileLeakToolName(toolName) {
		// 🔧 文件泄露工具：使用 urls 参数（与工具管理页面一致）
		params = map[string]interface{}{
			"urls": inputText,
		}
	} else if strings.Contains(toolName, "Nuclei") || strings.Contains(toolName, "POC") {
		// 🔥 Nuclei工具特殊处理：需要传递指纹结果进行智能POC匹配
		params = map[string]interface{}{
			"input":     inputText,  // 目标URL
			"scan_mode": "poc_only", // 使用已有指纹结果模式
		}

		// 🔥 从输入数据中提取指纹结果
		var fingerprints []interface{}
		for _, data := range inputData {
			if dataMap, ok := data.(map[string]interface{}); ok {
				// 检查是否是fingerprint_result类型
				if dataType, exists := dataMap["type"]; exists && dataType == "fingerprint_result" {
					// 提取指纹数据
					if fps, exists := dataMap["fingerprints"]; exists {
						if fpsArray, ok := fps.([]interface{}); ok {
							for _, fp := range fpsArray {
								if fpStr, ok := fp.(string); ok {
									fingerprints = append(fingerprints, map[string]interface{}{
										"name":    fpStr,
										"product": fpStr,
									})
								}
							}
						}
					}
				}
			}
		}

		if len(fingerprints) > 0 {
			params["fingerprints"] = fingerprints
			log.Printf("🎯 Nuclei工具接收到 %d 个指纹结果", len(fingerprints))
		} else {
			// 如果没有指纹结果，使用全量扫描模式
			params["scan_mode"] = "all"
			log.Printf("⚠️  Nuclei工具未接收到指纹结果，使用全量扫描模式")
		}
	} else if strings.Contains(toolName, "密码爆破") || strings.Contains(toolName, "brute") {
		// 🔥 密码爆破工具特殊处理：传递端口扫描的结构化数据
		params = map[string]interface{}{
			"input": inputText,
		}

		// 🔥 从输入数据中提取端口扫描结果（port_scan_result类型），跳过无服务信息的端口
		var portScanResults []interface{}
		for _, data := range inputData {
			if dataMap, ok := data.(map[string]interface{}); ok {
				if dataType, exists := dataMap["type"]; exists && dataType == "port_scan_result" {
					// 没有服务信息的端口跳过，无法确定爆破协议
					svc, _ := dataMap["service"].(string)
					if svc == "" {
						log.Printf("⏭️  跳过无服务信息的端口: %v", dataMap["value"])
						continue
					}
					portScanResults = append(portScanResults, dataMap)
				}
			}
		}

		if len(portScanResults) > 0 {
			params["port_scan_result"] = portScanResults
			log.Printf("🔑 密码爆破工具接收到 %d 个端口扫描结果", len(portScanResults))
		} else {
			log.Printf("⚠️  密码爆破工具未接收到端口扫描结果，将使用纯文本目标")
		}
	} else {
		// 其他工具使用通用格式（与工具管理页面的默认逻辑一致）
		params = map[string]interface{}{
			"input": inputText,
		}
	}

	// 节点级别覆盖：超时 / 并发
	nodeTimeout := 0
	nodeThreads := 0
	// 添加节点配置中的额外参数
	if node.Config != nil {
		for key, value := range node.Config {
			// 只在节点配置值非空时才合并；并且当 params[key] 不存在或为空时才写入
			// 这样可以避免节点里出现空的 exclude_status_codes / exclude_extensions 覆盖工具管理里的默认参数
			if !isEmptyValue(value) {
				if existing, exists := params[key]; !exists || (isEmptyValue(existing) && !isEmptyValue(value)) {
					params[key] = value
				}
			}
			// 额外抽取节点级别的 timeout / concurrency
			if key == "timeout" {
				nodeTimeout = parseToInt(value)
			}
			if key == "concurrency" || key == "threads" {
				nodeThreads = parseToInt(value)
			}
		}
	}

	if nodeThreads > 0 {
		params["threads"] = nodeThreads
		params["concurrency"] = nodeThreads
		if _, exists := params["max_workers"]; !exists {
			params["max_workers"] = nodeThreads
		}
	}

	// 🔥 保存核心输入参数（用于前端显示）
	coreInputParams := make(map[string]interface{})
	for key, value := range params {
		coreInputParams[key] = value
	}

	// 🔥 从工具配置的 Parameters 字段中读取默认参数（如 exclude_extensions, exclude_status_codes）
	if tool.Parameters != "" {
		var toolParams map[string]interface{}
		if err := json.Unmarshal([]byte(tool.Parameters), &toolParams); err == nil {
			// 合并工具默认参数到 params（如果 params 中不存在该键，或该键当前为空）
			for key, value := range toolParams {
				if existing, exists := params[key]; !exists || (isEmptyValue(existing) && !isEmptyValue(value)) {
					params[key] = value
				}
			}
			log.Printf("🔧 从工具配置读取参数: %+v", toolParams)
		} else {
			log.Printf("⚠️ 解析工具 Parameters 失败: %v", err)
		}
	}

	// 如果是攻击链里的文件泄露工具，则显式标记来源，后端据此关闭AI过滤
	if isFileLeakToolName(toolName) {
		params["_from_attack_chain"] = true
		params["_project_id"] = execution.ProjectID
	}

	// 🔥 使用执行实例ID作为会话ID，所有工具共享同一个临时目录
	// 这样不同工具可以复用相同类型的数据文件（如 domain.txt）
	params["_session_id"] = execution.ID

	if isFileLeakToolName(toolName) {
		return e.executeFileLeakViaWorker(ctx, execution, node, &tool, params, coreInputParams, extractedValues, nodeThreads)
	}

	progressKey := ""
	stopToolProgressMonitor := func() {}
	if execution != nil && node != nil {
		progressKey = buildAttackChainToolProgressKey(execution.ID, node.ID)
		params["_progress_key"] = progressKey
		stopToolProgressMonitor = e.startToolProgressMonitor(execution, node, progressKey)
	}

	log.Printf("🎯 工具 %s 准备的API参数 (会话: %s): %+v", toolName, execution.ID, params)

	// 🌐 通过标准API接口调用工具（与工具管理页面完全一致）
	callCtx := ctx
	if callCtx == nil {
		callCtx = context.Background()
	}
	if execution != nil && execution.ctx != nil {
		callCtx = execution.ctx
		if ctx != nil {
			callCtx = ctx
		}
	}
	response, err := e.callToolViaAPI(callCtx, tool.Name, params, nodeTimeout, nodeThreads)
	stopToolProgressMonitor()
	if err != nil {
		log.Printf("❌ 调用工具API失败: %v", err)
		if partialData := collectToolPartialOutput(progressKey, toolName); len(partialData) > 0 {
			log.Printf("♻️ 工具 %s 最终响应读取异常，但回收了 %d 条增量结果用于后续节点", toolName, len(partialData))
			return partialData, fmt.Sprintf("工具最终响应读取异常，已从实时增量结果恢复 %d 条数据并继续执行: %v", len(partialData), err), coreInputParams, nil
		}
		return []interface{}{}, fmt.Sprintf("工具调用失败: %v", err), coreInputParams, fmt.Errorf("工具API调用失败: %w", err)
	}

	// 🎯 直接使用工具管理的API响应格式，不做额外解析！
	outputText := ""
	var outputData []interface{}

	if success, exists := response["success"]; exists && success == true {
		log.Printf("✅ 工具执行成功，直接使用工具管理格式")

		// 直接使用API返回的output字段（纯文本格式）
		if output, exists := response["output"]; exists {
			if outputStr, ok := output.(string); ok {
				outputText = outputStr
				log.Printf("✅ 使用工具管理的output字段: %s", outputText)
			}
		}

		// 直接使用API返回的data字段作为结构化数据
		if dataRaw, exists := response["data"]; exists {
			// 🔧 添加调试：特别针对子域名收集工具
			if strings.Contains(node.Name, "子域名") {
				log.Printf("🔧 子域名收集工具data字段调试: %+v", dataRaw)
			}

			// ✅ 新增：如果data本身就是数组，直接使用
			if dataArray, ok := dataRaw.([]interface{}); ok {
				log.Printf("🎯 检测到data字段是数组格式，直接使用（工具: %s，长度: %d）", node.Name, len(dataArray))
				outputData = dataArray
			} else if dataMap, ok := dataRaw.(map[string]interface{}); ok {
				// 尝试转换为[]interface{}格式供后续工具使用
				// 🔧 添加调试：打印子域名收集工具的字段
				if strings.Contains(node.Name, "子域名") {
					log.Printf("🔧 子域名收集工具data字段包含的键: %v", func() []string {
						keys := make([]string, 0, len(dataMap))
						for k := range dataMap {
							keys = append(keys, k)
						}
						return keys
					}())
				}

				handledSpecialData := false

				// ✅ 特殊处理智能文件泄露扫描：直接展开 files 字段
				if strings.Contains(node.Name, "文件泄露") {
					log.Printf("🔍 [文件泄露工具] 开始处理返回数据，dataMap 包含的键: %v", func() []string {
						keys := make([]string, 0, len(dataMap))
						for k := range dataMap {
							keys = append(keys, k)
						}
						return keys
					}())
					if filesRaw, exists := dataMap["files"]; exists {
						log.Printf("🔍 [文件泄露工具] 找到 files 字段，类型: %T, 值: %+v", filesRaw, filesRaw)
						if filesArray, ok := filesRaw.([]interface{}); ok {
							log.Printf("🔍 [文件泄露工具] files 是数组，长度: %d", len(filesArray))
							for i, file := range filesArray {
								if fileMap, ok := file.(map[string]interface{}); ok {
									if _, exists := fileMap["type"]; !exists {
										fileMap["type"] = "file_leak_result"
									}
									if _, exists := fileMap["value"]; !exists {
										if fullURL, hasFull := fileMap["full_url"].(string); hasFull && fullURL != "" {
											fileMap["value"] = fullURL
										}
									}
									outputData = append(outputData, fileMap)
									if i < 3 {
										log.Printf("🔍 [文件泄露工具] 处理第 %d 条结果: %+v", i+1, fileMap)
									}
								} else {
									log.Printf("⚠️ [文件泄露工具] files[%d] 不是 map 格式: %T", i, file)
								}
							}
							log.Printf("🎯 [文件泄露工具] 文件泄露扫描展开 files 字段: %d 条 -> outputData: %d 条", len(filesArray), len(outputData))
							if len(outputData) != len(filesArray) {
								log.Printf("⚠️ [文件泄露工具] 警告：展开后的数据数量不匹配！files数组: %d 条，outputData: %d 条", len(filesArray), len(outputData))
							}
							handledSpecialData = true
						} else {
							log.Printf("⚠️ [文件泄露工具] files 字段不是数组格式: %T, 值: %+v", filesRaw, filesRaw)
						}
					} else {
						log.Printf("⚠️ [文件泄露工具] dataMap 中未找到 files 字段，dataMap 包含的键: %v", func() []string {
							keys := make([]string, 0, len(dataMap))
							for k := range dataMap {
								keys = append(keys, k)
							}
							return keys
						}())
					}
				}

				// ✅ 特殊处理密码爆破：直接展开 results 字段
				if !handledSpecialData && strings.Contains(node.Name, "密码爆破") {
					log.Printf("🔑 [密码爆破工具] 开始处理返回数据，dataMap 包含的键: %v", func() []string {
						keys := make([]string, 0, len(dataMap))
						for k := range dataMap {
							keys = append(keys, k)
						}
						return keys
					}())
					if resultsRaw, exists := dataMap["results"]; exists {
						if resultsArray, ok := resultsRaw.([]interface{}); ok {
							log.Printf("🔑 [密码爆破工具] results 是数组，长度: %d", len(resultsArray))
							for i, r := range resultsArray {
								if rMap, ok := r.(map[string]interface{}); ok {
									rMap["type"] = "brute_force_result"
									if _, exists := rMap["value"]; !exists {
										ip, _ := rMap["ip"].(string)
										port := rMap["port"]
										svc, _ := rMap["service"].(string)
										user, _ := rMap["username"].(string)
										pass, _ := rMap["password"].(string)
										rMap["value"] = fmt.Sprintf("%s:%v [%s] %s:%s", ip, port, svc, user, pass)
									}
									outputData = append(outputData, rMap)
									if i < 3 {
										log.Printf("🔑 [密码爆破工具] 处理第 %d 条结果: %+v", i+1, rMap)
									}
								}
							}
							log.Printf("🎯 [密码爆破工具] 展开 results 字段: %d 条 -> outputData: %d 条", len(resultsArray), len(outputData))
							handledSpecialData = true
						}
					}
				}

				// ✅ 特殊处理 Nuclei 漏洞扫描：提取 vulnerabilities 字段
				if !handledSpecialData && (strings.Contains(node.Name, "Nuclei") || strings.Contains(node.Name, "漏洞扫描")) {
					log.Printf("🎯 Nuclei漏洞扫描特殊处理：提取vulnerabilities数据")
					log.Printf("🔍 [Nuclei] dataMap 包含的键: %v", func() []string {
						keys := make([]string, 0, len(dataMap))
						for k := range dataMap {
							keys = append(keys, k)
						}
						return keys
					}())

					if vulnsRaw, exists := dataMap["vulnerabilities"]; exists {
						log.Printf("🔍 [Nuclei] 找到 vulnerabilities 字段，类型: %T", vulnsRaw)
						if vulnsArray, ok := vulnsRaw.([]interface{}); ok {
							log.Printf("🔍 [Nuclei] vulnerabilities 是数组，长度: %d", len(vulnsArray))
							for i, vuln := range vulnsArray {
								if vulnMap, ok := vuln.(map[string]interface{}); ok {
									// 🔥 设置正确的数据池类型（与前端一致）
									vulnMap["type"] = "vulnerability_result"

									// 确保有必要的字段用于前端显示
									// 漏洞名称
									if _, hasName := vulnMap["vulnerability_name"]; !hasName {
										if name, hasN := vulnMap["name"].(string); hasN {
											vulnMap["vulnerability_name"] = name
										}
									}
									// 目标URL
									if _, hasTarget := vulnMap["target"]; !hasTarget {
										if host, hasHost := vulnMap["host"].(string); hasHost {
											vulnMap["target"] = host
										}
									}
									// value 字段用于通用显示
									if _, hasValue := vulnMap["value"]; !hasValue {
										if name, hasN := vulnMap["name"].(string); hasN {
											vulnMap["value"] = name
										} else if vulnName, hasVN := vulnMap["vulnerability_name"].(string); hasVN {
											vulnMap["value"] = vulnName
										}
									}

									outputData = append(outputData, vulnMap)
									if i < 5 {
										log.Printf("🔍 [Nuclei] 处理第 %d 条漏洞: %+v", i+1, vulnMap)
									}
								} else {
									log.Printf("⚠️ [Nuclei] vulnerabilities[%d] 不是 map 格式: %T", i, vuln)
								}
							}
							log.Printf("🎯 [Nuclei] 漏洞扫描展开 vulnerabilities 字段: %d 条 -> outputData: %d 条", len(vulnsArray), len(outputData))
							handledSpecialData = true
						} else {
							log.Printf("⚠️ [Nuclei] vulnerabilities 字段不是数组格式: %T, 值: %+v", vulnsRaw, vulnsRaw)
						}
					} else {
						log.Printf("⚠️ [Nuclei] dataMap 中未找到 vulnerabilities 字段")
					}
				}

				if !handledSpecialData {
					// ✅ 特殊处理智能目标处理器：优先使用分类后的字段（ips, domains, urls, organizations）
					if strings.Contains(node.Name, "智能目标处理器") {
						log.Printf("🎯 智能目标处理器特殊处理：提取分类数据")
						// 提取IPs
						if ipsRaw, exists := dataMap["ips"]; exists {
							if ipsArray, ok := ipsRaw.([]interface{}); ok {
								for _, ip := range ipsArray {
									if ipStr, ok := ip.(string); ok {
										dataItem := buildTypedTargetItem("ip", ipStr)
										dataItem["tool"] = node.Name
										outputData = append(outputData, dataItem)
									}
								}
								log.Printf("🔍 提取 %d 个IP", len(ipsArray))
							}
						}
						// 提取域名
						if domainsRaw, exists := dataMap["domains"]; exists {
							if domainsArray, ok := domainsRaw.([]interface{}); ok {
								for _, domain := range domainsArray {
									if domainStr, ok := domain.(string); ok {
										dataItem := buildTypedTargetItem("domain", domainStr)
										dataItem["tool"] = node.Name
										outputData = append(outputData, dataItem)
									}
								}
								log.Printf("🔍 提取 %d 个域名", len(domainsArray))
							}
						}
						// 提取URLs
						if urlsRaw, exists := dataMap["urls"]; exists {
							if urlsArray, ok := urlsRaw.([]interface{}); ok {
								for _, url := range urlsArray {
									if urlStr, ok := url.(string); ok {
										dataItem := buildTypedTargetItem("url", urlStr)
										dataItem["tool"] = node.Name
										outputData = append(outputData, dataItem)
									}
								}
								log.Printf("🔍 提取 %d 个URL", len(urlsArray))
							}
						}
						// 提取组织名
						if orgsRaw, exists := dataMap["organizations"]; exists {
							if orgsArray, ok := orgsRaw.([]interface{}); ok {
								for _, org := range orgsArray {
									if orgStr, ok := org.(string); ok {
										dataItem := buildTypedTargetItem("organization", orgStr)
										dataItem["tool"] = node.Name
										outputData = append(outputData, dataItem)
									}
								}
								log.Printf("🔍 提取 %d 个组织名", len(orgsArray))
							}
						}
						// 如果提取到了分类数据，跳过results字段解析
						if len(outputData) > 0 {
							log.Printf("✅ 智能目标处理器分类数据提取完成，共 %d 条", len(outputData))
						}
					}

					// ✅ 特殊处理URL测活：提取alive_urls字段
					if strings.Contains(node.Name, "URL测活") || strings.Contains(node.Name, "url-alive") {
						log.Printf("🎯 URL测活特殊处理：提取alive_urls数据")
						if aliveURLsRaw, exists := dataMap["alive_urls"]; exists {
							if aliveURLsArray, ok := aliveURLsRaw.([]interface{}); ok {
								for _, aliveURL := range aliveURLsArray {
									if aliveURLMap, ok := aliveURL.(map[string]interface{}); ok {
										// alive_urls中的每一项已经是map，直接添加
										outputData = append(outputData, aliveURLMap)
									}
								}
								log.Printf("✅ 提取 %d 个存活URL (alive_url类型)", len(aliveURLsArray))
							}
						}
						// 如果提取到了alive_urls，跳过其他字段解析
						if len(outputData) > 0 {
							log.Printf("✅ URL测活alive_urls提取完成，共 %d 条", len(outputData))
						}
					}

					// ✅ 特殊处理端口扫描：提取fingerprint字段（包含端口扫描结果和服务指纹）
					if strings.Contains(node.Name, "端口扫描") {
						log.Printf("🎯 端口扫描特殊处理：提取fingerprint数据")
						if fingerprintRaw, exists := dataMap["fingerprint"]; exists {
							if fingerprintArray, ok := fingerprintRaw.([]interface{}); ok {
								for _, fp := range fingerprintArray {
									if fpMap, ok := fp.(map[string]interface{}); ok {
										fpMap["type"] = "port_scan_result"
										// 确保有 value 字段
										if _, hasValue := fpMap["value"]; !hasValue {
											if ip, hasIP := fpMap["ip"].(string); hasIP {
												if port, hasPort := fpMap["port"]; hasPort {
													fpMap["value"] = fmt.Sprintf("%s:%v", ip, port)
												}
											}
										}
										outputData = append(outputData, fpMap)
									}
								}
								log.Printf("✅ 提取 %d 个端口扫描结果 (port_scan_result类型)", len(fingerprintArray))
							}
						}
						// open_ports 备用路径：fingerprint 为空时使用（无服务信息，仅保留端口连通性数据）
						if len(outputData) == 0 {
							if openPortsRaw, exists := dataMap["open_ports"]; exists {
								if openPortsArray, ok := openPortsRaw.([]interface{}); ok {
									for _, portStr := range openPortsArray {
										if ps, ok := portStr.(string); ok {
											outputData = append(outputData, map[string]interface{}{
												"type":   "port_scan_result",
												"value":  ps,
												"target": ps,
											})
										}
									}
									log.Printf("✅ 从open_ports提取 %d 个端口", len(openPortsArray))
								}
							}
						}
					}

					// ✅ 特殊处理域名解析：把 results/raw_results/unique_ips 归一成 ip 类型，供端口扫描直接消费
					if strings.Contains(node.Name, "域名解析") || strings.Contains(node.Name, "DNS解析") {
						log.Printf("🎯 域名解析特殊处理：提取 IP 数据")
						for _, dataItem := range normalizeDNSOutputItemsFromToolData(dataMap, node.Name) {
							outputData = append(outputData, dataItem)
						}
						if len(outputData) > 0 {
							log.Printf("✅ 域名解析IP提取完成，共 %d 条", len(outputData))
						}
					}

					// 如果智能目标处理器已经提取到分类数据，跳过通用字段提取
					if strings.Contains(node.Name, "智能目标处理器") && len(outputData) > 0 {
						// 跳过后续处理
					} else if strings.Contains(node.Name, "URL测活") && len(outputData) > 0 {
						// 如果URL测活已经提取到alive_urls，也跳过后续处理
					} else if strings.Contains(node.Name, "端口扫描") && len(outputData) > 0 {
						// 如果端口扫描已经提取到fingerprint，也跳过后续处理
					} else {
						// 将map中的数组字段提取出来
						fieldsToCheck := []string{"results", "urls", "domains", "ports", "ips", "items", "list", "targets", "subdomains", "fingerprints", "organizations", "alive_urls", "companies", "main_domains", "fingerprint", "open_ports"}
						for _, field := range fieldsToCheck {
							if arrayValue, exists := dataMap[field]; exists {
								// 🔧 添加调试：特别关注subdomains字段
								if field == "subdomains" && strings.Contains(node.Name, "子域名") {
									log.Printf("🔧 找到subdomains字段: %+v (类型: %T)", arrayValue, arrayValue)
								}

								if array, ok := arrayValue.([]interface{}); ok {
									// 🔧 添加调试：打印数组内容
									if field == "subdomains" && strings.Contains(node.Name, "子域名") {
										log.Printf("🔧 subdomains数组长度: %d", len(array))
										for i, item := range array {
											if i < 3 { // 只打印前3个
												log.Printf("🔧   subdomains[%d]: %+v (类型: %T)", i, item, item)
											}
										}
									}

									for _, item := range array {
										if itemStr, ok := item.(string); ok {
											trimmed := strings.TrimSpace(itemStr)
											if trimmed == "" {
												continue
											}

											handled := false
											switch field {
											case "companies", "organizations":
												dataItem := map[string]interface{}{
													"type":         "organization",
													"value":        trimmed,
													"organization": trimmed,
													"source":       node.Name,
												}
												outputData = append(outputData, dataItem)
												handled = true
											case "domains", "main_domains":
												dataItem := map[string]interface{}{
													"type":   "domain",
													"value":  trimmed,
													"domain": trimmed,
													"source": node.Name,
												}
												outputData = append(outputData, dataItem)
												handled = true
											case "list":
												if isDomain(trimmed) {
													dataItem := map[string]interface{}{
														"type":   "domain",
														"value":  trimmed,
														"domain": trimmed,
														"source": node.Name,
													}
													outputData = append(outputData, dataItem)
													handled = true
												}
											}
											if handled {
												continue
											}

											// 🎯 特殊处理智能目标处理器的输出格式 "value [类型]"
											if node.Name == "智能目标处理器" && strings.Contains(itemStr, "[") && strings.Contains(itemStr, "]") {
												// 解析智能目标处理器的格式: "203.0.113.102 [IP地址]"
												parts := strings.Split(itemStr, " [")
												if len(parts) == 2 {
													cleanValue := strings.TrimSpace(parts[0])
													typeLabel := strings.TrimSuffix(parts[1], "]")

													dataItem := map[string]interface{}{
														"value":  cleanValue,
														"source": node.Name, // 🔥 使用工具名称而不是 tool_output
														"tool":   node.Name, // 🔥 添加 tool 字段
													}
													// 将中文类型标签映射到英文类型
													switch typeLabel {
													case "IP地址":
														dataItem["type"] = "ip"
														dataItem["ip"] = cleanValue
													case "主域名", "域名":
														dataItem["type"] = "domain"
														dataItem["domain"] = cleanValue
													case "URL":
														dataItem["type"] = "url"
														dataItem["url"] = cleanValue
													case "组织机构名", "组织名", "公司名":
														dataItem["type"] = "organization"
														dataItem["organization"] = cleanValue
													default:
														dataItem["type"] = "unknown"
													}

													outputData = append(outputData, dataItem)
												} else {
													// 如果解析失败，使用默认格式
													outputData = append(outputData, map[string]interface{}{
														"value":  itemStr,
														"source": node.Name, // 🔥 使用工具名称
														"tool":   node.Name, // 🔥 添加 tool 字段
														"type":   "unknown",
													})
												}
											} else {
												// 🔧 不再在这里设置type，让determineDataType统一处理
												// 只保留基本的value和source字段，type由output_data_type配置决定
												dataItem := map[string]interface{}{
													"value":  itemStr,
													"source": node.Name, // 🔥 使用工具名称
													"tool":   node.Name, // 🔥 添加 tool 字段
												}

												outputData = append(outputData, dataItem)
											}
										} else {
											outputData = append(outputData, item)
										}
									}
									break
								}
							}
						} // 结束 else 块（通用字段提取）
					}
				}
			} else if dataArray, ok := dataRaw.([]interface{}); ok {
				// 🎯 为结构化数组数据添加类型标记，确保后续工具能正确识别
				for _, item := range dataArray {
					if itemMap, ok := item.(map[string]interface{}); ok {
						// 为结构化数据添加类型标记
						if _, hasSubdomain := itemMap["subdomain"]; hasSubdomain {
							// 子域名收集的输出
							itemMap["type"] = "subdomain_result"
						} else if _, hasPort := itemMap["port"]; hasPort {
							// 端口扫描的输出
							itemMap["type"] = "port_scan_result"
						} else if _, hasUrl := itemMap["url"]; hasUrl {
							// URL相关的输出
							itemMap["type"] = "url_result"
						} else {
							// 其他结构化数据
							itemMap["type"] = "unknown"
						}
					}
					outputData = append(outputData, item)
				}
			}
		}

		if len(outputData) == 0 {
			normalizedData, normalizedOutput := normalizeToolExecutionOutput(node.Name, response)
			if outputText == "" && normalizedOutput != "" {
				outputText = normalizedOutput
			}
			if len(normalizedData) > 0 {
				outputData = normalizedData
				log.Printf("🎯 工具 %s 归一化结构化输出: %d 条", node.Name, len(outputData))
			}
		}

		// 🔧 通用回退机制：如果从data字段无法提取到数据，但有output字段，则处理output字段
		if len(outputData) == 0 && outputText != "" {
			log.Printf("🔧 从data字段未获取到结构化数据，回退处理output字段: %s", outputText)

			// 按行分割output字段并进行智能类型识别
			lines := strings.Split(outputText, "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}

				// 🔧 智能识别每行数据的类型
				dataItem := map[string]interface{}{
					"value":  line,
					"source": node.Name, // 🔥 使用工具名称
					"tool":   node.Name, // 🔥 添加 tool 字段
				}

				// 🔧 智能识别数据格式特征（不再依赖工具名称硬编码）
				if e.isPortScanResult(line) {
					// 识别端口扫描结果格式：IP:PORT, IP:PORT/TCP, IP:PORT/UDP 等
					dataItem["type"] = "port_scan_result"
					dataItem["target"] = line // 保持完整格式

					// 解析IP和端口
					if ip, port, protocol := e.parsePortScanResult(line); ip != "" {
						dataItem["ip"] = ip
						dataItem["port"] = port
						if protocol != "" {
							dataItem["protocol"] = protocol
						}
					}
					log.Printf("🔧 从output识别端口扫描格式: %s", line)

				} else if e.isURLResult(line) {
					// 识别URL结果
					dataItem["type"] = "url"
					dataItem["url"] = line
					log.Printf("🔧 从output识别URL格式: %s", line)

				} else if e.isVulnerabilityResult(line) {
					// 识别漏洞扫描结果
					dataItem["type"] = "vulnerability_result"
					dataItem["vulnerability"] = line
					log.Printf("🔧 从output识别漏洞格式: %s", line)

				} else {
					// 基础类型推断（作为最后备选）
					// 注意：不在这里设置 type 字段，让 determineDataType 从配置中读取
					if isIP(line) {
						dataItem["ip"] = line
					} else if isDomain(line) {
						dataItem["domain"] = line
						dataItem["subdomain"] = line // 可能是子域名，也可能是普通域名
					} else if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
						dataItem["url"] = line
					}
					// 不设置 type，让 determineDataType 根据工具配置决定
				}

				outputData = append(outputData, dataItem)
			}

			log.Printf("🔧 output字段处理完成: 生成 %d 条结构化数据", len(outputData))
		}

		log.Printf("✅ 工具管理格式处理完成: output=%d字符, data=%d条", len(outputText), len(outputData))
		if strings.Contains(node.Name, "文件泄露") {
			log.Printf("🔍 [文件泄露工具] executeRealToolAPI 最终返回的 outputData 数量: %d 条", len(outputData))
			if len(outputData) > 0 {
				log.Printf("🔍 [文件泄露工具] outputData[0]: %+v", outputData[0])
			}
		}
	} else {
		// 提取错误消息
		var errorMessage string = "未知错误"
		if message, exists := response["message"]; exists {
			if msgStr, ok := message.(string); ok {
				errorMessage = msgStr
			}
		}

		log.Printf("❌ 工具 %s 执行失败: %s", tool.Name, errorMessage)
		outputText = fmt.Sprintf("工具执行失败: %s", errorMessage)
		return outputData, outputText, coreInputParams, fmt.Errorf("%s", errorMessage)
	}

	return outputData, outputText, coreInputParams, nil
}

// syncNodeStatusToDB 实时同步节点状态到数据库（用于前端实时显示）
func (e *AttackChainExecutor) syncNodeStatusToDB(execution *ExecutionContext, node *ToolNodeExecution) {
	if execution.DBRecordID == 0 {
		return
	}

	// 序列化当前所有节点状态（统一格式，与 finishExecutionProcess 一致）
	snapshot := map[string]interface{}{
		"nodes": execution.Nodes,
	}
	nodesJSON, err := json.Marshal(snapshot)
	if err != nil {
		log.Printf("⚠️ 序列化节点状态失败: %v", err)
		return
	}

	// 计算当前进度
	progress := float64(execution.CurrentStep) / float64(execution.TotalSteps) * 100

	// 🔥 使用安全的数据库操作更新节点状态（同时持久化 nodes 快照）
	e.safeDBOperation(func() error {
		return e.db.Model(&models.AttackExecution{}).
			Where("id = ?", execution.DBRecordID).
			Updates(map[string]interface{}{
				"current_step": execution.CurrentStep,
				"progress":     progress,
				"results":      string(nodesJSON),
			}).Error
	}, "更新节点状态")

	// 同时更新项目的 current_step（项目表的 current_step 是字符串类型，存储描述信息）
	if execution.ProjectID > 0 {
		e.safeDBOperation(func() error {
			return e.db.Model(&assets.Project{}).
				Where("id = ?", execution.ProjectID).
				Update("current_step", fmt.Sprintf("执行 %s 中...", node.Name)).Error
		}, "更新项目状态")
	}

	// 🔥 发布增量更新，让前端实时感知节点状态变化
	e.publishIncrementalUpdate(execution, "node_status", map[string]interface{}{
		"node_id":         node.ID,
		"name":            node.Name,
		"status":          node.Status,
		"progress":        node.Progress,
		"progress_detail": node.ProgressDetail,
		"input_data":      node.InputData,
		"output_data":     node.OutputData,
		"error":           node.Error,
	})

	// 🔥 同时发布整体执行状态更新
	e.publishIncrementalUpdate(execution, "execution_status", map[string]interface{}{
		"status":             execution.Status,
		"progress":           progress,
		"current_step":       execution.CurrentStep,
		"current_step_label": fmt.Sprintf("执行 %s 中...", node.Name),
	})

	log.Printf("🔄 节点状态已同步: %s -> %s (nodes: %d bytes)", node.Name, node.Status, len(nodesJSON))
}

func (e *AttackChainExecutor) persistExecutionStepStart(execution *ExecutionContext, node *ToolNodeExecution) {
	if e == nil || e.db == nil || execution == nil || node == nil || execution.DBRecordID == 0 {
		return
	}
	if node.StepDBID != 0 {
		return
	}

	toolID := e.lookupToolIDForStep(node.Name)
	step := models.AttackExecutionStep{
		ExecutionID: execution.DBRecordID,
		ModuleID:    0,
		ToolID:      toolID,
		ToolName:    node.Name,
		Status:      node.Status,
		StartTime:   node.StartTime,
		InputData:   compactExecutionStepData(node.ID, "input", node.InputData),
	}
	if err := e.db.Create(&step).Error; err != nil {
		log.Printf("⚠️ [执行步骤] 创建步骤记录失败: execution=%s node=%s err=%v", execution.ID, node.Name, err)
		return
	}
	node.StepDBID = step.ID
}

func (e *AttackChainExecutor) persistExecutionStepEnd(execution *ExecutionContext, node *ToolNodeExecution) {
	if e == nil || e.db == nil || execution == nil || node == nil || execution.DBRecordID == 0 {
		return
	}

	updates := map[string]interface{}{
		"tool_name":     node.Name,
		"status":        node.Status,
		"start_time":    node.StartTime,
		"end_time":      node.EndTime,
		"input_data":    compactExecutionStepData(node.ID, "input", node.InputData),
		"output_data":   compactExecutionStepData(node.ID, "output", node.OutputData),
		"error_message": node.Error,
	}
	if toolID := e.lookupToolIDForStep(node.Name); toolID != nil {
		updates["tool_id"] = *toolID
	}

	if node.StepDBID != 0 {
		if err := e.db.Model(&models.AttackExecutionStep{}).
			Where("id = ? AND execution_id = ?", node.StepDBID, execution.DBRecordID).
			Updates(updates).Error; err != nil {
			log.Printf("⚠️ [执行步骤] 更新步骤记录失败: execution=%s node=%s err=%v", execution.ID, node.Name, err)
		}
		return
	}

	// start 阶段写入失败时兜底创建终态记录，避免审计表仍为空。
	step := models.AttackExecutionStep{
		ExecutionID:  execution.DBRecordID,
		ModuleID:     0,
		ToolID:       e.lookupToolIDForStep(node.Name),
		ToolName:     node.Name,
		Status:       node.Status,
		StartTime:    node.StartTime,
		EndTime:      node.EndTime,
		InputData:    compactExecutionStepData(node.ID, "input", node.InputData),
		OutputData:   compactExecutionStepData(node.ID, "output", node.OutputData),
		ErrorMessage: node.Error,
	}
	if err := e.db.Create(&step).Error; err != nil {
		log.Printf("⚠️ [执行步骤] 创建终态步骤记录失败: execution=%s node=%s err=%v", execution.ID, node.Name, err)
		return
	}
	node.StepDBID = step.ID
}

func (e *AttackChainExecutor) lookupToolIDForStep(toolName string) *uint {
	if e == nil || e.db == nil {
		return nil
	}
	toolName = strings.TrimSpace(toolName)
	if toolName == "" {
		return nil
	}
	var tool models.Tool
	if err := e.db.Select("id").Where("name = ?", toolName).First(&tool).Error; err != nil || tool.ID == 0 {
		return nil
	}
	id := tool.ID
	return &id
}

func compactExecutionStepData(nodeID, kind string, values []interface{}) string {
	const maxItems = 20
	payload := map[string]interface{}{
		"node_id": nodeID,
		"kind":    kind,
		"count":   len(values),
	}
	limit := len(values)
	if limit > maxItems {
		limit = maxItems
		payload["truncated"] = true
	}
	items := make([]interface{}, 0, limit)
	for i := 0; i < limit; i++ {
		items = append(items, compactExecutionStepValue(values[i], 0))
	}
	payload["items"] = items
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Sprintf(`{"node_id":%q,"kind":%q,"count":%d,"error":%q}`, nodeID, kind, len(values), err.Error())
	}
	return string(raw)
}

func compactExecutionStepValue(value interface{}, depth int) interface{} {
	const maxStringRunes = 1000
	if depth >= 4 {
		return fmt.Sprintf("%v", value)
	}
	switch v := value.(type) {
	case string:
		runes := []rune(v)
		if len(runes) > maxStringRunes {
			return string(runes[:maxStringRunes]) + "..."
		}
		return v
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for key, item := range v {
			out[key] = compactExecutionStepValue(item, depth+1)
		}
		return out
	case []interface{}:
		limit := len(v)
		if limit > 20 {
			limit = 20
		}
		out := make([]interface{}, 0, limit)
		for i := 0; i < limit; i++ {
			out = append(out, compactExecutionStepValue(v[i], depth+1))
		}
		if len(v) > limit {
			return map[string]interface{}{"count": len(v), "items": out, "truncated": true}
		}
		return out
	default:
		return v
	}
}

// finishExecutionProcess 完成执行并更新数据库
func (e *AttackChainExecutor) finishExecutionProcess(execution *ExecutionContext) {
	endTime := time.Now()
	execution.EndTime = &endTime

	log.Printf("📊 攻击链执行完成: %s, 状态: %s, 进度: %.1f%%",
		execution.ID, execution.Status, execution.Progress)

	// 🔥 关键修复：将 Results + Nodes 一起保存到数据库，供服务重启后恢复
	// 以 execution.Results 为基础（已含 data_pool），再补充 summary 和 nodes
	fullResults := make(map[string]interface{})
	for k, v := range execution.Results {
		fullResults[k] = v
	}
	fullResults["summary"] = execution.Results["summary"]
	fullResults["nodes"] = execution.Nodes
	resultsJSON, err := json.Marshal(fullResults)
	if err != nil {
		log.Printf("❌ 序列化执行结果失败: %v", err)
		return
	}

	// 🔥 使用数据库记录ID精确更新，避免多项目冲突
	if execution.DBRecordID == 0 {
		log.Printf("⚠️ 执行上下文缺少数据库记录ID，无法更新")
		return
	}

	desiredStatus := strings.ToLower(strings.TrimSpace(execution.Status))
	allowedStatuses := []string{"pending", "queued", "running"}
	if desiredStatus == "stopped" {
		allowedStatuses = []string{"stopping", "force_stopping"}
	}

	// 终态写入使用 CAS。若停止请求恰好在完成写入前到达，Worker
	// 将该停止意图确认成 stopped，而不是用 completed/failed 覆盖它。
	updateErr := e.safeDBOperation(func() error {
		updateResult := e.db.Model(&models.AttackExecution{}).
			Where("id = ? AND status IN ?", execution.DBRecordID, allowedStatuses).
			Updates(map[string]interface{}{
				"status":        execution.Status,
				"progress":      execution.Progress,
				"results":       string(resultsJSON),
				"end_time":      execution.EndTime,
				"error_message": execution.ErrorMessage,
			})

		if updateResult.Error != nil {
			return updateResult.Error
		}
		if updateResult.RowsAffected == 0 {
			var latest models.AttackExecution
			if err := e.db.Select("status", "end_time", "error_message").First(&latest, execution.DBRecordID).Error; err != nil {
				return err
			}
			latestStatus := strings.ToLower(strings.TrimSpace(latest.Status))
			if (desiredStatus == "completed" || desiredStatus == "failed") &&
				(latestStatus == "stopping" || latestStatus == "force_stopping") {
				execution.Status = "stopped"
				execution.ErrorMessage = executionStopMessage(taskqueue.ExecutionControl{
					Mode: func() taskqueue.ExecutionControlMode {
						if latestStatus == "force_stopping" {
							return taskqueue.ExecutionControlForce
						}
						return taskqueue.ExecutionControlGraceful
					}(),
				})
				ackResult := e.db.Model(&models.AttackExecution{}).
					Where("id = ? AND status = ?", execution.DBRecordID, latestStatus).
					Updates(map[string]interface{}{
						"status":        "stopped",
						"progress":      execution.Progress,
						"results":       string(resultsJSON),
						"end_time":      execution.EndTime,
						"error_message": execution.ErrorMessage,
					})
				if ackResult.Error != nil {
					return ackResult.Error
				}
				if ackResult.RowsAffected == 0 {
					return fmt.Errorf("停止 ACK CAS 冲突 (ID=%d)", execution.DBRecordID)
				}
				return nil
			}
			if latestStatus == desiredStatus || latestStatus == "completed" || latestStatus == "failed" || latestStatus == "stopped" {
				execution.Status = latestStatus
				execution.EndTime = latest.EndTime
				execution.ErrorMessage = latest.ErrorMessage
				return nil
			}
			return fmt.Errorf("终态 CAS 被状态 %s 拒绝 (ID=%d)", latestStatus, execution.DBRecordID)
		}
		return nil
	}, "更新执行记录")

	if updateErr != nil {
		log.Printf("❌ [稳定性] 更新数据库执行记录失败 (ID=%d): %v", execution.DBRecordID, updateErr)
	} else {
		taskqueue.SetTaskStatus(execution.ID, taskqueue.TypeAttackChain,
			execution.Status, execution.Progress, execution.ErrorMessage)
		switch execution.Status {
		case "stopped":
			e.updateCurrentProjectExecutionStatus(execution, "stopped", "执行已停止")
		case "completed":
			e.updateCurrentProjectExecutionStatus(execution, "completed", "执行完成")
		case "failed":
			e.updateCurrentProjectExecutionStatus(execution, "failed", "执行失败")
		}
		log.Printf("✅ 执行记录已保存到数据库 (ID=%d, ProjectID=%d)，Results 长度: %d 字节",
			execution.DBRecordID, execution.ProjectID, len(resultsJSON))
	}
	if updateErr == nil {
		e.clearExecutionControl(execution.ID)
	}

	// 🔥 关键优化：执行完成后立即释放大内存字段，不等清理例程
	// 保留 ID、Status、Progress 等轻量字段供 API 查询
	execution.Results = nil
	execution.NodeResults = nil
	execution.LiveDataPool = nil
	execution.LiveDataPoolCounts = nil
	e.lastPersistMutex.Lock()
	delete(e.lastPersistTime, execution.ID)
	e.lastPersistMutex.Unlock()
	// IncrementalUpdates 保留最近 100 条，供短时间内的 SSE 补发
	if len(execution.IncrementalUpdates) > 100 {
		execution.IncrementalUpdates = execution.IncrementalUpdates[len(execution.IncrementalUpdates)-100:]
	}
	log.Printf("🧹 [内存管理] 执行 %s 完成后释放大内存字段", execution.ID)
}

// GetExecution 获取执行状态
func (e *AttackChainExecutor) GetExecution(executionID string) (*ExecutionContext, bool) {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	execution, exists := e.executions[executionID]
	return execution, exists
}

func (e *AttackChainExecutor) GetExecutionFreshnessSnapshot(executionID string) (*ExecutionFreshnessSnapshot, bool) {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	execution, exists := e.executions[executionID]
	if !exists || execution == nil {
		return nil, false
	}

	lastUpdatedMillis := execution.lastUpdate.UnixMilli()
	if lastUpdatedMillis == 0 {
		for _, update := range execution.IncrementalUpdates {
			if update.Timestamp > lastUpdatedMillis {
				lastUpdatedMillis = update.Timestamp
			}
		}
	}
	if lastUpdatedMillis == 0 {
		lastUpdatedMillis = execution.StartTime.UnixMilli()
	}

	advancedNodeCount := 0
	for _, node := range execution.Nodes {
		switch strings.ToLower(strings.TrimSpace(node.Status)) {
		case "running", "completed":
			advancedNodeCount++
		}
	}

	return &ExecutionFreshnessSnapshot{
		LastUpdatedMillis: lastUpdatedMillis,
		Status:            execution.Status,
		Progress:          execution.Progress,
		AdvancedNodeCount: advancedNodeCount,
	}, true
}

func (e *AttackChainExecutor) GetIncrementalUpdates(executionID string, since int64) ([]IncrementalUpdate, bool) {
	e.mutex.RLock()
	execution, exists := e.executions[executionID]
	if !exists {
		e.mutex.RUnlock()
		return nil, false
	}

	// 限制单次返回最多200条，避免大任务时持锁遍历2000条
	const maxPerPage = 200
	updates := make([]IncrementalUpdate, 0, maxPerPage)
	for _, upd := range execution.IncrementalUpdates {
		if since == 0 || upd.Timestamp > since {
			updates = append(updates, upd)
			if len(updates) >= maxPerPage {
				break
			}
		}
	}
	e.mutex.RUnlock()
	return updates, true
}

// parseToInt 尝试将任意类型转换为 int，便于解析节点配置中的数值
func parseToInt(v interface{}) int {
	switch val := v.(type) {
	case int:
		return val
	case int64:
		return int(val)
	case float64:
		return int(val)
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return int(i)
		}
	case string:
		val = strings.TrimSpace(val)
		if parsed, err := strconv.Atoi(val); err == nil {
			return parsed
		}
	}
	return 0
}

// isEmptyValue 判断配置值是否"空"（用于参数合并时避免空值覆盖）
func isEmptyValue(v interface{}) bool {
	if v == nil {
		return true
	}
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val) == ""
	case []interface{}:
		return len(val) == 0
	case []string:
		return len(val) == 0
	case []int:
		return len(val) == 0
	case map[string]interface{}:
		return len(val) == 0
	default:
		return false
	}
}

// ApplyExecutionControl applies a distributed command immediately when the execution
// happens to live in this process. The worker remains responsible for the stopped ACK.
func (e *AttackChainExecutor) ApplyExecutionControl(executionID string, mode taskqueue.ExecutionControlMode) bool {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	exec, exists := e.executions[executionID]
	if !exists {
		var dbExecution models.AttackExecution
		if id, err := strconv.ParseUint(executionID, 10, 32); err == nil {
			if err := e.db.First(&dbExecution, id).Error; err == nil {
				if exec, exists = e.executions[dbExecution.ExecUID]; !exists {
					return false
				}
			} else {
				return false
			}
		} else {
			if err := e.db.Where("exec_uid = ?", executionID).First(&dbExecution).Error; err == nil {
				if exec, exists = e.executions[dbExecution.ExecUID]; !exists {
					return false
				}
			} else {
				return false
			}
		}
	}

	if exec.Status == "completed" || exec.Status == "failed" || exec.Status == "stopped" {
		return false
	}
	if mode == taskqueue.ExecutionControlForce {
		exec.Status = "force_stopping"
	} else if exec.Status != "force_stopping" {
		exec.Status = "stopping"
	}
	if mode == taskqueue.ExecutionControlForce && exec.cancelFunc != nil {
		exec.cancelFunc()
		log.Printf("🛑 已对本地执行上下文应用强制停止: %s", executionID)
	}
	return true
}

// StopExecution remains as a compatibility force-stop entry point.
func (e *AttackChainExecutor) StopExecution(executionID string) error {
	if err := taskqueue.RequestExecutionControl(executionID, taskqueue.ExecutionControlForce); err != nil {
		return err
	}
	e.ApplyExecutionControl(executionID, taskqueue.ExecutionControlForce)
	return nil
}

// GetExecutionByDBID 通过数据库ID查找执行上下文（用于前端仅有数据库ID的场景）
func (e *AttackChainExecutor) GetExecutionByDBID(dbID uint) (*ExecutionContext, bool) {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	for _, exec := range e.executions {
		if exec.DBRecordID == dbID {
			return exec, true
		}
	}
	return nil, false
}

// GetExecutionByUID 从数据库按 exec_uid 查询执行记录（用于进程重启后仍可查询）
func (e *AttackChainExecutor) GetExecutionByUID(execUID string) (*models.AttackExecution, bool) {
	if execUID == "" {
		return nil, false
	}
	var execution models.AttackExecution
	if err := e.db.Where("exec_uid = ?", execUID).First(&execution).Error; err != nil {
		return nil, false
	}
	return &execution, true
}

// isIP 检查字符串是否为有效的IP地址
func isIP(str string) bool {
	return net.ParseIP(str) != nil
}

// isDomain 检查字符串是否为有效的域名
func isDomain(str string) bool {
	if len(str) == 0 || len(str) > 253 {
		return false
	}

	// 简单的域名正则表达式
	domainRegex := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$`)
	return domainRegex.MatchString(str) && !isIP(str)
}

// calculateDynamicTimeout 根据输入数据量和工具配置动态计算超时时间
func (e *AttackChainExecutor) calculateDynamicTimeout(toolName string, tool *models.Tool, params map[string]interface{}) time.Duration {
	// 基础超时时间（单个目标的超时）
	baseTimeout := time.Duration(tool.Timeout) * time.Second
	if baseTimeout == 0 {
		if tool.ExecutionType == "external_command" || tool.ExecutionType == "external" {
			baseTimeout = 300 * time.Second // 外部工具默认总体超时 5 分钟
		} else {
			baseTimeout = 60 * time.Second // 内部工具默认单目标 60 秒
		}
	}

	// 统计输入数据量
	targetCount := e.countInputTargets(params)
	if targetCount == 0 {
		targetCount = 1 // 至少1个目标
	}

	var totalTimeout time.Duration

	// 🔥 区分内部工具和外部工具的超时计算
	if tool.ExecutionType == "external_command" || tool.ExecutionType == "external" {
		// 外部工具：直接使用配置的超时时间（外部工具自己管理并发）
		totalTimeout = baseTimeout
		log.Printf("🔧 外部工具超时计算: 使用配置的总体超时 %d秒", int(totalTimeout.Seconds()))
	} else {
		// 内部工具：动态计算超时时间（考虑并发数）
		threads := getToolConcurrencyValue(tool)

		// 🎯 动态超时公式：
		// 总超时 = (单目标超时 × 目标数 / 并发数) + 缓冲时间
		// 缓冲时间 = 基础超时的20%，最少30秒

		batchTime := (baseTimeout * time.Duration(targetCount)) / time.Duration(threads)
		bufferTime := baseTimeout / 5 // 20%缓冲
		if bufferTime < 30*time.Second {
			bufferTime = 30 * time.Second
		}

		totalTimeout = batchTime + bufferTime
		log.Printf("🔧 内部工具超时计算: 目标数=%d, 并发=%d, 计算超时=%d秒",
			targetCount, threads, int(totalTimeout.Seconds()))
	}

	// 设置最小和最大超时限制
	minTimeout := 60 * time.Second
	maxTimeout := 2 * time.Hour // 最多2小时

	// 🔥 针对不同工具类型设置智能超时计算（根据数据量动态调整）
	switch toolName {
	case "子域名收集", "子域名发现":
		// 🔥 子域名收集：根据域名数量动态调整超时时间
		// 每个域名需要DNS查询、字典爆破等，平均每个域名需要30-60秒
		subdomainTimeout := time.Duration(targetCount) * 45 * time.Second
		if subdomainTimeout < 5*time.Minute {
			subdomainTimeout = 5 * time.Minute // 最少5分钟
		}
		if subdomainTimeout > 60*time.Minute {
			subdomainTimeout = 60 * time.Minute // 最多60分钟
		}
		totalTimeout = subdomainTimeout
		minTimeout = 5 * time.Minute
		log.Printf("🕐 子域名收集工具超时计算: 域名数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "域名解析":
		// 🔥 域名解析：根据域名数量动态调整超时时间
		// 每个域名平均需要2-3秒，加上缓冲时间
		domainTimeout := time.Duration(targetCount) * 3 * time.Second
		if domainTimeout < 5*time.Minute {
			domainTimeout = 5 * time.Minute // 最少5分钟
		}
		if domainTimeout > 30*time.Minute {
			domainTimeout = 30 * time.Minute // 最多30分钟
		}
		totalTimeout = domainTimeout
		minTimeout = 5 * time.Minute
		log.Printf("🕐 域名解析工具超时计算: 域名数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "端口扫描":
		// 🔥 端口扫描：根据IP数量和端口数量动态调整超时时间
		// 每个IP的端口扫描平均需要10-20秒（取决于端口数量）
		// 假设每个IP扫描100个端口，需要约15秒
		portScanTimeout := time.Duration(targetCount) * 15 * time.Second
		if portScanTimeout < 3*time.Minute {
			portScanTimeout = 3 * time.Minute // 最少3分钟
		}
		if portScanTimeout > 45*time.Minute {
			portScanTimeout = 45 * time.Minute // 最多45分钟
		}
		totalTimeout = portScanTimeout
		minTimeout = 3 * time.Minute
		log.Printf("🕐 端口扫描工具超时计算: IP数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "密码爆破", "弱口令爆破", "brute", "Brute Force":
		// 🔥 密码爆破：需要尝试完所有密码字典，时间不可预测
		// 由于无法在攻击链中获取实际字典大小，给予足够大的超时时间
		// 典型场景：2个目标 × 2个服务 × (6用户名 × 65密码) ≈ 1200次尝试
		// 每次尝试3秒，并发10，需要约6分钟，加上缓冲时间

		// 从参数中获取服务数量
		serviceCount := 1
		if services, ok := params["services"].([]interface{}); ok {
			serviceCount = len(services)
		} else if servicesStr, ok := params["services"].(string); ok {
			serviceCount = len(strings.Split(servicesStr, ","))
		}
		// 从端口扫描结果中获取服务数量
		if scanResults, ok := params["port_scan_result"].([]interface{}); ok {
			serviceMap := make(map[string]bool)
			for _, r := range scanResults {
				if result, ok := r.(map[string]interface{}); ok {
					if service, ok := result["service"].(string); ok && service != "" {
						serviceMap[strings.ToLower(service)] = true
					}
				}
			}
			if len(serviceMap) > serviceCount {
				serviceCount = len(serviceMap)
			}
		}
		if serviceCount == 0 {
			serviceCount = 2 // 默认假设2个服务
		}

		// 🔥 密码爆破超时计算：给予充足的时间
		// 基础超时：每个目标-服务组合给予5分钟（足够尝试大部分字典）
		bruteTimeout := time.Duration(targetCount*serviceCount) * 5 * time.Minute

		// 设置合理的范围
		if bruteTimeout < 10*time.Minute {
			bruteTimeout = 10 * time.Minute // 最少10分钟
		}
		if bruteTimeout > 2*time.Hour {
			bruteTimeout = 2 * time.Hour // 最多2小时
		}
		totalTimeout = bruteTimeout
		minTimeout = 10 * time.Minute
		log.Printf("🕐 密码爆破工具超时计算: 目标数=%d, 服务数=%d, 超时=%d分钟",
			targetCount, serviceCount, int(totalTimeout.Minutes()))
	case "URL测活", "URL存活检测":
		// 🔥 URL测活：根据URL数量动态调整超时时间
		// 每个URL的HTTP请求平均需要1-2秒（包括超时等待）
		urlAliveTimeout := time.Duration(targetCount) * 2 * time.Second
		if urlAliveTimeout < 2*time.Minute {
			urlAliveTimeout = 2 * time.Minute // 最少2分钟
		}
		if urlAliveTimeout > 30*time.Minute {
			urlAliveTimeout = 30 * time.Minute // 最多30分钟
		}
		totalTimeout = urlAliveTimeout
		minTimeout = 2 * time.Minute
		log.Printf("🕐 URL测活工具超时计算: URL数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "指纹识别":
		// 🔥 指纹识别：根据URL数量动态调整超时时间
		// 每个URL的指纹识别需要HTTP请求+规则匹配，平均需要3-5秒
		fingerprintTimeout := time.Duration(targetCount) * 4 * time.Second
		if fingerprintTimeout < 3*time.Minute {
			fingerprintTimeout = 3 * time.Minute // 最少3分钟
		}
		if fingerprintTimeout > 45*time.Minute {
			fingerprintTimeout = 45 * time.Minute // 最多45分钟
		}
		totalTimeout = fingerprintTimeout
		minTimeout = 3 * time.Minute
		log.Printf("🕐 指纹识别工具超时计算: URL数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "ICP备案查询", "增强ICP备案查询", "ICP":
		// 🔥 ICP备案查询：根据查询数量动态调整超时时间
		// 每个查询需要调用API，平均需要2-3秒
		icpTimeout := time.Duration(targetCount) * 3 * time.Second
		if icpTimeout < 2*time.Minute {
			icpTimeout = 2 * time.Minute // 最少2分钟
		}
		if icpTimeout > 20*time.Minute {
			icpTimeout = 20 * time.Minute // 最多20分钟
		}
		totalTimeout = icpTimeout
		minTimeout = 2 * time.Minute
		log.Printf("🕐 ICP备案查询工具超时计算: 查询数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "智能文件泄露扫描", "文件泄露扫描", "敏感文件扫描":
		// 🔥 文件泄露扫描：超长超时，扫描8000+路径需要很长时间
		minTimeout = 0                // 不设最小超时
		maxTimeout = 24 * time.Hour   // 最多24小时（实际上相当于无超时）
		totalTimeout = 12 * time.Hour // 默认12小时
		log.Printf("🕐 文件泄露扫描使用超长超时: %d小时", int(totalTimeout.Hours()))
	case "Nuclei漏洞引擎", "Nuclei", "POC扫描":
		// 🔥 Nuclei特殊处理：考虑OOB回调等待时间（默认60秒）
		// 每个目标需要扫描多个POC模板，平均每个目标需要30-60秒
		nucleiTimeout := time.Duration(targetCount) * 45 * time.Second
		if nucleiTimeout < 5*time.Minute {
			nucleiTimeout = 5 * time.Minute // 最少5分钟
		}
		if nucleiTimeout > 60*time.Minute {
			nucleiTimeout = 60 * time.Minute // 最多60分钟
		}
		// 攻击链等待时间 = 动态计算的totalTimeout + OOB等待时间(60秒)
		oobWaitTime := 60 * time.Second
		totalTimeout = nucleiTimeout + oobWaitTime
		log.Printf("🕐 Nuclei工具超时计算: 目标数=%d, 基础超时=%d分钟, OOB等待=%ds, 总超时=%d分钟",
			targetCount, int(nucleiTimeout.Minutes()), int(oobWaitTime.Seconds()), int(totalTimeout.Minutes()))
		minTimeout = 0 // 不再使用minTimeout限制，完全依赖动态计算
	case "智能目标处理器", "目标处理":
		// 🔥 智能目标处理器：根据输入数据量动态调整
		// 目标处理主要是文本解析和格式化，速度较快，每个目标约0.5秒
		targetProcessTimeout := time.Duration(targetCount) * 500 * time.Millisecond
		if targetProcessTimeout < 1*time.Minute {
			targetProcessTimeout = 1 * time.Minute // 最少1分钟
		}
		if targetProcessTimeout > 10*time.Minute {
			targetProcessTimeout = 10 * time.Minute // 最多10分钟
		}
		totalTimeout = targetProcessTimeout
		minTimeout = 1 * time.Minute
		log.Printf("🕐 智能目标处理器超时计算: 目标数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "URL资产构造器", "URL构造":
		// 🔥 URL资产构造器：根据输入数据量动态调整
		// URL构造主要是字符串拼接，速度很快，每个目标约0.1秒
		urlConstructTimeout := time.Duration(targetCount) * 100 * time.Millisecond
		if urlConstructTimeout < 30*time.Second {
			urlConstructTimeout = 30 * time.Second // 最少30秒
		}
		if urlConstructTimeout > 5*time.Minute {
			urlConstructTimeout = 5 * time.Minute // 最多5分钟
		}
		totalTimeout = urlConstructTimeout
		minTimeout = 30 * time.Second
		log.Printf("🕐 URL资产构造器超时计算: 目标数=%d, 超时=%d秒", targetCount, int(totalTimeout.Seconds()))
	case "子公司查询", "子公司":
		// 🔥 子公司查询：根据公司数量动态调整
		// 每个公司查询需要调用API，平均需要3-5秒
		subsidiaryTimeout := time.Duration(targetCount) * 4 * time.Second
		if subsidiaryTimeout < 2*time.Minute {
			subsidiaryTimeout = 2 * time.Minute // 最少2分钟
		}
		if subsidiaryTimeout > 30*time.Minute {
			subsidiaryTimeout = 30 * time.Minute // 最多30分钟
		}
		totalTimeout = subsidiaryTimeout
		minTimeout = 2 * time.Minute
		log.Printf("🕐 子公司查询工具超时计算: 公司数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	case "FOFA", "Hunter", "Quark", "Shodan", "ZoomEye", "搜索引擎":
		// 🔥 搜索引擎工具：根据查询数量动态调整
		// 每个查询需要调用API，平均需要2-3秒（包括API响应时间）
		searchEngineTimeout := time.Duration(targetCount) * 3 * time.Second
		if searchEngineTimeout < 1*time.Minute {
			searchEngineTimeout = 1 * time.Minute // 最少1分钟
		}
		if searchEngineTimeout > 15*time.Minute {
			searchEngineTimeout = 15 * time.Minute // 最多15分钟
		}
		totalTimeout = searchEngineTimeout
		minTimeout = 1 * time.Minute
		log.Printf("🕐 搜索引擎工具超时计算: 查询数=%d, 超时=%d分钟", targetCount, int(totalTimeout.Minutes()))
	}

	if minTimeout > 0 && totalTimeout < minTimeout {
		totalTimeout = minTimeout
	}
	if totalTimeout > maxTimeout {
		totalTimeout = maxTimeout
	}

	// 根据工具类型输出不同的日志
	if tool.ExecutionType == "external_command" || tool.ExecutionType == "external" {
		log.Printf("⏱️ 工具 %s 超时计算: 目标数=%d, 单目标超时=%ds → 总超时=%ds (外部工具)",
			toolName, targetCount, int(baseTimeout.Seconds()), int(totalTimeout.Seconds()))
	} else {
		threads := getToolConcurrencyValue(tool)
		log.Printf("⏱️ 工具 %s 超时计算: 目标数=%d, 并发=%d, 单目标超时=%ds → 总超时=%ds",
			toolName, targetCount, threads, int(baseTimeout.Seconds()), int(totalTimeout.Seconds()))
	}

	return totalTimeout
}

// countInputTargets 统计输入参数中的目标数量
func (e *AttackChainExecutor) countInputTargets(params map[string]interface{}) int {
	count := 0

	// 检查常见的输入字段
	for _, key := range []string{"input", "targets", "urls", "url", "domains", "domain", "ips", "target"} {
		if value, exists := params[key]; exists {
			// 字符串类型（可能是多行）
			if str, ok := value.(string); ok {
				lines := strings.Split(str, "\n")
				for _, line := range lines {
					if strings.TrimSpace(line) != "" {
						count++
					}
				}
			}
			// 数组类型
			if arr, ok := value.([]interface{}); ok {
				count += len(arr)
			}
			// 字符串数组
			if strArr, ok := value.([]string); ok {
				count += len(strArr)
			}
		}
	}

	if count == 0 {
		count = 1 // 默认至少1个目标
	}

	return count
}

// getHTTPClient 获取或创建 HTTP 客户端（带超时配置）。
// worker/backend 统一读取全局代理池策略；但 yokan-backend 等内部控制面地址
// 由统一 transport 自动绕过代理，避免把 Docker 内部域名交给外部代理。
func (e *AttackChainExecutor) getHTTPClient(timeout time.Duration) *http.Client {
	// 🔥 先尝试读取缓存
	e.httpClientPoolMutex.RLock()
	if client, exists := e.httpClientPool[timeout]; exists {
		e.httpClientPoolMutex.RUnlock()
		return client
	}
	e.httpClientPoolMutex.RUnlock()

	// 🔥 缓存未命中，创建新客户端
	e.httpClientPoolMutex.Lock()
	defer e.httpClientPoolMutex.Unlock()

	// 双重检查
	if client, exists := e.httpClientPool[timeout]; exists {
		return client
	}

	// 创建新的HTTP客户端
	baseTransport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   false,
	}
	managedTransport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	if err != nil {
		log.Printf("⚠️ [HTTP客户端池] 全局代理池配置不可用，控制面请求将失败而不是自动直连: %v", err)
		client := utils.NewFailingHTTPClient(timeout, fmt.Errorf("攻击链HTTP客户端代理配置无效: %w", err))
		e.httpClientPool[timeout] = client
		return client
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: managedTransport,
	}

	// 🔥 限制池大小，避免内存泄漏
	if len(e.httpClientPool) >= 20 {
		// 删除一个旧的客户端
		for k := range e.httpClientPool {
			delete(e.httpClientPool, k)
			break
		}
	}

	e.httpClientPool[timeout] = client
	log.Printf("🔧 [HTTP客户端池] 创建统一代理策略客户端，超时=%v，池大小=%d", timeout, len(e.httpClientPool))

	return client
}

// callToolViaAPI 通过标准API接口调用工具（与工具管理页面完全一致）
func (e *AttackChainExecutor) callToolViaAPI(ctx context.Context, toolName string, params map[string]interface{}, nodeTimeout, nodeThreads int) (map[string]interface{}, error) {
	log.Printf("🌐 通过API调用工具: %s", toolName)

	// 从数据库获取工具配置的超时时间
	var tool models.Tool
	if err := e.db.Where("name = ?", toolName).First(&tool).Error; err != nil {
		log.Printf("⚠️ 无法获取工具配置，使用默认超时: %v", err)
		tool.Timeout = 0                    // 交由 calculateDynamicTimeout 统一兜底
		tool.Concurrency = 0                // 让后续逻辑自行确定默认并发
		tool.ExecutionType = "internal_api" // 默认为内部工具
	}

	// 节点级别覆盖工具配置
	if nodeTimeout > 0 {
		tool.Timeout = nodeTimeout
	}
	if nodeThreads > 0 {
		tool.Concurrency = nodeThreads
	}

	// 🎯 智能计算超时时间：根据输入数据量和并发数动态调整
	timeout := e.calculateDynamicTimeout(toolName, &tool, params)

	// 根据工具类型输出不同的日志
	if tool.ExecutionType == "external_command" || tool.ExecutionType == "external" {
		log.Printf("🕐 工具 %s 动态计算超时: %d秒 (配置: %d秒, 类型: 外部工具)",
			toolName, int(timeout.Seconds()), tool.Timeout)
	} else {
		log.Printf("🕐 工具 %s 动态计算超时: %d秒 (配置: %d秒, 并发: %d)",
			toolName, int(timeout.Seconds()), tool.Timeout, getToolConcurrencyValue(&tool))
	}

	// 🔥 确保HTTP client超时不超过服务器超时（60分钟）
	// 服务器ReadTimeout和WriteTimeout都是60分钟，所以client超时应该略小于60分钟
	maxClientTimeout := 55 * time.Minute
	if timeout > maxClientTimeout {
		log.Printf("⚠️ 计算的超时时间 %d分钟超过服务器限制，调整为 %d分钟",
			int(timeout.Minutes()), int(maxClientTimeout.Minutes()))
		timeout = maxClientTimeout
	}

	// 🔥 使用复用的HTTP客户端，避免重复创建
	client := e.getHTTPClient(timeout)
	log.Printf("🌐 HTTP Client超时设置: %d分钟 (%d秒)", int(timeout.Minutes()), int(timeout.Seconds()))

	requestData := map[string]interface{}{
		"tool_name":  toolName,
		"parameters": params,
	}

	requestBody, err := json.Marshal(requestData)
	if err != nil {
		return nil, fmt.Errorf("请求数据序列化失败: %v", err)
	}

	// 调用标准工具执行API
	apiURL := resolveToolExecutionAPIURL()

	log.Printf("🌐 调用工具API: %s", apiURL)

	// 🔥 添加重试机制，提高稳定性
	maxRetries := 3
	retryDelay := 2 * time.Second
	var resp *http.Response
	var httpErr error

	for retry := 0; retry <= maxRetries; retry++ {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("工具 %s 请求已取消: %w", toolName, ctx.Err())
			default:
			}
		}

		if retry > 0 {
			log.Printf("🔄 [稳定性] 工具 %s API调用重试 %d/%d...", toolName, retry, maxRetries)
			if ctx != nil {
				select {
				case <-ctx.Done():
					return nil, fmt.Errorf("工具 %s 重试前已取消: %w", toolName, ctx.Err())
				case <-time.After(retryDelay):
				}
			} else {
				time.Sleep(retryDelay)
			}
			retryDelay *= 2 // 指数退避
		}

		// 🔥 每次重试都创建新的请求（避免Body被消耗）
		reqCtx := ctx
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		req, reqErr := http.NewRequestWithContext(reqCtx, "POST", apiURL, bytes.NewReader(requestBody))
		if reqErr != nil {
			return nil, fmt.Errorf("创建HTTP请求失败: %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")

		// 🔥 获取或生成内部服务JWT令牌
		internalToken := e.getInternalServiceToken()
		req.Header.Set("Authorization", "Bearer "+internalToken)

		resp, httpErr = client.Do(req)
		if httpErr == nil {
			break // 成功，退出重试循环
		}

		// 检查是否是网络错误（可重试）
		if netErr, ok := httpErr.(net.Error); ok && netErr.Timeout() {
			log.Printf("⚠️ [稳定性] 工具 %s 请求超时，将重试: %v", toolName, httpErr)
			continue
		}
		if strings.Contains(httpErr.Error(), "connection") || strings.Contains(httpErr.Error(), "refused") {
			log.Printf("⚠️ [稳定性] 工具 %s 连接错误，将重试: %v", toolName, httpErr)
			continue
		}

		// 不可重试的错误，直接返回
		if retry == maxRetries {
			return nil, fmt.Errorf("HTTP请求失败（已重试%d次）: %v", maxRetries, httpErr)
		}
	}

	if resp == nil {
		if httpErr != nil {
			return nil, fmt.Errorf("HTTP请求失败（已重试%d次）: %v", maxRetries, httpErr)
		}
		return nil, fmt.Errorf("HTTP请求失败: 无法获取响应")
	}
	defer resp.Body.Close()

	// 🔥 检查HTTP状态码
	if resp.StatusCode >= 500 {
		// 服务器错误，可以重试（但已经重试过了）
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("服务器错误 (%d): %s", resp.StatusCode, string(bodyBytes))
	}
	if resp.StatusCode == 429 {
		// 频率限制，建议稍后重试
		return nil, fmt.Errorf("请求频率过高 (429)，请稍后重试")
	}

	// 解析响应
	var result map[string]interface{}
	if decodeErr := json.NewDecoder(resp.Body).Decode(&result); decodeErr != nil {
		return nil, fmt.Errorf("响应解析失败: %v", decodeErr)
	}

	// 🔥 检查API返回的错误
	if success, exists := result["success"]; exists {
		if successBool, ok := success.(bool); ok && !successBool {
			errorMsg := "未知错误"
			if msg, exists := result["message"]; exists {
				errorMsg = fmt.Sprintf("%v", msg)
			} else if err, exists := result["error"]; exists {
				errorMsg = fmt.Sprintf("%v", err)
			}
			return nil, fmt.Errorf("工具执行失败: %s", errorMsg)
		}
	}

	if strings.Contains(toolName, "文件泄露") {
		log.Printf("🔍 [callToolViaAPI] 文件泄露工具API响应: success=%v", result["success"])
		if data, exists := result["data"]; exists {
			log.Printf("🔍 [callToolViaAPI] 文件泄露工具 data 字段类型: %T", data)
			if dataMap, ok := data.(map[string]interface{}); ok {
				log.Printf("🔍 [callToolViaAPI] 文件泄露工具 data 包含的键: %v", func() []string {
					keys := make([]string, 0, len(dataMap))
					for k := range dataMap {
						keys = append(keys, k)
					}
					return keys
				}())
				if files, exists := dataMap["files"]; exists {
					log.Printf("🔍 [callToolViaAPI] 文件泄露工具 files 字段类型: %T", files)
					if filesArray, ok := files.([]interface{}); ok {
						log.Printf("🔍 [callToolViaAPI] 文件泄露工具 files 数组长度: %d", len(filesArray))
						if len(filesArray) > 0 {
							log.Printf("🔍 [callToolViaAPI] 文件泄露工具 files[0] 类型: %T, 值: %+v", filesArray[0], filesArray[0])
						}
					} else {
						log.Printf("⚠️ [callToolViaAPI] 文件泄露工具 files 不是数组类型: %T", files)
					}
				} else {
					log.Printf("⚠️ [callToolViaAPI] 文件泄露工具 data 中没有 files 字段")
				}
			}
		}
	}

	log.Printf("✅ 工具 %s API调用成功", toolName)
	return result, nil
}

// convertAPIParamsToInputText 将API参数转换为工具管理页面输入框的纯文本格式
func (e *AttackChainExecutor) convertAPIParamsToInputText(toolName string, params map[string]interface{}) string {
	// 🔥 定义核心输入参数的键名列表（按优先级排序）
	coreInputKeys := []string{
		"targets", "target", "urls", "url", "domain", "domains",
		"input", "query", "query_value", "ips", "hosts",
	}

	// 🔥 定义需要排除的配置参数键名
	excludeKeys := map[string]bool{
		"timeout":              true,
		"concurrency":          true,
		"threads":              true,
		"max_workers":          true,
		"exclude_extensions":   true,
		"exclude_status_codes": true,
		"_session_id":          true,
		"scan_mode":            true,
		"mode":                 true,
		"ports":                true, // 端口配置不应该显示在输入数据中
		"customPorts":          true,
		"input_param_name":     true,
		"data_field_priority":  true,
		"data_type_filter":     true,
		"query_type":           true,
		"search_mode":          true,
	}

	// 🔥 辅助函数：验证是否为有效的完整URL或其他有效输入
	isValidInput := func(value string) bool {
		value = strings.TrimSpace(value)
		if value == "" {
			return false
		}

		// 🔥 过滤掉纯路径（以 / 开头但不是完整URL）
		if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "http://") && !strings.HasPrefix(value, "https://") {
			log.Printf("🔧 过滤掉路径: %s", value)
			return false
		}

		// 🔥 过滤掉看起来像配置值的内容（纯数字、单个单词等）
		// 如果是纯数字且长度较短，可能是配置参数
		if _, err := strconv.Atoi(value); err == nil && len(value) < 6 {
			log.Printf("🔧 过滤掉数字配置: %s", value)
			return false
		}

		// 🔥 过滤掉单个单词的配置值（如 "web", "404"）
		if !strings.Contains(value, ".") && !strings.Contains(value, ":") && !strings.Contains(value, "/") && len(value) < 10 {
			log.Printf("🔧 过滤掉单词配置: %s", value)
			return false
		}

		return true
	}

	// 🔥 辅助函数：过滤多行输入中的无效值
	filterValidInputs := func(input string) string {
		lines := strings.Split(input, "\n")
		var validLines []string
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if isValidInput(line) {
				validLines = append(validLines, line)
			}
		}
		return strings.Join(validLines, "\n")
	}

	// 🎯 优先按照工具类型提取核心输入参数
	if strings.Contains(toolName, "智能目标处理器") {
		if targets, exists := params["targets"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", targets))
		}
	} else if strings.Contains(toolName, "子域名") {
		if domain, exists := params["domain"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", domain))
		}
	} else if strings.Contains(toolName, "端口扫描") || strings.Contains(toolName, "Nmap") {
		if target, exists := params["target"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", target))
		}
	} else if strings.Contains(toolName, "指纹识别") {
		if url, exists := params["url"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", url))
		}
	} else if strings.Contains(toolName, "ICP") {
		if queryValue, exists := params["query_value"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", queryValue))
		}
	} else if strings.Contains(toolName, "URL资产构造器") || strings.Contains(toolName, "URL构造") {
		if input, exists := params["input"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", input))
		}
	} else if strings.Contains(toolName, "URL存活") || strings.Contains(toolName, "URL测活") {
		if urls, exists := params["urls"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", urls))
		}
	} else if strings.Contains(toolName, "文件泄露") {
		// 🔥 文件泄露工具：只提取urls参数并过滤
		if urls, exists := params["urls"]; exists {
			return filterValidInputs(fmt.Sprintf("%v", urls))
		}
	}

	// 🎯 通用逻辑：按优先级查找核心输入参数
	for _, key := range coreInputKeys {
		if value, exists := params[key]; exists {
			return filterValidInputs(fmt.Sprintf("%v", value))
		}
	}

	// 🔥 如果没有找到核心输入参数，只返回非配置参数的有效值
	var values []string
	for key, value := range params {
		// 跳过配置参数
		if excludeKeys[key] {
			continue
		}
		// 验证并添加有效值
		valueStr := fmt.Sprintf("%v", value)
		if isValidInput(valueStr) {
			values = append(values, valueStr)
		}
	}

	if len(values) == 0 {
		log.Printf("⚠️ 工具 %s 未找到任何有效的核心输入参数", toolName)
		return ""
	}

	return strings.Join(values, "\n")
}

// executeSequentialNodes 严格按照攻击链顺序执行节点，等待前一个完成后再执行下一个
func (e *AttackChainExecutor) executeSequentialNodes(execution *ExecutionContext, nodes []*ToolNodeExecution, inputData []interface{}) ([]interface{}, error) {
	log.Printf("🔍 [函数调用] executeSequentialNodes 被调用")
	log.Printf("🔄 开始严格顺序执行攻击链，节点数: %d", len(nodes))

	// 🎯 新设计：建立全局数据池，按工具输出类型分类存储
	globalDataPool := make(map[string][]interface{})

	// 初始化数据池 - 将用户输入数据按类型分类
	log.Printf("🎯 初始化全局数据池，用户输入数据: %d 条", len(inputData))
	for _, data := range inputData {
		if dataMap, ok := data.(map[string]interface{}); ok {
			// 处理结构化数据
			if dataType, exists := dataMap["type"].(string); exists {
				globalDataPool[dataType] = append(globalDataPool[dataType], data)
				log.Printf("📥 初始数据入池: 类型=%s, 数据=%v", dataType, dataMap["value"])
			}
		} else if dataStr, ok := data.(string); ok {
			// 处理原始字符串输入（智能目标处理器的输入）
			stringData := map[string]interface{}{
				"type":   "user_input",
				"value":  dataStr,
				"source": "user",
			}
			globalDataPool["user_input"] = append(globalDataPool["user_input"], stringData)
			log.Printf("📥 初始字符串数据入池: 类型=user_input, 数据=%s", dataStr)
		}
	}

	var executionOrder []*ToolNodeExecution
	nodeMap := make(map[string]*ToolNodeExecution)

	// 建立节点映射
	for i := range nodes {
		nodeMap[nodes[i].Name] = nodes[i]
	}

	// 🎯 使用拓扑排序确定执行顺序（基于Dependencies字段）
	executionOrder = e.topologicalSort(nodes)

	log.Printf("🎯 基于Dependencies字段的拓扑排序完成，执行顺序: %v", func() []string {
		var names []string
		for _, node := range executionOrder {
			names = append(names, node.Name)
		}
		return names
	}())

	// 🎯 按顺序执行每个工具，每个工具都能从全局数据池获取所需数据
	var allResults []interface{}

	for i, node := range executionOrder {
		log.Printf("🎯 [%d/%d] 开始执行工具: %s", i+1, len(executionOrder), node.Name)

		// 更新项目当前步骤
		if execution.ProjectID > 0 {
			currentStep := fmt.Sprintf("执行 %s 工具中...", node.Name)
			if err := e.db.Model(&assets.Project{}).Where("id = ?", execution.ProjectID).Update("current_step", currentStep).Error; err != nil {
				log.Printf("⚠️ 更新项目步骤失败: %v", err)
			}
		}

		// 🎯 关键改进：为每个工具从全局数据池中选择合适的输入数据
		inputForCurrentNode := e.selectDataForTool(node, globalDataPool)

		log.Printf("🔍 工具 %s 输入数据: %d 条 (全局数据池总量: %d 类型)",
			node.Name, len(inputForCurrentNode), len(globalDataPool))

		// 执行当前工具
		nodeResult, err := e.executeSingleNode(execution.ctx, execution, node, inputForCurrentNode)
		if err != nil {
			// 🔥 修改：工具失败时只记录错误，标记节点状态，继续执行后续工具
			log.Printf("⚠️ 工具 %s 执行失败（已跳过）: %v", node.Name, err)
			node.Status = "failed"
			node.Error = err.Error()
			// 发布节点失败的增量更新
			e.publishIncrementalUpdate(execution, "node_status", map[string]interface{}{
				"node_id": node.ID,
				"name":    node.Name,
				"status":  "failed",
				"error":   err.Error(),
			})
			continue // 跳过失败的工具，继续执行下一个
		}

		// 🎯 关键改进：将工具输出按类型分类存入全局数据池
		e.addResultsToGlobalPool(execution, node, nodeResult, globalDataPool)

		allResults = append(allResults, nodeResult...)

		log.Printf("✅ 工具 %s 执行完成，输出 %d 条数据", node.Name, len(nodeResult))
		log.Printf("🔄 [%d/%d] 工具 %s 执行完成，准备执行下一个工具", i+1, len(executionOrder), node.Name)

		// 更新执行状态
		execution.Progress = float64(i+1) / float64(len(executionOrder)) * 100
		execution.CurrentStep = i + 1

		log.Printf("🔄 [%d/%d] 工具 %s 执行完成，准备执行下一个工具", i+1, len(executionOrder), node.Name)
	}

	log.Printf("✅ 攻击链顺序执行完成，总输出: %d 条数据", len(allResults))
	return allResults, nil
}

// selectDataForTool 为指定工具从全局数据池中选择合适的输入数据
func (e *AttackChainExecutor) selectDataForTool(node *ToolNodeExecution, globalDataPool map[string][]interface{}) []interface{} {
	toolName := node.Name
	log.Printf("🔍 [函数调用] selectDataForTool 被调用 - 工具: %s", toolName)

	acceptedTypes := effectiveAcceptedTypesForTool(toolName, node.AcceptedTypes)
	if len(acceptedTypes) == 0 {
		acceptedTypes = []string{"*"}
	}

	log.Printf("🔍 数据池状态: 总类型=%d, 工具接受类型=%v", len(globalDataPool), acceptedTypes)

	// 🔥 检查是否是 Nuclei/POC 扫描工具（需要过滤无指纹的目标）
	isNucleiTool := strings.Contains(toolName, "Nuclei") || strings.Contains(toolName, "POC") || strings.Contains(toolName, "漏洞扫描")

	var selectedData []interface{}

	for poolType, dataList := range globalDataPool {
		for _, item := range dataList {
			include := false
			candidateType := strings.TrimSpace(strings.ToLower(poolType))

			if shouldAcceptType(acceptedTypes, candidateType) {
				include = true
			}

			if !include {
				switch v := item.(type) {
				case map[string]interface{}:
					itemType := ""
					if t, ok := v["type"].(string); ok {
						itemType = t
					} else {
						itemType = e.inferDataTypeFromContent(v)
					}
					if shouldAcceptType(acceptedTypes, itemType) {
						include = true
					}
				case string:
					if inferred := inferDataTypeFromValue(v); inferred != "" && shouldAcceptType(acceptedTypes, inferred) {
						include = true
					}
				default:
					if shouldAcceptType(acceptedTypes, "") {
						include = true
					}
				}
			}

			// 🔥 Nuclei/POC工具特殊过滤：只接受有识别到技术栈的指纹结果
			if include && isNucleiTool {
				if dataMap, ok := item.(map[string]interface{}); ok {
					// 检查是否是指纹结果类型
					itemType := ""
					if t, ok := dataMap["type"].(string); ok {
						itemType = t
					}
					if itemType == "fingerprint_result" || candidateType == "fingerprint_result" {
						// 检查是否有有效的指纹数据
						hasValidFingerprints := false

						// 检查 fingerprints 字段
						if fps, exists := dataMap["fingerprints"]; exists {
							switch fpsTyped := fps.(type) {
							case []interface{}:
								if len(fpsTyped) > 0 {
									hasValidFingerprints = true
								}
							case []string:
								if len(fpsTyped) > 0 {
									hasValidFingerprints = true
								}
							case string:
								// 可能是 JSON 字符串
								if fpsTyped != "" && fpsTyped != "[]" && fpsTyped != "null" {
									var parsed []interface{}
									if err := json.Unmarshal([]byte(fpsTyped), &parsed); err == nil && len(parsed) > 0 {
										hasValidFingerprints = true
									}
								}
							}
						}

						// 检查 status 字段是否为 "no_fingerprints"
						if status, exists := dataMap["status"].(string); exists && status == "no_fingerprints" {
							hasValidFingerprints = false
						}

						if !hasValidFingerprints {
							// 获取目标URL用于日志
							targetURL := ""
							if url, ok := dataMap["url"].(string); ok {
								targetURL = url
							} else if value, ok := dataMap["value"].(string); ok {
								targetURL = value
							}
							log.Printf("🚫 [Nuclei过滤] 跳过无指纹目标: %s", targetURL)
							include = false
						}
					}
				}
			}

			if include {
				selectedData = append(selectedData, item)
			}
		}
	}

	if len(selectedData) == 0 && (strings.Contains(toolName, "端口扫描") || strings.Contains(toolName, "Nmap")) {
		selectedData = e.expandDNSResultsForPortScan(globalDataPool)
		if len(selectedData) > 0 {
			log.Printf("🔁 [端口扫描] 从 DNS 解析结果派生 %d 个 IP 输入", len(selectedData))
		}
	}

	if len(selectedData) == 0 {
		log.Printf("⚠️ 工具 %s 未匹配到任何输入数据 (accepted_types=%v)", toolName, acceptedTypes)
	}

	return e.deduplicateData(toolName, selectedData)
}

func (e *AttackChainExecutor) expandDNSResultsForPortScan(globalDataPool map[string][]interface{}) []interface{} {
	dnsItems := globalDataPool["dns_result"]
	if len(dnsItems) == 0 {
		dnsItems = globalDataPool["domain_resolution_result"]
	}
	if len(dnsItems) == 0 {
		return nil
	}
	var expanded []interface{}
	for _, item := range dnsItems {
		for _, ip := range collectIPsFromDNSItem(item) {
			expanded = append(expanded, buildTypedTargetItem("ip", ip))
		}
	}
	return expanded
}

// deduplicateData 对数据进行去重，避免重复数据
func (e *AttackChainExecutor) deduplicateData(toolName string, data []interface{}) []interface{} {
	uniqueData := make([]interface{}, 0, len(data))
	seen := make(map[string]bool)

	for _, item := range data {
		if dataMap, ok := item.(map[string]interface{}); ok {
			dedupKey := ""
			if valueStr, exists := dataMap["value"].(string); exists && strings.TrimSpace(valueStr) != "" {
				dedupKey = fmt.Sprintf("value:%s", strings.TrimSpace(valueStr))
			} else if urlStr, exists := dataMap["url"].(string); exists && strings.TrimSpace(urlStr) != "" {
				dedupKey = fmt.Sprintf("url:%s", strings.TrimSpace(urlStr))
			} else if fullURL, exists := dataMap["full_url"].(string); exists && strings.TrimSpace(fullURL) != "" {
				dedupKey = fmt.Sprintf("full_url:%s", strings.TrimSpace(fullURL))
			} else if target, exists := dataMap["target"].(string); exists && strings.TrimSpace(target) != "" {
				dedupKey = fmt.Sprintf("target:%s", strings.TrimSpace(target))
			} else if path, exists := dataMap["file_path"].(string); exists && strings.TrimSpace(path) != "" {
				dedupKey = fmt.Sprintf("file_path:%s", strings.TrimSpace(path))
			}

			if dedupKey != "" {
				if seen[dedupKey] {
					log.Printf("🔧 去重: 跳过重复数据 %s", dedupKey)
					continue
				}
				seen[dedupKey] = true
			}

			uniqueData = append(uniqueData, item)
		} else {
			// 非map类型数据直接添加
			uniqueData = append(uniqueData, item)
		}
	}

	if len(uniqueData) != len(data) {
		log.Printf("🔧 去重完成: %s 从 %d 条数据去重到 %d 条", toolName, len(data), len(uniqueData))
	}

	log.Printf("✅ 工具 %s 数据选择完成: 总共选择 %d 条数据", toolName, len(uniqueData))
	return uniqueData
}

func parseDataTypeString(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	var parsed []string
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			parsed = strings.Split(raw, ",")
		}
	} else {
		parsed = strings.Split(raw, ",")
	}

	return parsed
}

func normalizeTypeList(types []string) []string {
	normalized := make([]string, 0, len(types))
	for _, t := range types {
		val := strings.ToLower(strings.TrimSpace(t))
		if val != "" {
			normalized = append(normalized, val)
		}
	}
	return normalized
}

func isDomainResolutionToolName(toolName string) bool {
	normalized := strings.ToLower(strings.TrimSpace(toolName))
	if strings.Contains(normalized, "子域名") || strings.Contains(normalized, "subdomain") {
		return false
	}
	return strings.Contains(normalized, "域名解析") || strings.Contains(normalized, "dns解析") || strings.Contains(normalized, "dns resolve")
}

func isURLConstructorToolName(toolName string) bool {
	return strings.Contains(toolName, "URL资产构造器") || strings.Contains(toolName, "URL构造")
}

func portScanItemCanProduceURL(item map[string]interface{}) bool {
	port := intFromAny(item["port"])
	if port == 0 {
		port = portFromHostPortString(valueFromAny(item["value"]))
	}
	if port == 0 {
		port = portFromHostPortString(valueFromAny(item["target"]))
	}
	if isLikelyWebPort(port) {
		return true
	}

	service := strings.ToLower(strings.TrimSpace(valueFromAny(item["service"])))
	if service == "" || service == "unknown" {
		return false
	}
	webMarkers := []string{
		"http", "https", "web", "kibana", "solr", "elastic", "jenkins", "weblogic",
		"tomcat", "jboss", "active", "rabbitmq-management", "consul", "prometheus",
		"grafana", "dashboard", "console",
	}
	for _, marker := range webMarkers {
		if strings.Contains(service, marker) {
			return true
		}
	}
	return false
}

func intFromAny(raw interface{}) int {
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case float32:
		return int(v)
	case json.Number:
		i, _ := strconv.Atoi(v.String())
		return i
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(v))
		return i
	default:
		return 0
	}
}

func portFromHostPortString(value string) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		if parsed, err := url.Parse(value); err == nil {
			if p := parsed.Port(); p != "" {
				if port, err := strconv.Atoi(p); err == nil {
					return port
				}
			}
			if parsed.Scheme == "https" {
				return 443
			}
			if parsed.Scheme == "http" {
				return 80
			}
		}
	}
	if strings.Count(value, ":") != 1 {
		return 0
	}
	idx := strings.LastIndex(value, ":")
	if idx <= 0 || idx >= len(value)-1 {
		return 0
	}
	port, _ := strconv.Atoi(strings.TrimSpace(value[idx+1:]))
	return port
}

func isLikelyWebPort(port int) bool {
	switch port {
	case 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90,
		443, 444, 800, 801, 808, 880, 888, 2080, 2375, 2376, 2379,
		3000, 3128, 4443, 4848, 5000, 5001, 5601, 5984, 5985, 5986,
		6443, 7001, 7002, 7443, 7474, 8000, 8001, 8002, 8003, 8008,
		8010, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088,
		8089, 8090, 8161, 8181, 8443, 8444, 8500, 8800, 8843, 8880,
		8888, 8983, 9000, 9001, 9002, 9003, 9080, 9090, 9200, 9443,
		9444, 10000, 10250, 10255, 10443, 12443, 15671, 15672, 15692,
		50070, 50075:
		return true
	default:
		return false
	}
}

func effectiveAcceptedTypesForTool(toolName string, acceptedTypes []string) []string {
	effective := normalizeTypeList(acceptedTypes)
	if len(effective) == 0 {
		effective = []string{"*"}
	}

	if !isDomainResolutionToolName(toolName) || containsWildcard(effective) {
		return effective
	}

	if !containsType(effective, "subdomain_result") {
		effective = append(effective, "subdomain_result")
	}
	if !containsType(effective, "domain") {
		effective = append(effective, "domain")
	}

	return effective
}

func shouldAcceptType(acceptedTypes []string, candidate string) bool {
	if len(acceptedTypes) == 0 {
		return true
	}

	candidate = strings.ToLower(strings.TrimSpace(candidate))
	for _, t := range acceptedTypes {
		if t == "*" || t == "any" {
			return true
		}
		if candidate != "" && t == candidate {
			return true
		}
	}

	return candidate == "" && containsWildcard(acceptedTypes)
}

func containsWildcard(types []string) bool {
	for _, t := range types {
		if t == "*" || t == "any" {
			return true
		}
	}
	return false
}

// containsType 检查类型列表中是否包含指定类型
func containsType(types []string, targetType string) bool {
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	for _, t := range types {
		if strings.ToLower(strings.TrimSpace(t)) == targetType {
			return true
		}
	}
	return false
}

func cloneMap(data map[string]interface{}) map[string]interface{} {
	cloned := make(map[string]interface{}, len(data))
	for k, v := range data {
		cloned[k] = v
	}
	return cloned
}

func valueFromAny(raw interface{}) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case fmt.Stringer:
		return strings.TrimSpace(v.String())
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

func buildStructuredResultValue(payload map[string]interface{}) string {
	candidates := []string{
		valueFromAny(payload["full_url"]),
		valueFromAny(payload["url"]),
		valueFromAny(payload["value"]),
		valueFromAny(payload["domain"]),
		valueFromAny(payload["subdomain"]),
		valueFromAny(payload["target"]),
		valueFromAny(payload["host"]),
	}

	ip := valueFromAny(payload["ip"])
	port := valueFromAny(payload["port"])
	if ip != "" && port != "" {
		candidates = append(candidates, fmt.Sprintf("%s:%s", ip, port))
	}
	if ip != "" {
		candidates = append(candidates, ip)
	}

	for _, item := range candidates {
		if item != "" {
			return item
		}
	}

	return ""
}

func buildStructuredResultKey(dataType string, payload map[string]interface{}) string {
	value := buildStructuredResultValue(payload)
	if value == "" {
		value = valueFromAny(payload["file_path"])
	}
	if value == "" {
		value = valueFromAny(payload["source"])
	}
	return fmt.Sprintf("%s|%s", dataType, value)
}

func buildStructuredResultHash(nodeID, dataType string, payloadJSON []byte) string {
	sum := sha1.Sum([]byte(nodeID + "|" + dataType + "|" + string(payloadJSON)))
	return fmt.Sprintf("%x", sum)
}

func getToolConcurrencyValue(tool *models.Tool) int {
	if tool == nil {
		return 10
	}

	if tool.Concurrency > 0 {
		return tool.Concurrency
	}

	if tool.Threads > 0 {
		return tool.Threads
	}

	return 10
}

func inferDataTypeFromValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}

	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return "url"
	}

	if isIP(value) {
		return "ip"
	}

	if isDomain(value) {
		return "domain"
	}

	return ""
}

// addResultsToGlobalPool 将工具输出结果按类型分类添加到全局数据池
func (e *AttackChainExecutor) addResultsToGlobalPool(execution *ExecutionContext, node *ToolNodeExecution, results []interface{}, globalDataPool map[string][]interface{}) {
	toolName := node.Name
	log.Printf("🔍 工具 %s 输出结果数量: %d", toolName, len(results))
	if strings.Contains(toolName, "文件泄露") {
		log.Printf("🔍 [文件泄露工具] 准备添加到数据池，结果数量: %d", len(results))
		for i, result := range results {
			if i < 3 {
				log.Printf("🔍 [文件泄露工具] 结果[%d]: %+v", i, result)
			}
		}
	}

	outputTypes := node.OutputTypes
	log.Printf("🔍 工具 %s 的输出类型配置: %v", toolName, outputTypes)

	// 🎯 智能目标处理器特殊处理：它的数据已经分类好了，每条数据有自己的type字段
	isSmartTargetProcessor := strings.Contains(toolName, "智能目标处理器")
	// 🎯 端口扫描特殊处理：数据已经在executeRealToolAPI中设置了type字段
	isPortScan := strings.Contains(toolName, "端口扫描")

	for i, result := range results {
		dataMap, ok := result.(map[string]interface{})
		if !ok {
			log.Printf("⚠️ 工具 %s 输出的数据项不是map格式: %v", toolName, result)
			continue
		}

		var targetTypes []string

		if isSmartTargetProcessor {
			// 智能目标处理器：使用数据中已有的type字段（数据已经分类好了）
			if existingType, exists := dataMap["type"].(string); exists && strings.TrimSpace(existingType) != "" {
				dataType := strings.ToLower(strings.TrimSpace(existingType))
				targetTypes = []string{dataType}
				log.Printf("🎯 [智能目标处理器] 使用数据内部分类: %s", dataType)
			} else {
				log.Printf("⚠️ [智能目标处理器] 数据缺少type字段，跳过: %+v", dataMap)
				continue
			}
		} else if isPortScan {
			// 🎯 端口扫描特殊处理
			// 🔥 检查服务类型，决定写入哪个数据池
			service := ""
			if s, exists := dataMap["service"].(string); exists {
				service = strings.ToLower(s)
			}

			// HTTP/HTTPS 等 Web 服务只写入 port_scan_result（Web指纹由专门的指纹识别工具处理）
			isWebService := service == "http" || service == "https" ||
				service == "http-proxy" || service == "http-alt" ||
				service == "https-alt" || service == "unknown" || service == ""

			if isWebService {
				// Web 服务只写入 port_scan_result
				targetTypes = []string{"port_scan_result"}
				log.Printf("🎯 [端口扫描] Web服务(%s)只写入: port_scan_result", service)
			} else {
				// 🔥 非 Web 服务：端口结果写入 port_scan_result，指纹写入 fingerprint_result
				targetTypes = []string{"port_scan_result", "fingerprint_result"}
				log.Printf("🎯 [端口扫描] 非Web服务(%s)写入: port_scan_result + fingerprint_result", service)
			}
		} else if strings.Contains(toolName, "域名解析") || strings.Contains(toolName, "DNS解析") {
			// 域名解析结果同时写入 dns_result 和 ip，确保端口扫描这类只接受 ip 的工具能消费
			targetTypes = append([]string{}, outputTypes...)
			if len(targetTypes) == 0 {
				targetTypes = []string{"dns_result"}
			}
			if !containsType(targetTypes, "dns_result") {
				targetTypes = append(targetTypes, "dns_result")
			}
			if (valueFromAny(dataMap["ip"]) != "" || valueFromAny(dataMap["main_ip"]) != "") &&
				!containsType(targetTypes, "ip") {
				targetTypes = append(targetTypes, "ip")
			}
		} else {
			// 其他工具：使用工具配置的输出类型数组
			targetTypes = outputTypes
		}

		for _, outType := range targetTypes {
			cloned := cloneMap(dataMap)
			cloned["type"] = outType
			cloned["node_id"] = node.ID
			cloned["node_name"] = node.Name
			// 🔥 确保端口扫描结果有正确的value字段格式
			if isPortScan {
				if _, hasValue := cloned["value"]; !hasValue {
					if ip, hasIP := cloned["ip"].(string); hasIP {
						if port, hasPort := cloned["port"]; hasPort {
							cloned["value"] = fmt.Sprintf("%s:%v", ip, port)
						}
					}
				}
				// 添加来源标记
				cloned["source"] = toolName
			}

			if value, exists := cloned["value"]; exists {
				log.Printf("🔧 数据验证 - 工具: %s, 索引: %d, 类型: %s, 值: %v", toolName, i, outType, value)
			}

			globalDataPool[outType] = append(globalDataPool[outType], cloned)
			// 🔥 内存保护：每种数据类型最多保留 50000 条，降低大任务时的结果抖动
			if len(globalDataPool[outType]) > 50000 {
				log.Printf("⚠️ [内存保护] 数据池类型 %s 超过50000条，截断旧数据", outType)
				globalDataPool[outType] = globalDataPool[outType][len(globalDataPool[outType])-50000:]
			}

			if execution != nil {
				e.persistStructuredResult(execution, node, outType, cloned)
				taskqueue.AppendPartialResult(execution.ID, map[string]interface{}{
					"data_type": outType,
					"payload":   cloned,
					"timestamp": time.Now().UnixMilli(),
				})
			}

			if strings.Contains(toolName, "文件泄露") || outType == "file_leak_result" {
				log.Printf("📤 [文件泄露工具] 数据入池: 工具=%s, 类型=%s, 数据=%+v", toolName, outType, cloned)
			} else if isPortScan {
				log.Printf("📤 [端口扫描] 数据入池: 类型=%s, 值=%v", outType, cloned["value"])
			} else {
				log.Printf("📤 数据入池: 工具=%s, 类型=%s, 数据=%v", toolName, outType, cloned)
			}

			if execution != nil {
				e.publishIncrementalUpdate(execution, outType, cloned)
			}
		}
	}

	log.Printf("🎯 数据池更新完成 - 当前状态:")
	for dataType, dataList := range globalDataPool {
		if dataType == "file_leak_result" {
			log.Printf("   🔍 [文件泄露] 类型=%s: %d条数据", dataType, len(dataList))
		} else if dataType == "port_scan_result" || dataType == "fingerprint_result" {
			log.Printf("   🔍 [端口/指纹] 类型=%s: %d条数据", dataType, len(dataList))
		} else {
			log.Printf("   类型=%s: %d条数据", dataType, len(dataList))
		}
	}
}

func (e *AttackChainExecutor) persistStructuredResult(execution *ExecutionContext, node *ToolNodeExecution, dataType string, payload map[string]interface{}) {
	if execution == nil || node == nil || execution.DBRecordID == 0 || e.db == nil {
		return
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		log.Printf("⚠️ [结构化结果] 序列化失败，跳过: %v", err)
		return
	}

	row := models.AttackChainResult{
		ExecutionDBID: execution.DBRecordID,
		ExecutionUID:  execution.ID,
		ProjectID:     execution.ProjectID,
		ChainID:       execution.ChainID,
		NodeID:        node.ID,
		ToolName:      node.Name,
		DataType:      dataType,
		ParentID:      valueFromAny(payload["parent_id"]),
		SourceID:      valueFromAny(payload["source_id"]),
		ResultKey:     buildStructuredResultKey(dataType, payload),
		ResultHash:    buildStructuredResultHash(node.ID, dataType, payloadJSON),
		ResultValue:   buildStructuredResultValue(payload),
		Payload:       string(payloadJSON),
	}

	select {
	case e.structuredResultQueue <- row:
	default:
		log.Printf("⚠️ [结构化结果] 队列已满，降级为同步写入: exec=%s type=%s", execution.ID, dataType)
		if err := e.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			log.Printf("❌ [结构化结果] 同步写入失败: %v", err)
		}
	}
}

// 🔥 AC-P1-4: publishIncrementalUpdate 发布增量更新（带批处理优化）
func (e *AttackChainExecutor) publishIncrementalUpdate(execution *ExecutionContext, dataType string, payload interface{}) {
	if execution == nil {
		return
	}

	update := IncrementalUpdate{
		ExecutionID: execution.ID,
		ProjectID:   execution.ProjectID,
		DataType:    dataType,
		Payload:     payload,
		Timestamp:   time.Now().UnixMilli(),
	}

	e.mutex.Lock()
	execution.IncrementalUpdates = append(execution.IncrementalUpdates, update)
	if len(execution.IncrementalUpdates) > 2000 {
		execution.IncrementalUpdates = execution.IncrementalUpdates[len(execution.IncrementalUpdates)-2000:]
	}
	execution.lastUpdate = time.Now()
	e.mutex.Unlock()

	appendAttackChainRuntimeEvent(execution, dataType, payload)

	// 🔥 发布到 Redis Pub/Sub（跨进程 SSE 推送）
	if updateJSON, err := json.Marshal(update); err == nil {
		if pubErr := taskqueue.PublishSSEUpdate(execution.ID, updateJSON); pubErr != nil {
			// Redis 不可用时降级为纯内存模式（Worker 和 HTTP 同进程时仍可用）
			log.Printf("⚠️ [SSE] Redis Pub/Sub 发布失败: %v，降级为内存模式", pubErr)
		}
	}

	// 🔥 AC-P1-4: 判断是否为关键更新（需要立即发送）
	isCriticalUpdate := dataType == "execution_complete" ||
		dataType == "execution_failed" ||
		dataType == "execution_stopped" ||
		dataType == "error"

	if isCriticalUpdate {
		// 关键更新：立即发送到订阅者
		log.Printf("📦 [SSE批处理] 关键更新立即发送: type=%s, execID=%s", dataType, execution.ID)
		subscriberCopies := e.snapshotSubscribers(execution.ID)
		delivered := make([]chan IncrementalUpdate, 0, len(subscriberCopies))
		for _, ch := range subscriberCopies {
			select {
			case ch <- update:
				delivered = append(delivered, ch)
			default:
			}
		}
		e.markSubscriberActivities(execution.ID, delivered)
	} else {
		// 普通更新：加入批处理缓冲区
		e.updateBatchMutex.Lock()
		if e.updateBatchBuffer[execution.ID] == nil {
			e.updateBatchBuffer[execution.ID] = make([]IncrementalUpdate, 0, 50)
		}
		e.updateBatchBuffer[execution.ID] = append(e.updateBatchBuffer[execution.ID], update)
		bufferSize := len(e.updateBatchBuffer[execution.ID])
		// 🔥 防止缓冲区无限增长：超过 500 条时丢弃最旧的
		if bufferSize > 500 {
			e.updateBatchBuffer[execution.ID] = e.updateBatchBuffer[execution.ID][bufferSize-500:]
			bufferSize = 500
		}
		e.updateBatchMutex.Unlock()

		// 🔥 如果缓冲区达到阈值（50条），立即刷新
		if bufferSize >= 50 {
			log.Printf("📦 [SSE批处理] 缓冲区达到阈值(%d)，触发立即刷新", bufferSize)
			e.flushBatchUpdates()
		}
	}

	// 同时发送到全局channel（用于日志记录）
	select {
	case e.incrementalUpdateChan <- update:
	default:
	}
}

func appendAttackChainRuntimeEvent(execution *ExecutionContext, dataType string, payload interface{}) {
	if execution == nil || execution.ID == "" {
		return
	}
	payloadMap, _ := payload.(map[string]interface{})
	stage := "project"
	level := "info"
	message := ""
	nodeName := stringFromMap(payloadMap, "name")
	if nodeName == "" {
		nodeName = stringFromMap(payloadMap, "node_id")
	}

	switch dataType {
	case "execution_status":
		progress := payloadMap["progress"]
		status := stringFromMap(payloadMap, "status")
		currentStep := stringFromMap(payloadMap, "current_step_label")
		if currentStep == "" {
			currentStep = stringFromMap(payloadMap, "current_step")
		}
		message = fmt.Sprintf("项目执行状态：%s，进度 %v%%", status, progress)
		if currentStep != "" {
			message = fmt.Sprintf("%s（%s）", message, currentStep)
		}
	case "execution_complete":
		message = "项目攻击链执行完成"
	case "execution_failed", "error":
		level = "error"
		message = firstNonEmptyString(
			stringFromMap(payloadMap, "error"),
			stringFromMap(payloadMap, "message"),
			"项目攻击链执行失败",
		)
	case "execution_stopped":
		level = "warn"
		message = "项目攻击链执行已停止"
	case "node_status":
		stage = "tool"
		status := stringFromMap(payloadMap, "status")
		if status == "failed" {
			level = "error"
		}
		progress := payloadMap["progress"]
		message = fmt.Sprintf("工具 %s 状态：%s，进度 %v%%", firstNonEmptyString(nodeName, "未知工具"), status, progress)
		if errText := stringFromMap(payloadMap, "error"); errText != "" {
			message = fmt.Sprintf("%s，错误：%s", message, errText)
		}
	case "node_result":
		stage = "tool"
		if success, ok := payloadMap["success"].(bool); ok && !success {
			level = "error"
		}
		if errText := stringFromMap(payloadMap, "error"); errText != "" {
			message = fmt.Sprintf("工具 %s 输出失败：%s", firstNonEmptyString(nodeName, "未知工具"), errText)
		} else {
			message = fmt.Sprintf("工具 %s 输出已写入", firstNonEmptyString(nodeName, "未知工具"))
		}
	case "node_partial_result":
		stage = "tool"
		message = fmt.Sprintf("工具 %s 产生增量结果", firstNonEmptyString(nodeName, "未知工具"))
	default:
		return
	}
	if strings.TrimSpace(message) == "" {
		return
	}

	data := map[string]interface{}{
		"data_type":  dataType,
		"project_id": execution.ProjectID,
	}
	if nodeName != "" {
		data["tool"] = nodeName
	}
	if payloadMap != nil {
		if target := firstNonEmptyString(
			stringFromMap(payloadMap, "target"),
			stringFromMap(payloadMap, "domain"),
			stringFromMap(payloadMap, "url"),
			stringFromMap(payloadMap, "value"),
		); target != "" {
			data["target"] = target
		}
	}
	taskqueue.AppendTaskEvent(execution.ID, "log", level, stage, message, data)
}

func stringFromMap(values map[string]interface{}, key string) string {
	if values == nil {
		return ""
	}
	raw, ok := values[key]
	if !ok || raw == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("%v", raw))
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// 🔥 数据库连接健康检查
func (e *AttackChainExecutor) checkDBConnection() error {
	e.dbMutex.Lock()
	defer e.dbMutex.Unlock()

	if e.db == nil {
		return fmt.Errorf("数据库连接为nil")
	}

	// 使用简单的查询检查连接
	sqlDB, err := e.db.DB()
	if err != nil {
		return fmt.Errorf("获取数据库连接失败: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := sqlDB.PingContext(ctx); err != nil {
		return fmt.Errorf("数据库连接不可用: %v", err)
	}

	return nil
}

// 🔥 安全的数据库操作（带重试和连接检查）
func (e *AttackChainExecutor) safeDBOperation(operation func() error, operationName string) error {
	maxRetries := 3
	retryDelay := 1 * time.Second

	for retry := 0; retry <= maxRetries; retry++ {
		if retry > 0 {
			log.Printf("🔄 [稳定性] %s 重试 %d/%d...", operationName, retry, maxRetries)
			time.Sleep(retryDelay)
			retryDelay *= 2
		}

		// 检查数据库连接
		if err := e.checkDBConnection(); err != nil {
			log.Printf("⚠️ [稳定性] 数据库连接检查失败: %v", err)
			if retry < maxRetries {
				continue
			}
			return fmt.Errorf("数据库连接不可用: %v", err)
		}

		// 执行操作
		if err := operation(); err != nil {
			// 检查是否是连接错误
			errStr := err.Error()
			if strings.Contains(errStr, "connection") || strings.Contains(errStr, "wsarecv") ||
				strings.Contains(errStr, "closed") || strings.Contains(errStr, "EOF") {
				log.Printf("⚠️ [稳定性] %s 连接错误，将重试: %v", operationName, err)
				if retry < maxRetries {
					continue
				}
			}
			return err
		}

		// 成功
		return nil
	}

	return fmt.Errorf("%s 失败（已重试%d次）", operationName, maxRetries)
}

// persistDataPool 将最新的数据池写入执行上下文与数据库，用于结算页实时展示
// force=true 时跳过防抖，用于最终保存
func (e *AttackChainExecutor) persistDataPool(execution *ExecutionContext, globalDataPool map[string][]interface{}, force ...bool) {
	if execution == nil {
		return
	}

	isForce := len(force) > 0 && force[0]

	// 🔥 AC-P1-3: 数据池持久化防抖 - 限制数据库写入频率
	if !isForce {
		e.lastPersistMutex.RLock()
		lastTime, exists := e.lastPersistTime[execution.ID]
		e.lastPersistMutex.RUnlock()

		if exists && time.Since(lastTime) < 10*time.Second {
			log.Printf("🔧 [防抖] 跳过数据池持久化（距离上次仅 %.1f 秒），ExecutionID=%s",
				time.Since(lastTime).Seconds(), execution.ID)
			return
		}
	}

	// 更新最后持久化时间
	e.lastPersistMutex.Lock()
	e.lastPersistTime[execution.ID] = time.Now()
	e.lastPersistMutex.Unlock()

	if execution.Results == nil {
		execution.Results = make(map[string]interface{})
	}

	displayPool := buildDisplayDataPool(globalDataPool)
	execution.Results["data_pool"] = displayPool

	// 🔍 添加调试日志：检查文件泄露结果数量
	if fileLeakResults, exists := globalDataPool["file_leak_result"]; exists {
		log.Printf("🔍 [persistDataPool] 准备保存文件泄露结果: %d 条", len(fileLeakResults))
		if len(fileLeakResults) > 0 {
			log.Printf("🔍 [persistDataPool] 文件泄露结果示例: %+v", fileLeakResults[0])
		}
	} else {
		log.Printf("⚠️ [persistDataPool] 数据池中没有 file_leak_result 类型的数据")
	}

	if execution.DBRecordID == 0 {
		log.Printf("⚠️ [persistDataPool] ExecutionID=%s 的 DBRecordID 为 0，跳过数据库保存", execution.ID)
		return
	}

	resultsJSON, err := json.Marshal(execution.Results)
	if err != nil {
		log.Printf("❌ 序列化执行结果失败 (ExecutionID=%s): %v", execution.ID, err)
		return
	}

	task := persistTask{
		dbRecordID:  execution.DBRecordID,
		executionID: execution.ID,
		resultsJSON: string(resultsJSON),
	}

	// 非阻塞投递：队列满时降级为同步写，保证数据不丢
	select {
	case e.persistQueue <- task:
		log.Printf("📬 [persistDataPool] 已投递异步写入任务 (ExecutionID=%s, DBRecordID=%d)", execution.ID, execution.DBRecordID)
	default:
		// 队列满，同步写（兜底，不丢数据）
		log.Printf("⚠️ [persistDataPool] 队列已满，降级为同步写 (ExecutionID=%s)", execution.ID)
		err = e.db.Model(&models.AttackExecution{}).
			Where("id = ?", execution.DBRecordID).
			Update("results", task.resultsJSON).Error
		if err != nil {
			log.Printf("❌ [persistDataPool] 同步写DB失败 (ID=%d): %v", execution.DBRecordID, err)
		} else {
			log.Printf("✅ [persistDataPool] 同步写DB成功 (ExecutionID=%s)", execution.ID)
		}
	}
}

func buildDisplayDataPool(globalDataPool map[string][]interface{}) map[string][]interface{} {
	displayPool := make(map[string][]interface{}, len(globalDataPool))
	for key, values := range globalDataPool {
		if len(values) > persistedDisplayDataPoolLimit {
			trimmed := make([]interface{}, persistedDisplayDataPoolLimit)
			copy(trimmed, values[len(values)-persistedDisplayDataPoolLimit:])
			displayPool[key] = trimmed
			continue
		}

		copied := make([]interface{}, len(values))
		copy(copied, values)
		displayPool[key] = copied
	}

	return displayPool
}

// isPortScanResult 智能识别端口扫描结果格式
func (e *AttackChainExecutor) isPortScanResult(data string) bool {
	// 常见端口扫描结果格式：
	// IP:PORT (192.168.1.1:80)
	// IP:PORT/PROTOCOL (192.168.1.1:80/tcp)
	// HOST:PORT (example.com:443)
	// IP PORT (192.168.1.1 80)

	// 检查 IP:PORT 格式
	if strings.Contains(data, ":") {
		parts := strings.Split(data, ":")
		if len(parts) >= 2 {
			// 检查第一部分是否为IP或域名
			host := strings.TrimSpace(parts[0])
			portPart := strings.TrimSpace(parts[1])

			// 提取端口号（可能包含协议，如 80/tcp）
			port := strings.Split(portPart, "/")[0]

			// 验证端口号是否为数字
			if portNum, err := strconv.Atoi(port); err == nil && portNum > 0 && portNum <= 65535 {
				// 验证主机部分
				if isIP(host) || isDomain(host) {
					return true
				}
			}
		}
	}

	// 检查 IP PORT 格式（空格分隔）
	if strings.Contains(data, " ") {
		parts := strings.Fields(data)
		if len(parts) >= 2 {
			host := parts[0]
			port := parts[1]

			if portNum, err := strconv.Atoi(port); err == nil && portNum > 0 && portNum <= 65535 {
				if isIP(host) || isDomain(host) {
					return true
				}
			}
		}
	}

	return false
}

// parsePortScanResult 解析端口扫描结果，返回 IP、端口、协议
func (e *AttackChainExecutor) parsePortScanResult(data string) (string, string, string) {
	// 处理 IP:PORT/PROTOCOL 格式
	if strings.Contains(data, ":") {
		parts := strings.Split(data, ":")
		if len(parts) >= 2 {
			ip := strings.TrimSpace(parts[0])
			portPart := strings.TrimSpace(parts[1])

			// 检查是否包含协议
			if strings.Contains(portPart, "/") {
				portProtocol := strings.Split(portPart, "/")
				port := portProtocol[0]
				protocol := portProtocol[1]
				return ip, port, protocol
			} else {
				return ip, portPart, ""
			}
		}
	}

	// 处理 IP PORT 格式（空格分隔）
	if strings.Contains(data, " ") {
		parts := strings.Fields(data)
		if len(parts) >= 2 {
			return parts[0], parts[1], ""
		}
	}

	return "", "", ""
}

// isSubdomainResult 识别子域名结果格式
func (e *AttackChainExecutor) isSubdomainResult(data string) bool {
	// 子域名通常是域名格式，但不是URL
	if strings.HasPrefix(data, "http://") || strings.HasPrefix(data, "https://") {
		return false // 这是URL，不是纯子域名
	}

	// 检查是否为域名格式
	if isDomain(data) {
		// 进一步检查是否为子域名（包含多个点）
		parts := strings.Split(data, ".")
		return len(parts) >= 2 // 至少有一个子域名
	}

	return false
}

// isURLResult 识别URL结果格式
func (e *AttackChainExecutor) isURLResult(data string) bool {
	return strings.HasPrefix(data, "http://") || strings.HasPrefix(data, "https://")
}

// isVulnerabilityResult 识别漏洞扫描结果格式
func (e *AttackChainExecutor) isVulnerabilityResult(data string) bool {
	// 常见漏洞结果格式特征：
	// - 包含CVE编号：CVE-2021-1234
	// - 包含漏洞关键词
	// - 包含风险等级

	data = strings.ToLower(data)

	// CVE编号格式
	if strings.Contains(data, "cve-") {
		return true
	}

	// 常见漏洞关键词
	vulnKeywords := []string{
		"vulnerability", "vuln", "exploit", "rce", "xss", "sqli",
		"csrf", "lfi", "rfi", "ssrf", "xxe", "漏洞", "安全风险",
	}

	for _, keyword := range vulnKeywords {
		if strings.Contains(data, keyword) {
			return true
		}
	}

	// 风险等级关键词
	riskKeywords := []string{
		"critical", "high", "medium", "low", "严重", "高危", "中危", "低危",
	}

	for _, keyword := range riskKeywords {
		if strings.Contains(data, keyword) {
			return true
		}
	}

	return false
}

// inferDataTypeFromContent 通过内容推断数据类型
func (e *AttackChainExecutor) inferDataTypeFromContent(dataMap map[string]interface{}) string {
	if dataMap == nil {
		return ""
	}

	if t, ok := dataMap["type"].(string); ok && strings.TrimSpace(t) != "" {
		return strings.ToLower(strings.TrimSpace(t))
	}

	fieldMappings := []struct {
		key   string
		value string
	}{
		{"organization", "organization"},
		{"company", "organization"},
		{"unit_name", "organization"},
		{"unitName", "organization"},
		{"domain", "domain"},
		{"subdomain", "domain"},
		{"main_domain", "domain"},
		{"mainDomain", "domain"},
		{"host", "domain"},
		{"serviceName", "domain"},
		{"url", "url"},
		{"link", "url"},
		{"ip", "ip"},
		{"main_ip", "ip"},
	}

	for _, mapping := range fieldMappings {
		if val, exists := dataMap[mapping.key]; exists && fmt.Sprintf("%v", val) != "" {
			return mapping.value
		}
	}
	// 🔥 优先检查是否有fingerprints字段（指纹识别的输出）
	if fingerprints, exists := dataMap["fingerprints"]; exists {
		// 进一步确认是指纹识别结果：有url字段即可（不强制要求status字段）
		if _, hasURL := dataMap["url"]; hasURL {
			// 如果fingerprints是数组且不为空，则为fingerprint_result
			if fingerprintArray, ok := fingerprints.([]interface{}); ok {
				if len(fingerprintArray) > 0 {
					return "fingerprint_result"
				}
			}
			// 即使fingerprints为空，只要有url字段，也可能是指纹识别结果
			// 额外检查是否有status_code字段（数据库模型的字段）
			if _, hasStatusCode := dataMap["status_code"]; hasStatusCode {
				return "fingerprint_result"
			}
			// 或者有status字段（工具执行返回的字段）
			if _, hasStatus := dataMap["status"]; hasStatus {
				return "fingerprint_result"
			}
		}
	}

	// 检查是否有subdomain字段（子域名收集的输出）
	if _, exists := dataMap["subdomain"]; exists {
		return "subdomain_result"
	}

	// 检查是否有port字段（端口扫描的输出）
	if _, exists := dataMap["port"]; exists {
		return "port_scan_result"
	}

	// 检查是否有status_code字段（URL测活的输出）- 必须在url检查之前
	if _, exists := dataMap["status_code"]; exists {
		return "alive_url"
	}

	// 检查是否有url字段（URL相关的输出）
	if _, exists := dataMap["url"]; exists {
		return "url"
	}

	// 检查value字段的内容
	if value, exists := dataMap["value"]; exists {
		valueStr := fmt.Sprintf("%v", value)

		// 检查是否为IP:PORT格式
		if strings.Contains(valueStr, ":") && e.isPortScanResult(valueStr) {
			return "port_scan_result"
		}

		// 检查是否为URL格式
		if strings.HasPrefix(valueStr, "http://") || strings.HasPrefix(valueStr, "https://") {
			return "url"
		}

		// 检查是否为域名格式
		if isDomain(valueStr) {
			return "subdomain_result"
		}

		// 检查是否为IP格式
		if isIP(valueStr) {
			return "ip"
		}
	}

	return "unknown"
}

func collectIPsFromDNSItem(item interface{}) []string {
	seen := make(map[string]bool)
	var ips []string
	add := func(raw interface{}) {
		value := strings.TrimSpace(fmt.Sprintf("%v", raw))
		if value == "" || !isIP(value) || seen[value] {
			return
		}
		seen[value] = true
		ips = append(ips, value)
	}
	var walk func(interface{})
	walk = func(value interface{}) {
		switch typed := value.(type) {
		case map[string]interface{}:
			for _, key := range []string{"ip", "main_ip", "display_ip"} {
				if raw, ok := typed[key]; ok {
					add(raw)
				}
			}
			for _, key := range []string{"all_ips", "unique_ips", "real_ips", "verified_ips", "cdn_ips", "results", "raw_results", "data"} {
				if raw, ok := typed[key]; ok {
					walk(raw)
				}
			}
			if nested, ok := typed["result"]; ok {
				walk(nested)
			}
		case []interface{}:
			for _, child := range typed {
				walk(child)
			}
		case []string:
			for _, child := range typed {
				add(child)
			}
		case string:
			for _, field := range strings.FieldsFunc(typed, func(r rune) bool {
				return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ';'
			}) {
				add(field)
			}
		}
	}
	walk(item)
	return ips
}

func normalizeDNSOutputItemsFromToolData(dataMap map[string]interface{}, toolName string) []interface{} {
	resultItems := make([]interface{}, 0)
	seen := make(map[string]bool)

	appendItem := func(raw map[string]interface{}) {
		if raw == nil {
			return
		}
		domains := collectDomainsFromDNSItem(raw)
		if len(domains) == 0 {
			if parentDomains := collectDomainsFromDNSItem(dataMap); len(parentDomains) > 0 {
				domains = parentDomains
			}
		}
		if len(domains) == 0 {
			domains = []string{""}
		}

		ips := collectIPsFromDNSItem(raw)
		if len(ips) == 0 {
			return
		}

		for _, ip := range ips {
			for _, domain := range domains {
				key := ip + "|" + domain
				if seen[key] {
					continue
				}
				seen[key] = true

				item := cloneMap(raw)
				item["type"] = "dns_result"
				item["ip"] = ip
				item["main_ip"] = ip
				item["value"] = ip
				item["tool"] = toolName
				item["source"] = toolName
				if domain != "" {
					item["domain"] = domain
				}
				if len(domains) > 1 {
					item["domains"] = domains
				}
				if len(ips) > 1 {
					item["all_ips"] = ips
				}
				resultItems = append(resultItems, item)
			}
		}
	}

	for _, field := range []string{"results", "raw_results"} {
		switch values := dataMap[field].(type) {
		case []interface{}:
			for _, value := range values {
				if item, ok := value.(map[string]interface{}); ok {
					appendItem(item)
				}
			}
		case []map[string]interface{}:
			for _, item := range values {
				appendItem(item)
			}
		}
	}

	if len(resultItems) == 0 {
		appendItem(dataMap)
	}

	return resultItems
}

func collectDomainsFromDNSItem(item interface{}) []string {
	seen := make(map[string]bool)
	var domains []string
	add := func(raw interface{}) {
		value := strings.TrimSpace(fmt.Sprintf("%v", raw))
		value = strings.TrimSuffix(strings.TrimPrefix(value, "*."), ".")
		if value == "" || isIP(value) || !isDomain(value) || seen[value] {
			return
		}
		seen[value] = true
		domains = append(domains, value)
	}

	var walk func(interface{})
	walk = func(value interface{}) {
		switch typed := value.(type) {
		case map[string]interface{}:
			for _, key := range []string{"domain", "subdomain", "host", "hostname"} {
				if raw, ok := typed[key]; ok {
					add(raw)
				}
			}
			for _, key := range []string{"domains", "subdomains", "hosts"} {
				if raw, ok := typed[key]; ok {
					walk(raw)
				}
			}
			if nested, ok := typed["result"]; ok {
				walk(nested)
			}
		case []interface{}:
			for _, child := range typed {
				walk(child)
			}
		case []string:
			for _, child := range typed {
				add(child)
			}
		case string:
			add(typed)
		}
	}

	walk(item)
	return domains
}

// getInternalServiceToken 获取或生成内部服务JWT令牌（带缓存）
func (e *AttackChainExecutor) getInternalServiceToken() string {
	e.internalTokenMutex.Lock()
	defer e.internalTokenMutex.Unlock()

	// 如果已经缓存了令牌，直接返回
	if e.internalServiceToken != "" {
		return e.internalServiceToken
	}

	// 🔥 生成内部服务JWT令牌
	token, err := auth.GenerateInternalServiceToken()
	if err != nil {
		log.Printf("⚠️ 生成内部服务令牌失败，使用空令牌: %v", err)
		return ""
	}

	// 缓存令牌
	e.internalServiceToken = token
	log.Printf("✅ 内部服务JWT令牌已生成并缓存")

	return token
}

// extractHostFromInput 从输入中提取主机名（域名或IP）
// 支持格式：URL (http://example.com:8080/path)、域名 (example.com)、IP (192.168.1.1)
func extractHostFromInput(input string) string {
	input = strings.TrimSpace(input)
	if input == "" {
		return ""
	}

	// 如果是URL格式，解析URL提取主机名
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
		if u, err := url.Parse(input); err == nil {
			return u.Hostname()
		}
	}

	// 如果包含端口号，去掉端口
	if strings.Contains(input, ":") && !strings.Contains(input, "://") {
		parts := strings.Split(input, ":")
		if len(parts) >= 1 {
			return parts[0]
		}
	}

	// 直接返回（可能是域名或IP）
	return input
}

// isIPAddress 判断字符串是否为IP地址
func isIPAddress(str string) bool {
	// 使用net包解析IP
	ip := net.ParseIP(str)
	return ip != nil
}
