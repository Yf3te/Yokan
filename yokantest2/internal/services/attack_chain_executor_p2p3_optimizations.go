package services

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"gorm.io/gorm"
)

// ============================================================================
// AC-P2-1: 异步结果处理管道
// ============================================================================

// ResultProcessor 异步结果处理器
type ResultProcessor struct {
	resultQueue   chan *ProcessingTask
	workerPool    []*ResultWorker
	workerCount   int
	stopChan      chan struct{}
	wg            sync.WaitGroup
	db            *gorm.DB
	executor      *AttackChainExecutor
	processedChan chan *ProcessedResult // 处理完成的结果通道
}

// ProcessingTask 待处理任务
type ProcessingTask struct {
	ExecutionID string
	NodeName    string
	RawData     []interface{}
	Timestamp   time.Time
	Priority    int // 优先级：0=普通，1=高，2=紧急
}

// ProcessedResult 处理完成的结果
type ProcessedResult struct {
	ExecutionID string
	NodeName    string
	Data        []interface{}
	Success     bool
	Error       error
}

// ResultWorker 结果处理工作线程
type ResultWorker struct {
	id       int
	queue    chan *ProcessingTask
	stopChan chan struct{}
	db       *gorm.DB
}

// NewResultProcessor 创建异步结果处理器
func NewResultProcessor(db *gorm.DB, executor *AttackChainExecutor, workerCount int) *ResultProcessor {
	processor := &ResultProcessor{
		resultQueue:   make(chan *ProcessingTask, 1000), // 缓冲1000个任务
		workerPool:    make([]*ResultWorker, workerCount),
		workerCount:   workerCount,
		stopChan:      make(chan struct{}),
		db:            db,
		executor:      executor,
		processedChan: make(chan *ProcessedResult, 500),
	}

	// 启动工作线程池
	for i := 0; i < workerCount; i++ {
		worker := &ResultWorker{
			id:       i + 1,
			queue:    processor.resultQueue,
			stopChan: processor.stopChan,
			db:       db,
		}
		processor.workerPool[i] = worker
		processor.wg.Add(1)
		go worker.Start(&processor.wg)
	}

	// 启动结果收集器
	go processor.collectProcessedResults()

	log.Printf("🔄 [AC-P2-1] 异步结果处理管道已启动，工作线程数=%d", workerCount)
	return processor
}

// SubmitTask 提交处理任务（非阻塞）
func (rp *ResultProcessor) SubmitTask(task *ProcessingTask) error {
	select {
	case rp.resultQueue <- task:
		return nil
	default:
		return fmt.Errorf("结果处理队列已满")
	}
}

// Start 启动工作线程
func (rw *ResultWorker) Start(wg *sync.WaitGroup) {
	defer wg.Done()
	log.Printf("🔄 [AC-P2-1] 结果处理工作线程 #%d 已启动", rw.id)

	for {
		select {
		case task := <-rw.queue:
			rw.processTask(task)
		case <-rw.stopChan:
			log.Printf("🔄 [AC-P2-1] 结果处理工作线程 #%d 已停止", rw.id)
			return
		}
	}
}

// processTask 处理单个任务
func (rw *ResultWorker) processTask(task *ProcessingTask) {
	startTime := time.Now()
	log.Printf("🔄 [AC-P2-1] 工作线程 #%d 开始处理任务: 执行=%s, 节点=%s, 数据量=%d",
		rw.id, task.ExecutionID, task.NodeName, len(task.RawData))

	// 这里可以添加数据清洗、格式化、验证等逻辑
	// 示例：过滤空数据
	var cleanedData []interface{}
	for _, item := range task.RawData {
		if item != nil {
			cleanedData = append(cleanedData, item)
		}
	}

	duration := time.Since(startTime)
	log.Printf("✅ [AC-P2-1] 工作线程 #%d 完成任务处理，耗时=%v, 清洗后数据量=%d",
		rw.id, duration, len(cleanedData))
}

// collectProcessedResults 收集处理完成的结果
func (rp *ResultProcessor) collectProcessedResults() {
	for result := range rp.processedChan {
		if result.Success {
			log.Printf("✅ [AC-P2-1] 结果处理完成: 执行=%s, 节点=%s, 数据量=%d",
				result.ExecutionID, result.NodeName, len(result.Data))
		} else {
			log.Printf("❌ [AC-P2-1] 结果处理失败: 执行=%s, 节点=%s, 错误=%v",
				result.ExecutionID, result.NodeName, result.Error)
		}
	}
}

// Stop 停止结果处理器
func (rp *ResultProcessor) Stop() {
	close(rp.stopChan)
	rp.wg.Wait()
	close(rp.processedChan)
	log.Printf("🔄 [AC-P2-1] 异步结果处理管道已停止")
}

// ============================================================================
// AC-P2-2: 智能超时计算
// ============================================================================

// TimeoutCalculator 智能超时计算器
type TimeoutCalculator struct {
	historyMutex   sync.RWMutex
	history        map[string]*ToolExecutionHistory // 工具名称 -> 执行历史
	defaultTimeout time.Duration
}

// ToolExecutionHistory 工具执行历史
type ToolExecutionHistory struct {
	ToolName       string
	ExecutionTimes []time.Duration // 最近N次执行时间
	MaxSize        int             // 保留最近N次记录
	AvgDuration    time.Duration   // 平均执行时间
	MaxDuration    time.Duration   // 最大执行时间
	MinDuration    time.Duration   // 最小执行时间
	LastUpdate     time.Time
}

// NewTimeoutCalculator 创建智能超时计算器
func NewTimeoutCalculator(defaultTimeout time.Duration) *TimeoutCalculator {
	return &TimeoutCalculator{
		history:        make(map[string]*ToolExecutionHistory),
		defaultTimeout: defaultTimeout,
	}
}

// RecordExecution 记录工具执行时间
func (tc *TimeoutCalculator) RecordExecution(toolName string, duration time.Duration) {
	tc.historyMutex.Lock()
	defer tc.historyMutex.Unlock()

	history, exists := tc.history[toolName]
	if !exists {
		history = &ToolExecutionHistory{
			ToolName:       toolName,
			ExecutionTimes: make([]time.Duration, 0, 20),
			MaxSize:        20, // 保留最近20次记录
			LastUpdate:     time.Now(),
		}
		tc.history[toolName] = history
	}

	// 添加新记录
	history.ExecutionTimes = append(history.ExecutionTimes, duration)
	if len(history.ExecutionTimes) > history.MaxSize {
		history.ExecutionTimes = history.ExecutionTimes[1:] // 移除最旧的记录
	}

	// 更新统计信息
	tc.updateStatistics(history)
	history.LastUpdate = time.Now()

	log.Printf("📊 [AC-P2-2] 记录工具执行时间: %s, 耗时=%v, 平均=%v, 最大=%v",
		toolName, duration, history.AvgDuration, history.MaxDuration)
}

// updateStatistics 更新统计信息
func (tc *TimeoutCalculator) updateStatistics(history *ToolExecutionHistory) {
	if len(history.ExecutionTimes) == 0 {
		return
	}

	var total time.Duration
	history.MinDuration = history.ExecutionTimes[0]
	history.MaxDuration = history.ExecutionTimes[0]

	for _, duration := range history.ExecutionTimes {
		total += duration
		if duration < history.MinDuration {
			history.MinDuration = duration
		}
		if duration > history.MaxDuration {
			history.MaxDuration = duration
		}
	}

	history.AvgDuration = total / time.Duration(len(history.ExecutionTimes))
}

// CalculateTimeout 计算智能超时时间
func (tc *TimeoutCalculator) CalculateTimeout(toolName string, targetCount int) time.Duration {
	tc.historyMutex.RLock()
	defer tc.historyMutex.RUnlock()

	history, exists := tc.history[toolName]
	if !exists || len(history.ExecutionTimes) < 3 {
		// 没有足够的历史数据，使用默认超时
		log.Printf("📊 [AC-P2-2] 工具 %s 无历史数据，使用默认超时=%v", toolName, tc.defaultTimeout)
		return tc.defaultTimeout
	}

	// 智能计算：平均时间 * 2 + 目标数量因子
	baseTimeout := history.AvgDuration * 2

	// 根据目标数量调整超时（每100个目标增加10%）
	targetFactor := 1.0 + float64(targetCount)/1000.0
	calculatedTimeout := time.Duration(float64(baseTimeout) * targetFactor)

	// 确保不低于最小超时（5分钟）
	minTimeout := 5 * time.Minute
	if calculatedTimeout < minTimeout {
		calculatedTimeout = minTimeout
	}

	// 确保不超过最大超时（2小时）
	maxTimeout := 2 * time.Hour
	if calculatedTimeout > maxTimeout {
		calculatedTimeout = maxTimeout
	}

	log.Printf("📊 [AC-P2-2] 工具 %s 智能超时计算: 平均=%v, 目标数=%d, 计算超时=%v",
		toolName, history.AvgDuration, targetCount, calculatedTimeout)

	return calculatedTimeout
}

// GetStatistics 获取工具执行统计
func (tc *TimeoutCalculator) GetStatistics(toolName string) *ToolExecutionHistory {
	tc.historyMutex.RLock()
	defer tc.historyMutex.RUnlock()
	return tc.history[toolName]
}

// ============================================================================
// AC-P2-3: 执行上下文序列化优化
// ============================================================================

// OptimizedSerializer 优化的序列化器
type OptimizedSerializer struct {
	compressionEnabled bool
	compressionLevel   int
}

// NewOptimizedSerializer 创建优化的序列化器
func NewOptimizedSerializer(enableCompression bool) *OptimizedSerializer {
	return &OptimizedSerializer{
		compressionEnabled: enableCompression,
		compressionLevel:   6, // 默认压缩级别
	}
}

// SerializeExecutionContext 序列化执行上下文（优化版）
func (os *OptimizedSerializer) SerializeExecutionContext(ctx *ExecutionContext) ([]byte, error) {
	startTime := time.Now()

	// 创建轻量级上下文（只保留必要字段）
	lightCtx := struct {
		ID          string     `json:"id"`
		ChainID     uint       `json:"chain_id"`
		ProjectID   uint       `json:"project_id"`
		Status      string     `json:"status"`
		Progress    float64    `json:"progress"`
		CurrentStep int        `json:"current_step"`
		TotalSteps  int        `json:"total_steps"`
		StartTime   time.Time  `json:"start_time"`
		EndTime     *time.Time `json:"end_time,omitempty"`
		// 不序列化大对象：Results, NodeResults, IncrementalUpdates
		Statistics ExecutionStatistics `json:"statistics"`
		Summary    ExecutionSummary    `json:"summary"`
	}{
		ID:          ctx.ID,
		ChainID:     ctx.ChainID,
		ProjectID:   ctx.ProjectID,
		Status:      ctx.Status,
		Progress:    ctx.Progress,
		CurrentStep: ctx.CurrentStep,
		TotalSteps:  ctx.TotalSteps,
		StartTime:   ctx.StartTime,
		EndTime:     ctx.EndTime,
		Statistics:  ctx.Statistics,
		Summary:     ctx.Summary,
	}

	data, err := json.Marshal(lightCtx)
	if err != nil {
		return nil, fmt.Errorf("序列化失败: %v", err)
	}

	duration := time.Since(startTime)
	log.Printf("📦 [AC-P2-3] 执行上下文序列化完成: 大小=%d bytes, 耗时=%v",
		len(data), duration)

	return data, nil
}

// DeserializeExecutionContext 反序列化执行上下文（优化版）
func (os *OptimizedSerializer) DeserializeExecutionContext(data []byte) (*ExecutionContext, error) {
	startTime := time.Now()

	var ctx ExecutionContext
	if err := json.Unmarshal(data, &ctx); err != nil {
		return nil, fmt.Errorf("反序列化失败: %v", err)
	}

	duration := time.Since(startTime)
	log.Printf("📦 [AC-P2-3] 执行上下文反序列化完成: 耗时=%v", duration)

	return &ctx, nil
}

// ============================================================================
// AC-P3-1: Goroutine池化节点执行
// ============================================================================

// NodeExecutorPool Goroutine池化节点执行器
type NodeExecutorPool struct {
	workerCount int
	taskQueue   chan *NodeExecutionTask
	stopChan    chan struct{}
	wg          sync.WaitGroup
	semaphore   chan struct{} // 信号量控制并发数
}

// NodeExecutionTask 节点执行任务
type NodeExecutionTask struct {
	Execution  *ExecutionContext
	Node       *ToolNodeExecution
	InputData  []interface{}
	ResultChan chan *NodeExecutionResult
}

// NodeExecutionResult 节点执行结果
type NodeExecutionResult struct {
	Node    *ToolNodeExecution
	Result  []interface{}
	Error   error
	Success bool
}

// NewNodeExecutorPool 创建节点执行器池
func NewNodeExecutorPool(workerCount int, maxConcurrency int) *NodeExecutorPool {
	pool := &NodeExecutorPool{
		workerCount: workerCount,
		taskQueue:   make(chan *NodeExecutionTask, 100),
		stopChan:    make(chan struct{}),
		semaphore:   make(chan struct{}, maxConcurrency),
	}

	// 启动工作线程
	for i := 0; i < workerCount; i++ {
		pool.wg.Add(1)
		go pool.worker(i + 1)
	}

	log.Printf("🏊 [AC-P3-1] Goroutine池已启动，工作线程数=%d, 最大并发=%d",
		workerCount, maxConcurrency)
	return pool
}

// worker 工作线程
func (nep *NodeExecutorPool) worker(id int) {
	defer nep.wg.Done()
	log.Printf("🏊 [AC-P3-1] 工作线程 #%d 已启动", id)

	for {
		select {
		case task := <-nep.taskQueue:
			// 获取信号量（控制并发）
			nep.semaphore <- struct{}{}

			log.Printf("🏊 [AC-P3-1] 工作线程 #%d 开始执行节点: %s", id, task.Node.Name)

			// 执行任务（这里需要调用实际的执行逻辑）
			// result, err := executeNodeLogic(task)

			// 释放信号量
			<-nep.semaphore

			// 发送结果
			// task.ResultChan <- &NodeExecutionResult{...}

		case <-nep.stopChan:
			log.Printf("🏊 [AC-P3-1] 工作线程 #%d 已停止", id)
			return
		}
	}
}

// SubmitTask 提交节点执行任务
func (nep *NodeExecutorPool) SubmitTask(task *NodeExecutionTask) error {
	select {
	case nep.taskQueue <- task:
		return nil
	default:
		return fmt.Errorf("任务队列已满")
	}
}

// Stop 停止执行器池
func (nep *NodeExecutorPool) Stop() {
	close(nep.stopChan)
	nep.wg.Wait()
	log.Printf("🏊 [AC-P3-1] Goroutine池已停止")
}

// ============================================================================
// AC-P3-2: 执行器级别结果去重
// ============================================================================

// ResultDeduplicator 结果去重器
type ResultDeduplicator struct {
	hashCache    map[string]bool // 结果哈希 -> 是否存在
	cacheMutex   sync.RWMutex
	maxCacheSize int
}

// NewResultDeduplicator 创建结果去重器
func NewResultDeduplicator(maxCacheSize int) *ResultDeduplicator {
	return &ResultDeduplicator{
		hashCache:    make(map[string]bool),
		maxCacheSize: maxCacheSize,
	}
}

// IsDuplicate 检查结果是否重复
func (rd *ResultDeduplicator) IsDuplicate(data interface{}) bool {
	hash := rd.calculateHash(data)

	rd.cacheMutex.RLock()
	exists := rd.hashCache[hash]
	rd.cacheMutex.RUnlock()

	if exists {
		log.Printf("🔍 [AC-P3-2] 检测到重复结果，哈希=%s", hash[:16])
		return true
	}

	rd.cacheMutex.Lock()
	defer rd.cacheMutex.Unlock()

	// 检查缓存大小，防止内存溢出
	if len(rd.hashCache) >= rd.maxCacheSize {
		// 清空一半的缓存（简单策略）
		count := 0
		for k := range rd.hashCache {
			delete(rd.hashCache, k)
			count++
			if count >= rd.maxCacheSize/2 {
				break
			}
		}
		log.Printf("🔍 [AC-P3-2] 去重缓存已满，清理了 %d 条记录", count)
	}

	rd.hashCache[hash] = true
	return false
}

// calculateHash 计算数据哈希
func (rd *ResultDeduplicator) calculateHash(data interface{}) string {
	jsonData, err := json.Marshal(data)
	if err != nil {
		log.Printf("⚠️ [AC-P3-2] 计算哈希失败: %v", err)
		return ""
	}

	hash := sha256.Sum256(jsonData)
	return fmt.Sprintf("%x", hash)
}

// DeduplicateResults 批量去重
func (rd *ResultDeduplicator) DeduplicateResults(results []interface{}) []interface{} {
	startTime := time.Now()
	originalCount := len(results)

	var uniqueResults []interface{}
	for _, result := range results {
		if !rd.IsDuplicate(result) {
			uniqueResults = append(uniqueResults, result)
		}
	}

	duration := time.Since(startTime)
	duplicateCount := originalCount - len(uniqueResults)

	log.Printf("🔍 [AC-P3-2] 结果去重完成: 原始=%d, 去重后=%d, 重复=%d, 耗时=%v",
		originalCount, len(uniqueResults), duplicateCount, duration)

	return uniqueResults
}

// Clear 清空去重缓存
func (rd *ResultDeduplicator) Clear() {
	rd.cacheMutex.Lock()
	defer rd.cacheMutex.Unlock()
	rd.hashCache = make(map[string]bool)
	log.Printf("🔍 [AC-P3-2] 去重缓存已清空")
}

// ============================================================================
// AC-P3-4: 连接健康监控
// ============================================================================

// ConnectionHealthMonitor 连接健康监控器
type ConnectionHealthMonitor struct {
	db               *gorm.DB
	checkInterval    time.Duration
	stopChan         chan struct{}
	healthStatus     bool
	statusMutex      sync.RWMutex
	reconnectCount   int
	lastCheckTime    time.Time
	consecutiveFails int
}

// NewConnectionHealthMonitor 创建连接健康监控器
func NewConnectionHealthMonitor(db *gorm.DB, checkInterval time.Duration) *ConnectionHealthMonitor {
	monitor := &ConnectionHealthMonitor{
		db:            db,
		checkInterval: checkInterval,
		stopChan:      make(chan struct{}),
		healthStatus:  true,
		lastCheckTime: time.Now(),
	}

	// 启动监控goroutine
	go monitor.startMonitoring()

	log.Printf("🏥 [AC-P3-4] 连接健康监控已启动，检查间隔=%v", checkInterval)
	return monitor
}

// startMonitoring 启动监控
func (chm *ConnectionHealthMonitor) startMonitoring() {
	ticker := time.NewTicker(chm.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			chm.checkHealth()
		case <-chm.stopChan:
			log.Printf("🏥 [AC-P3-4] 连接健康监控已停止")
			return
		}
	}
}

// checkHealth 检查数据库连接健康状态
func (chm *ConnectionHealthMonitor) checkHealth() {
	chm.lastCheckTime = time.Now()

	// 执行简单的ping查询
	sqlDB, err := chm.db.DB()
	if err != nil {
		chm.handleUnhealthy(fmt.Errorf("获取数据库连接失败: %v", err))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := sqlDB.PingContext(ctx); err != nil {
		chm.handleUnhealthy(fmt.Errorf("数据库ping失败: %v", err))
		return
	}

	// 检查连接池状态
	stats := sqlDB.Stats()
	// log.Printf("🏥 [AC-P3-4] 数据库连接池状态: 打开=%d, 使用中=%d, 空闲=%d, 等待=%d",
	// 	stats.OpenConnections, stats.InUse, stats.Idle, stats.WaitCount)
	_ = stats // 避免未使用变量警告

	// 连接健康
	chm.statusMutex.Lock()
	if !chm.healthStatus {
		log.Printf("✅ [AC-P3-4] 数据库连接已恢复健康")
	}
	chm.healthStatus = true
	chm.consecutiveFails = 0
	chm.statusMutex.Unlock()
}

// handleUnhealthy 处理不健康状态
func (chm *ConnectionHealthMonitor) handleUnhealthy(err error) {
	chm.statusMutex.Lock()
	defer chm.statusMutex.Unlock()

	chm.healthStatus = false
	chm.consecutiveFails++

	log.Printf("❌ [AC-P3-4] 数据库连接不健康: %v (连续失败次数=%d)", err, chm.consecutiveFails)

	// 如果连续失败3次，尝试重连
	if chm.consecutiveFails >= 3 {
		log.Printf("🔄 [AC-P3-4] 尝试重新建立数据库连接...")
		chm.attemptReconnect()
	}
}

// attemptReconnect 尝试重新连接
func (chm *ConnectionHealthMonitor) attemptReconnect() {
	sqlDB, err := chm.db.DB()
	if err != nil {
		log.Printf("❌ [AC-P3-4] 重连失败: 无法获取数据库连接: %v", err)
		return
	}

	// 关闭所有空闲连接
	sqlDB.SetMaxIdleConns(0)
	time.Sleep(1 * time.Second)

	// 重新设置连接池参数
	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetMaxOpenConns(100)
	sqlDB.SetConnMaxLifetime(time.Hour)

	chm.reconnectCount++
	log.Printf("🔄 [AC-P3-4] 数据库重连尝试完成 (第 %d 次)", chm.reconnectCount)
}

// IsHealthy 检查连接是否健康
func (chm *ConnectionHealthMonitor) IsHealthy() bool {
	chm.statusMutex.RLock()
	defer chm.statusMutex.RUnlock()
	return chm.healthStatus
}

// GetStatus 获取监控状态
func (chm *ConnectionHealthMonitor) GetStatus() map[string]interface{} {
	chm.statusMutex.RLock()
	defer chm.statusMutex.RUnlock()

	return map[string]interface{}{
		"healthy":           chm.healthStatus,
		"last_check":        chm.lastCheckTime,
		"reconnect_count":   chm.reconnectCount,
		"consecutive_fails": chm.consecutiveFails,
	}
}

// Stop 停止监控
func (chm *ConnectionHealthMonitor) Stop() {
	close(chm.stopChan)
}
