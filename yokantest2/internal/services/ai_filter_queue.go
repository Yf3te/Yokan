package services

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"yokantest2/internal/models"
)

// 🔥 P2-3: 异步AI过滤队列 - 提升10倍扫描速度
// 核心思路：将AI过滤从主扫描流程中解耦，异步处理，避免阻塞

// AIFilterQueue AI过滤队列
type AIFilterQueue struct {
	// 队列配置
	queueSize    int           // 队列容量
	workerCount  int           // 工作协程数
	batchSize    int           // 批次大小
	flushTimeout time.Duration // 刷新超时

	// 队列通道
	inputQueue  chan *AIFilterTask   // 输入队列
	outputQueue chan *AIFilterResult // 输出队列

	// AI分析器
	analyzer *AIPathAnalyzer // AI路径分析器

	// 状态管理
	ctx    context.Context    // 上下文
	cancel context.CancelFunc // 取消函数
	wg     sync.WaitGroup     // 等待组

	// 统计信息
	stats struct {
		mu              sync.RWMutex
		totalEnqueued   int64     // 总入队数量
		totalProcessed  int64     // 总处理数量
		totalFiltered   int64     // 总过滤数量
		totalFailed     int64     // 总失败数量
		avgProcessTime  float64   // 平均处理时间(ms)
		lastProcessTime time.Time // 最后处理时间
	}
}

// AIFilterTask AI过滤任务
type AIFilterTask struct {
	TaskID   uint                    // 任务ID
	Results  []models.FileLeakResult // 待过滤的结果
	Callback func(*AIFilterResult)   // 回调函数（可选）
}

// AIFilterResult AI过滤结果
type AIFilterResult struct {
	TaskID   uint                    // 任务ID
	Original []models.FileLeakResult // 原始结果
	Filtered []models.FileLeakResult // 过滤后的结果
	Duration time.Duration           // 处理耗时
	Error    error                   // 错误信息
}

// NewAIFilterQueue 创建AI过滤队列
func NewAIFilterQueue(apiKey string, queueSize, workerCount, batchSize int) *AIFilterQueue {
	ctx, cancel := context.WithCancel(context.Background())

	queue := &AIFilterQueue{
		queueSize:    queueSize,
		workerCount:  workerCount,
		batchSize:    batchSize,
		flushTimeout: 2 * time.Second, // 2秒刷新超时
		inputQueue:   make(chan *AIFilterTask, queueSize),
		outputQueue:  make(chan *AIFilterResult, queueSize),
		analyzer:     NewAIPathAnalyzer(apiKey),
		ctx:          ctx,
		cancel:       cancel,
	}

	// 启动工作协程
	for i := 0; i < workerCount; i++ {
		queue.wg.Add(1)
		go queue.worker(i)
	}

	fmt.Printf("🤖 [AI过滤队列] 已启动 %d 个工作协程，队列容量: %d，批次大小: %d\n",
		workerCount, queueSize, batchSize)

	return queue
}

// NewAIFilterQueueWithZhipu 创建支持智谱AI fallback的过滤队列
func NewAIFilterQueueWithZhipu(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL string, queueSize, workerCount, batchSize int) *AIFilterQueue {
	ctx, cancel := context.WithCancel(context.Background())

	queue := &AIFilterQueue{
		queueSize:    queueSize,
		workerCount:  workerCount,
		batchSize:    batchSize,
		flushTimeout: 2 * time.Second,
		inputQueue:   make(chan *AIFilterTask, queueSize),
		outputQueue:  make(chan *AIFilterResult, queueSize),
		analyzer:     NewAIPathAnalyzerWithZhipu(deepseekAPIKey, zhipuAPIKey, zhipuBaseURL),
		ctx:          ctx,
		cancel:       cancel,
	}

	// 启动工作协程
	for i := 0; i < workerCount; i++ {
		queue.wg.Add(1)
		go queue.worker(i)
	}

	fmt.Printf("🤖 [AI过滤队列] 已启动 %d 个工作协程（支持智谱AI fallback），队列容量: %d，批次大小: %d\n",
		workerCount, queueSize, batchSize)

	return queue
}

// Enqueue 入队（非阻塞）
func (q *AIFilterQueue) Enqueue(task *AIFilterTask) bool {
	select {
	case q.inputQueue <- task:
		atomic.AddInt64(&q.stats.totalEnqueued, 1)
		return true
	case <-time.After(100 * time.Millisecond):
		// 队列满，丢弃任务
		fmt.Printf("⚠️ [AI过滤队列] 队列已满，丢弃任务 (TaskID: %d, 结果数: %d)\n",
			task.TaskID, len(task.Results))
		return false
	}
}

// EnqueueBlocking 入队（阻塞）
func (q *AIFilterQueue) EnqueueBlocking(task *AIFilterTask) error {
	select {
	case q.inputQueue <- task:
		atomic.AddInt64(&q.stats.totalEnqueued, 1)
		return nil
	case <-q.ctx.Done():
		return fmt.Errorf("队列已关闭")
	}
}

// GetResult 获取结果（非阻塞）
func (q *AIFilterQueue) GetResult() (*AIFilterResult, bool) {
	select {
	case result := <-q.outputQueue:
		return result, true
	default:
		return nil, false
	}
}

// GetResultBlocking 获取结果（阻塞）
func (q *AIFilterQueue) GetResultBlocking() (*AIFilterResult, error) {
	select {
	case result := <-q.outputQueue:
		return result, nil
	case <-q.ctx.Done():
		return nil, fmt.Errorf("队列已关闭")
	}
}

// worker 工作协程
func (q *AIFilterQueue) worker(id int) {
	defer q.wg.Done()

	fmt.Printf("    🔧 [Worker-%d] 已启动\n", id)

	// 批次缓冲区
	batch := make([]*AIFilterTask, 0, q.batchSize)
	ticker := time.NewTicker(q.flushTimeout)
	defer ticker.Stop()

	// 处理批次
	processBatch := func() {
		if len(batch) == 0 {
			return
		}

		startTime := time.Now()

		// 🔥 合并批次中的所有结果
		allResults := make([]models.FileLeakResult, 0)
		taskIDs := make([]uint, 0)
		taskMap := make(map[uint][]models.FileLeakResult) // TaskID -> 原始结果

		for _, task := range batch {
			allResults = append(allResults, task.Results...)
			taskIDs = append(taskIDs, task.TaskID)
			taskMap[task.TaskID] = task.Results
		}

		// 🔥 一次性AI分析（只分析，不过滤）
		filteredResults := q.analyzer.AnalyzePathsOnly(allResults)

		duration := time.Since(startTime)

		// 🔥 按TaskID分组结果
		resultMap := make(map[uint][]models.FileLeakResult)
		for _, r := range filteredResults {
			resultMap[r.TaskID] = append(resultMap[r.TaskID], r)
		}

		// 🔥 为每个任务生成结果
		for _, taskID := range taskIDs {
			original := taskMap[taskID]
			filtered := resultMap[taskID]

			result := &AIFilterResult{
				TaskID:   taskID,
				Original: original,
				Filtered: filtered,
				Duration: duration,
			}

			// 发送结果
			select {
			case q.outputQueue <- result:
				atomic.AddInt64(&q.stats.totalProcessed, int64(len(original)))
				atomic.AddInt64(&q.stats.totalFiltered, int64(len(filtered)))
			case <-time.After(100 * time.Millisecond):
				fmt.Printf("⚠️ [Worker-%d] 输出队列已满，丢弃结果 (TaskID: %d)\n", id, taskID)
				atomic.AddInt64(&q.stats.totalFailed, int64(len(original)))
			}

			// 执行回调（如果有）
			for _, task := range batch {
				if task.TaskID == taskID && task.Callback != nil {
					task.Callback(result)
				}
			}
		}

		// 更新统计
		q.stats.mu.Lock()
		q.stats.lastProcessTime = time.Now()
		if q.stats.totalProcessed > 0 {
			// 指数移动平均
			q.stats.avgProcessTime = q.stats.avgProcessTime*0.8 + float64(duration.Milliseconds())*0.2
		} else {
			q.stats.avgProcessTime = float64(duration.Milliseconds())
		}
		q.stats.mu.Unlock()

		fmt.Printf("    ✅ [Worker-%d] 批次处理完成: %d 个任务, %d 条结果, 耗时: %v\n",
			id, len(batch), len(allResults), duration)

		// 清空批次
		batch = batch[:0]
	}

	// 主循环
	for {
		select {
		case task := <-q.inputQueue:
			if task == nil {
				// 收到nil信号，处理剩余批次后退出
				processBatch()
				fmt.Printf("    🛑 [Worker-%d] 已停止\n", id)
				return
			}

			batch = append(batch, task)

			// 达到批次大小时立即处理
			if len(batch) >= q.batchSize {
				processBatch()
			}

		case <-ticker.C:
			// 定时刷新（即使批次未满）
			processBatch()

		case <-q.ctx.Done():
			// 上下文取消，处理剩余批次后退出
			processBatch()
			fmt.Printf("    🛑 [Worker-%d] 已停止（上下文取消）\n", id)
			return
		}
	}
}

// Close 关闭队列
func (q *AIFilterQueue) Close() {
	fmt.Printf("🛑 [AI过滤队列] 正在关闭...\n")

	// 发送nil信号给所有worker
	for i := 0; i < q.workerCount; i++ {
		q.inputQueue <- nil
	}

	// 等待所有worker完成
	q.wg.Wait()

	// 取消上下文
	q.cancel()

	// 关闭通道
	close(q.inputQueue)
	close(q.outputQueue)

	// 打印统计信息
	q.PrintStats()

	fmt.Printf("✅ [AI过滤队列] 已关闭\n")
}

// GetStats 获取统计信息
func (q *AIFilterQueue) GetStats() (enqueued, processed, filtered, failed int64, avgTime float64, lastTime time.Time) {
	q.stats.mu.RLock()
	defer q.stats.mu.RUnlock()

	enqueued = q.stats.totalEnqueued
	processed = q.stats.totalProcessed
	filtered = q.stats.totalFiltered
	failed = q.stats.totalFailed
	avgTime = q.stats.avgProcessTime
	lastTime = q.stats.lastProcessTime

	return
}

// PrintStats 打印统计信息
func (q *AIFilterQueue) PrintStats() {
	enqueued, processed, filtered, failed, avgTime, lastTime := q.GetStats()

	fmt.Printf("\n📊 [AI过滤队列统计]\n")
	fmt.Printf("   - 总入队: %d 个任务\n", enqueued)
	fmt.Printf("   - 总处理: %d 条结果\n", processed)
	fmt.Printf("   - 总过滤: %d 条结果\n", filtered)
	fmt.Printf("   - 总失败: %d 条结果\n", failed)
	if processed > 0 {
		filterRate := float64(filtered) / float64(processed) * 100
		fmt.Printf("   - 过滤率: %.1f%%\n", filterRate)
	}
	fmt.Printf("   - 平均处理时间: %.2f ms\n", avgTime)
	if !lastTime.IsZero() {
		fmt.Printf("   - 最后处理时间: %v 前\n", time.Since(lastTime).Round(time.Second))
	}

	// 队列状态
	inputLen := len(q.inputQueue)
	inputCap := cap(q.inputQueue)
	outputLen := len(q.outputQueue)
	outputCap := cap(q.outputQueue)

	fmt.Printf("   - 输入队列: %d/%d (%.1f%%)\n", inputLen, inputCap, float64(inputLen)/float64(inputCap)*100)
	fmt.Printf("   - 输出队列: %d/%d (%.1f%%)\n", outputLen, outputCap, float64(outputLen)/float64(outputCap)*100)
}

// GetQueueUsage 获取队列使用率
func (q *AIFilterQueue) GetQueueUsage() (inputUsage, outputUsage float64) {
	inputLen := len(q.inputQueue)
	inputCap := cap(q.inputQueue)
	outputLen := len(q.outputQueue)
	outputCap := cap(q.outputQueue)

	if inputCap > 0 {
		inputUsage = float64(inputLen) / float64(inputCap) * 100
	}
	if outputCap > 0 {
		outputUsage = float64(outputLen) / float64(outputCap) * 100
	}

	return
}
