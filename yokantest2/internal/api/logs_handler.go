package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
)

// LogEntry 日志条目
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	Source    string `json:"source,omitempty"`
	Kind      string `json:"kind,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	Stage     string `json:"stage,omitempty"`
	Target    string `json:"target,omitempty"`
}

// LogsHandler 日志处理器
type LogsHandler struct {
	logBuffer []LogEntry
	mu        sync.RWMutex
	maxLines  int
}

var globalLogsHandler *LogsHandler

// NewLogsHandler 创建日志处理器（单例），并接管 os.Stdout / os.Stderr
func NewLogsHandler() *LogsHandler {
	if globalLogsHandler != nil {
		return globalLogsHandler
	}

	h := &LogsHandler{
		logBuffer: make([]LogEntry, 0, 2000),
		maxLines:  2000,
	}
	globalLogsHandler = h

	// 先保存真实的终端 fd，后续 echo 用（必须在接管前保存）
	origStderr := os.Stderr
	origStdout := os.Stdout

	lw := &LogWriter{handler: h, echo: origStderr}

	// 1. 重定向 log 包（log.Printf / log.Println 等）
	log.SetOutput(lw)
	// 不覆盖调用方的 log.SetFlags，保留原有格式

	// 2. 接管 os.Stderr（fmt.Fprintf(os.Stderr,...) / Gin 错误输出等）
	if r, w, err := os.Pipe(); err == nil {
		os.Stderr = w
		go func() {
			scanner := bufio.NewScanner(r)
			scanner.Buffer(make([]byte, 256*1024), 256*1024)
			for scanner.Scan() {
				line := scanner.Text()
				if line == "" {
					continue
				}
				lw.addEntry(line, "stderr")
				fmt.Fprintln(origStderr, line) // 回显到真实终端
			}
		}()
	}

	// 3. 接管 os.Stdout（fmt.Printf / fmt.Println 等）
	if r, w, err := os.Pipe(); err == nil {
		os.Stdout = w
		go func() {
			scanner := bufio.NewScanner(r)
			scanner.Buffer(make([]byte, 256*1024), 256*1024)
			for scanner.Scan() {
				line := scanner.Text()
				if line == "" {
					continue
				}
				lw.addEntry(line, "stdout")
				fmt.Fprintln(origStdout, line) // 回显到真实终端
			}
		}()
	}

	return h
}

// AddLog 手动添加一条日志（供其他模块调用）
func AddLog(level, source, msg string) {
	if globalLogsHandler == nil {
		return
	}
	entry := LogEntry{
		Timestamp: time.Now().Format("2006-01-02 15:04:05"),
		Level:     level,
		Message:   msg,
		Source:    source,
	}
	globalLogsHandler.mu.Lock()
	globalLogsHandler.logBuffer = append(globalLogsHandler.logBuffer, entry)
	if len(globalLogsHandler.logBuffer) > globalLogsHandler.maxLines {
		globalLogsHandler.logBuffer = globalLogsHandler.logBuffer[len(globalLogsHandler.logBuffer)-globalLogsHandler.maxLines:]
	}
	globalLogsHandler.mu.Unlock()
}

// StreamLogs HTTP 轮询接口，支持 ?since=N 增量拉取
func (h *LogsHandler) StreamLogs(c *gin.Context) {
	since := 0
	if s := c.Query("since"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			since = n
		}
	}

	h.mu.RLock()
	total := len(h.logBuffer)
	var slice []LogEntry
	if since < total {
		slice = make([]LogEntry, total-since)
		copy(slice, h.logBuffer[since:])
	} else {
		slice = []LogEntry{}
	}
	h.mu.RUnlock()

	c.JSON(200, gin.H{
		"success": true,
		"data":    slice,
		"total":   total,
	})
}

// StreamRuntimeLogs HTTP 轮询接口，展示 Redis task runtime 里的真实工具运行日志。
// 这些日志由 worker/API 任务处理器通过 taskqueue.AppendTaskEvent 写入，跨进程可见。
func (h *LogsHandler) StreamRuntimeLogs(c *gin.Context) {
	since := int64(0)
	if s := c.Query("since"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			since = n
		}
	}
	limit := int64(200)
	if s := c.Query("limit"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}

	rawEvents, total, err := taskqueue.GetTaskEventStream(since, limit)
	if err != nil {
		c.JSON(200, gin.H{
			"success": true,
			"data":    []LogEntry{},
			"total":   since,
			"message": err.Error(),
		})
		return
	}

	entries := make([]LogEntry, 0, len(rawEvents))
	for _, raw := range rawEvents {
		entry, ok := runtimeEventToLogEntry(raw)
		if ok {
			entries = append(entries, entry)
		}
	}

	c.JSON(200, gin.H{
		"success": true,
		"data":    entries,
		"total":   total,
	})
}

// GetLogStats 获取日志统计
func (h *LogsHandler) GetLogStats(c *gin.Context) {
	h.mu.RLock()
	logCount := len(h.logBuffer)
	h.mu.RUnlock()
	runtimeCount, _ := taskqueue.GetTaskEventStreamTotal()

	c.JSON(200, gin.H{
		"success":           true,
		"log_count":         logCount,
		"runtime_log_count": runtimeCount,
		"max_lines":         h.maxLines,
	})
}

func runtimeEventToLogEntry(raw json.RawMessage) (LogEntry, bool) {
	var event taskqueue.TaskRuntimeStreamEvent
	if err := json.Unmarshal(raw, &event); err != nil {
		return LogEntry{}, false
	}

	message := strings.TrimSpace(event.Message)
	if message == "" {
		message = strings.TrimSpace(event.Stage)
	}
	if message == "" {
		return LogEntry{}, false
	}

	level := strings.ToUpper(strings.TrimSpace(event.Level))
	if level == "" {
		level = "INFO"
	}
	ts := event.Timestamp
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}
	source := strings.TrimSpace(event.Stage)
	if source == "" {
		source = "runtime"
	}

	return LogEntry{
		Timestamp: time.UnixMilli(ts).Format("2006-01-02 15:04:05"),
		Level:     level,
		Message:   message,
		Source:    source,
		Kind:      "runtime",
		TaskID:    event.TaskID,
		Stage:     event.Stage,
		Target:    event.Target,
	}, true
}

// LogWriter 给 log 包使用的自定义 io.Writer
type LogWriter struct {
	handler *LogsHandler
	echo    *os.File // 原始 stderr（接管前保存），用于回显，避免递归
}

func (w *LogWriter) Write(p []byte) (n int, err error) {
	line := strings.TrimSpace(string(p))
	if line == "" {
		return len(p), nil
	}
	w.addEntry(line, "backend")
	// 写到原始终端，而非被接管的 os.Stderr，避免递归
	fmt.Fprintln(w.echo, line)
	return len(p), nil
}

// addEntry 解析日志级别并追加到缓冲
func (w *LogWriter) addEntry(line, source string) {
	// 🔥 过滤掉 /logs/stream 轮询请求的日志（避免刷屏）
	if strings.Contains(line, "/api/v1/logs/stream") ||
		strings.Contains(line, "/api/v1/logs/runtime") ||
		strings.Contains(line, "/api/v1/tasks/") {
		return
	}

	level := "INFO"
	upper := strings.ToUpper(line)
	switch {
	case strings.Contains(upper, "ERROR") || strings.Contains(upper, "FATAL") || strings.Contains(upper, "PANIC"):
		level = "ERROR"
	case strings.Contains(upper, "WARN"):
		level = "WARN"
	case strings.Contains(upper, "DEBUG"):
		level = "DEBUG"
	}

	entry := LogEntry{
		Timestamp: time.Now().Format("2006-01-02 15:04:05"),
		Level:     level,
		Message:   line,
		Source:    source,
	}

	h := w.handler
	h.mu.Lock()
	h.logBuffer = append(h.logBuffer, entry)
	if len(h.logBuffer) > h.maxLines {
		h.logBuffer = h.logBuffer[len(h.logBuffer)-h.maxLines:]
	}
	h.mu.Unlock()
}
