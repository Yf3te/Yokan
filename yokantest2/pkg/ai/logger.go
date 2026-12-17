package ai

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

// 日志级别
const (
	DEBUG = iota
	INFO
	WARN
	ERROR
	FATAL
)

// 日志级别名称
var levelNames = []string{
	"DEBUG",
	"INFO",
	"WARN",
	"ERROR",
	"FATAL",
}

// Logger 是一个简单的日志记录器
type Logger struct {
	mu     sync.Mutex
	level  int
	output io.Writer
	logger *log.Logger
}

// NewLogger 创建一个新的日志记录器
func NewLogger(level int) *Logger {
	if level < DEBUG || level > FATAL {
		level = INFO // 默认为INFO级别
	}

	return &Logger{
		level:  level,
		output: os.Stdout,
		logger: log.New(os.Stdout, "", log.LstdFlags),
	}
}

// SetOutput 设置日志输出
func (l *Logger) SetOutput(output io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.output = output
	l.logger = log.New(output, "", log.LstdFlags)
}

// SetLevel 设置日志级别
func (l *Logger) SetLevel(level int) {
	if level >= DEBUG && level <= FATAL {
		l.level = level
	}
}

// log 记录日志
func (l *Logger) log(level int, format string, v ...interface{}) {
	if level < l.level {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// 构建日志前缀
	prefix := fmt.Sprintf("[%s][%s] ", time.Now().Format("2006-01-02 15:04:05"), levelNames[level])

	// 构建日志消息
	msg := fmt.Sprintf(format, v...)

	// 记录日志
	l.logger.Printf("%s%s", prefix, msg)

	// 如果是FATAL级别，程序退出
	if level == FATAL {
		os.Exit(1)
	}
}

// Debug 记录调试级别的日志
func (l *Logger) Debug(format string, v ...interface{}) {
	l.log(DEBUG, format, v...)
}

// Info 记录信息级别的日志
func (l *Logger) Info(format string, v ...interface{}) {
	l.log(INFO, format, v...)
}

// Warn 记录警告级别的日志
func (l *Logger) Warn(format string, v ...interface{}) {
	l.log(WARN, format, v...)
}

// Error 记录错误级别的日志
func (l *Logger) Error(format string, v ...interface{}) {
	l.log(ERROR, format, v...)
}

// Fatal 记录致命错误级别的日志并退出程序
func (l *Logger) Fatal(format string, v ...interface{}) {
	l.log(FATAL, format, v...)
}
