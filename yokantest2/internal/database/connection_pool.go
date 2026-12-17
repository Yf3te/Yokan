package database

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"runtime"
	"sync"
	"time"

	"gorm.io/gorm"
)

// ConnectionPoolConfig 数据库连接池配置
type ConnectionPoolConfig struct {
	// 基础配置
	MaxOpenConns    int           // 最大打开连接数
	MaxIdleConns    int           // 最大空闲连接数
	ConnMaxLifetime time.Duration // 连接最大生命周期
	ConnMaxIdleTime time.Duration // 空闲连接最大生命周期

	// 监控配置
	EnableMonitoring bool          // 是否启用监控
	MonitorInterval  time.Duration // 监控间隔
}

// ConnectionPoolMonitor 连接池监控器
type ConnectionPoolMonitor struct {
	db              *gorm.DB
	sqlDB           *sql.DB
	config          *ConnectionPoolConfig
	stopChan        chan struct{}
	wg              sync.WaitGroup
	stats           ConnectionPoolStats
	statsMutex      sync.RWMutex
	alertThresholds AlertThresholds
	lastWaitCount   int64
}

// ConnectionPoolStats 连接池统计信息
type ConnectionPoolStats struct {
	// 当前状态
	OpenConnections   int           // 当前打开的连接数
	InUse             int           // 正在使用的连接数
	Idle              int           // 空闲连接数
	WaitCount         int64         // 等待连接的总次数
	WaitDuration      time.Duration // 等待连接的总时间
	MaxIdleClosed     int64         // 因超过最大空闲时间而关闭的连接数
	MaxLifetimeClosed int64         // 因超过最大生命周期而关闭的连接数

	// 历史统计
	LastUpdateTime time.Time     // 最后更新时间
	PeakOpenConns  int           // 峰值打开连接数
	PeakInUseConns int           // 峰值使用中连接数
	TotalWaitCount int64         // 累计等待次数
	TotalWaitTime  time.Duration // 累计等待时间
}

// AlertThresholds 告警阈值
type AlertThresholds struct {
	MaxOpenConnsPercent float64 // 最大打开连接数百分比阈值 (默认80%)
	MaxIdleConnsPercent float64 // 最大空闲连接数百分比阈值 (默认90%)
	AvgWaitTimeMs       float64 // 平均等待时间阈值(毫秒) (默认100ms)
	WaitCountPerSecond  float64 // 每秒等待次数阈值 (默认10次)
}

// DefaultConnectionPoolConfig 返回默认的连接池配置
func DefaultConnectionPoolConfig() *ConnectionPoolConfig {
	return &ConnectionPoolConfig{
		MaxOpenConns:     20,
		MaxIdleConns:     10,
		ConnMaxLifetime:  30 * time.Minute, // 30分钟（避免长时间连接导致的问题）
		ConnMaxIdleTime:  10 * time.Minute, // 10分钟（及时释放空闲连接）
		EnableMonitoring: true,
		MonitorInterval:  30 * time.Second, // 30秒监控一次
	}
}

// WorkerConnectionPoolConfig Worker 进程专用配置，确保与 Server 总预算相容
func WorkerConnectionPoolConfig() *ConnectionPoolConfig {
	return &ConnectionPoolConfig{
		MaxOpenConns:     20,
		MaxIdleConns:     10,
		ConnMaxLifetime:  15 * time.Minute,
		ConnMaxIdleTime:  5 * time.Minute,
		EnableMonitoring: true,
		MonitorInterval:  30 * time.Second,
	}
}

// LightweightConnectionPoolConfig 轻量级配置（用于脚本/工具）
func LightweightConnectionPoolConfig() *ConnectionPoolConfig {
	return &ConnectionPoolConfig{
		MaxOpenConns:     10,
		MaxIdleConns:     5,
		ConnMaxLifetime:  10 * time.Minute,
		ConnMaxIdleTime:  5 * time.Minute,
		EnableMonitoring: false,
		MonitorInterval:  0,
	}
}

// HighPerformanceConnectionPoolConfig 高性能配置（用于大规模扫描）
func HighPerformanceConnectionPoolConfig() *ConnectionPoolConfig {
	cpuCount := runtime.NumCPU()
	maxOpenConns := cpuCount * 8 // 更激进的配置
	if maxOpenConns < 50 {
		maxOpenConns = 50
	}
	if maxOpenConns > 200 {
		maxOpenConns = 200
	}

	return &ConnectionPoolConfig{
		MaxOpenConns:     maxOpenConns,
		MaxIdleConns:     maxOpenConns / 2,
		ConnMaxLifetime:  60 * time.Minute, // 更长的生命周期
		ConnMaxIdleTime:  15 * time.Minute,
		EnableMonitoring: true,
		MonitorInterval:  15 * time.Second, // 更频繁的监控
	}
}

// ApplyConnectionPoolConfig 应用连接池配置到GORM数据库
func ApplyConnectionPoolConfig(db *gorm.DB, config *ConnectionPoolConfig) (*ConnectionPoolMonitor, error) {
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("获取sql.DB失败: %w", err)
	}

	// 应用配置
	sqlDB.SetMaxOpenConns(config.MaxOpenConns)
	sqlDB.SetMaxIdleConns(config.MaxIdleConns)
	sqlDB.SetConnMaxLifetime(config.ConnMaxLifetime)
	sqlDB.SetConnMaxIdleTime(config.ConnMaxIdleTime)

	log.Printf("🔧 [数据库连接池] 配置已应用:")
	log.Printf("   MaxOpenConns: %d", config.MaxOpenConns)
	log.Printf("   MaxIdleConns: %d", config.MaxIdleConns)
	log.Printf("   ConnMaxLifetime: %v", config.ConnMaxLifetime)
	log.Printf("   ConnMaxIdleTime: %v", config.ConnMaxIdleTime)

	// 创建监控器
	monitor := &ConnectionPoolMonitor{
		db:       db,
		sqlDB:    sqlDB,
		config:   config,
		stopChan: make(chan struct{}),
		alertThresholds: AlertThresholds{
			MaxOpenConnsPercent: 80.0,
			MaxIdleConnsPercent: 90.0,
			AvgWaitTimeMs:       100.0,
			WaitCountPerSecond:  10.0,
		},
	}

	// 启动监控（如果启用）
	if config.EnableMonitoring {
		monitor.Start()
		log.Printf("✅ [数据库连接池] 监控已启动 (间隔: %v)", config.MonitorInterval)
	}

	return monitor, nil
}

// Start 启动连接池监控
func (m *ConnectionPoolMonitor) Start() {
	m.wg.Add(1)
	go m.monitorLoop()
}

// Stop 停止连接池监控
func (m *ConnectionPoolMonitor) Stop() {
	close(m.stopChan)
	m.wg.Wait()
	log.Println("✅ [数据库连接池] 监控已停止")
}

// monitorLoop 监控循环
func (m *ConnectionPoolMonitor) monitorLoop() {
	defer m.wg.Done()

	ticker := time.NewTicker(m.config.MonitorInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.collectStats()
			m.checkAlerts()
		case <-m.stopChan:
			return
		}
	}
}

// collectStats 收集连接池统计信息
func (m *ConnectionPoolMonitor) collectStats() {
	stats := m.sqlDB.Stats()

	m.statsMutex.Lock()
	defer m.statsMutex.Unlock()

	// 更新当前状态
	m.stats.OpenConnections = stats.OpenConnections
	m.stats.InUse = stats.InUse
	m.stats.Idle = stats.Idle
	m.stats.WaitCount = stats.WaitCount
	m.stats.WaitDuration = stats.WaitDuration
	m.stats.MaxIdleClosed = stats.MaxIdleClosed
	m.stats.MaxLifetimeClosed = stats.MaxLifetimeClosed
	m.stats.LastUpdateTime = time.Now()

	// 更新峰值
	if stats.OpenConnections > m.stats.PeakOpenConns {
		m.stats.PeakOpenConns = stats.OpenConnections
	}
	if stats.InUse > m.stats.PeakInUseConns {
		m.stats.PeakInUseConns = stats.InUse
	}

	// 更新累计统计
	m.stats.TotalWaitCount = stats.WaitCount
	m.stats.TotalWaitTime = stats.WaitDuration
}

// checkAlerts 检查告警条件
func (m *ConnectionPoolMonitor) checkAlerts() {
	m.statsMutex.RLock()
	stats := m.stats
	m.statsMutex.RUnlock()

	// 检查打开连接数是否接近上限
	openConnsPercent := float64(stats.OpenConnections) / float64(m.config.MaxOpenConns) * 100
	if openConnsPercent >= m.alertThresholds.MaxOpenConnsPercent {
		log.Printf("⚠️ [数据库连接池] 打开连接数接近上限: %d/%d (%.1f%%)",
			stats.OpenConnections, m.config.MaxOpenConns, openConnsPercent)
	}

	// 检查空闲连接数是否超过配置。达到 MaxIdleConns 是正常池化状态，不应刷屏告警。
	if stats.Idle > m.config.MaxIdleConns {
		idleConnsPercent := float64(stats.Idle) / float64(m.config.MaxIdleConns) * 100
		log.Printf("⚠️ [数据库连接池] 空闲连接数超过配置: %d/%d (%.1f%%), 考虑减少MaxIdleConns",
			stats.Idle, m.config.MaxIdleConns, idleConnsPercent)
	}

	// 检查平均等待时间
	if stats.WaitCount > 0 {
		avgWaitTimeMs := float64(stats.WaitDuration.Milliseconds()) / float64(stats.WaitCount)
		if avgWaitTimeMs >= m.alertThresholds.AvgWaitTimeMs {
			log.Printf("⚠️ [数据库连接池] 平均等待时间过长: %.2f ms, 考虑增加MaxOpenConns",
				avgWaitTimeMs)
		}
	}

	// 检查等待频率
	if m.config.MonitorInterval > 0 {
		waitCountPerSecond := float64(stats.WaitCount-m.lastWaitCount) / m.config.MonitorInterval.Seconds()
		if waitCountPerSecond >= m.alertThresholds.WaitCountPerSecond {
			log.Printf("⚠️ [数据库连接池] 等待频率过高: %.2f 次/秒, 考虑增加MaxOpenConns",
				waitCountPerSecond)
		}
		m.lastWaitCount = stats.WaitCount
	}
}

// GetStats 获取连接池统计信息
func (m *ConnectionPoolMonitor) GetStats() ConnectionPoolStats {
	m.statsMutex.RLock()
	defer m.statsMutex.RUnlock()
	return m.stats
}

// PrintStats 打印连接池统计信息
func (m *ConnectionPoolMonitor) PrintStats() {
	stats := m.GetStats()

	log.Println("📊 [数据库连接池] 统计信息:")
	log.Printf("   当前打开连接: %d/%d", stats.OpenConnections, m.config.MaxOpenConns)
	log.Printf("   正在使用: %d", stats.InUse)
	log.Printf("   空闲连接: %d/%d", stats.Idle, m.config.MaxIdleConns)
	log.Printf("   峰值打开连接: %d", stats.PeakOpenConns)
	log.Printf("   峰值使用连接: %d", stats.PeakInUseConns)
	log.Printf("   等待次数: %d", stats.WaitCount)
	log.Printf("   等待总时间: %v", stats.WaitDuration)

	if stats.WaitCount > 0 {
		avgWaitTime := stats.WaitDuration / time.Duration(stats.WaitCount)
		log.Printf("   平均等待时间: %v", avgWaitTime)
	}

	log.Printf("   因超时关闭(空闲): %d", stats.MaxIdleClosed)
	log.Printf("   因超时关闭(生命周期): %d", stats.MaxLifetimeClosed)
	log.Printf("   最后更新时间: %v", stats.LastUpdateTime.Format("2006-01-02 15:04:05"))
}

// GetStatsJSON 获取JSON格式的统计信息
func (m *ConnectionPoolMonitor) GetStatsJSON() map[string]interface{} {
	stats := m.GetStats()

	result := map[string]interface{}{
		"current": map[string]interface{}{
			"open_connections": stats.OpenConnections,
			"in_use":           stats.InUse,
			"idle":             stats.Idle,
			"max_open_conns":   m.config.MaxOpenConns,
			"max_idle_conns":   m.config.MaxIdleConns,
		},
		"peak": map[string]interface{}{
			"open_connections": stats.PeakOpenConns,
			"in_use":           stats.PeakInUseConns,
		},
		"wait": map[string]interface{}{
			"count":    stats.WaitCount,
			"duration": stats.WaitDuration.String(),
		},
		"closed": map[string]interface{}{
			"max_idle_closed":     stats.MaxIdleClosed,
			"max_lifetime_closed": stats.MaxLifetimeClosed,
		},
		"last_update": stats.LastUpdateTime.Format(time.RFC3339),
	}

	if stats.WaitCount > 0 {
		avgWaitTime := stats.WaitDuration / time.Duration(stats.WaitCount)
		result["wait"].(map[string]interface{})["avg_duration"] = avgWaitTime.String()
	}

	return result
}

// HealthCheck 健康检查
func (m *ConnectionPoolMonitor) HealthCheck() (bool, string) {
	// 测试数据库连接
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := m.sqlDB.PingContext(ctx); err != nil {
		return false, fmt.Sprintf("数据库连接失败: %v", err)
	}

	// 检查连接池状态
	stats := m.GetStats()

	// 检查是否有可用连接
	if stats.OpenConnections >= m.config.MaxOpenConns && stats.Idle == 0 {
		return false, "连接池已满且无空闲连接"
	}

	// 检查等待时间是否过长
	if stats.WaitCount > 0 {
		avgWaitTime := stats.WaitDuration / time.Duration(stats.WaitCount)
		if avgWaitTime > 1*time.Second {
			return false, fmt.Sprintf("平均等待时间过长: %v", avgWaitTime)
		}
	}

	return true, "连接池健康"
}

// SetAlertThresholds 设置告警阈值
func (m *ConnectionPoolMonitor) SetAlertThresholds(thresholds AlertThresholds) {
	m.statsMutex.Lock()
	defer m.statsMutex.Unlock()
	m.alertThresholds = thresholds
}

// GetAlertThresholds 获取告警阈值
func (m *ConnectionPoolMonitor) GetAlertThresholds() AlertThresholds {
	m.statsMutex.RLock()
	defer m.statsMutex.RUnlock()
	return m.alertThresholds
}
