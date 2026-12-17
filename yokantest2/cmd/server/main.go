package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/term"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"yokantest2/internal/api"
	"yokantest2/internal/assets"
	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/internal/models/task"
	"yokantest2/internal/proxygateway"
	"yokantest2/internal/taskqueue"
	tqhandlers "yokantest2/internal/taskqueue/handlers"
	"yokantest2/internal/utils"
	"yokantest2/pkg/poccache"
)

type gzipResponseWriter struct {
	gin.ResponseWriter
	writer *gzip.Writer
}

func (g *gzipResponseWriter) Write(data []byte) (int, error) {
	return g.writer.Write(data)
}

func (g *gzipResponseWriter) WriteString(s string) (int, error) {
	return g.writer.Write([]byte(s))
}

func (g *gzipResponseWriter) Flush() {
	_ = g.writer.Flush()
	if flusher, ok := g.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func shouldSkipGzip(path string) bool {
	return strings.HasSuffix(path, "/incremental") ||
		strings.HasSuffix(path, "/stream") ||
		strings.HasSuffix(path, "/progress")
}

func gzipMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if shouldSkipGzip(c.Request.URL.Path) || !strings.Contains(c.GetHeader("Accept-Encoding"), "gzip") {
			c.Next()
			return
		}

		c.Header("Content-Encoding", "gzip")
		c.Header("Vary", "Accept-Encoding")
		c.Header("Content-Length", "")

		gz := gzip.NewWriter(c.Writer)
		defer gz.Close()

		gzw := &gzipResponseWriter{ResponseWriter: c.Writer, writer: gz}
		c.Writer = gzw
		c.Next()
	}
}

func embeddedWorkerEnabled() bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv("EMBEDDED_WORKER_ENABLED")))
	switch raw {
	case "", "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func performanceIndexStatements() []string {
	return []string{
		"CREATE INDEX IF NOT EXISTS idx_tasks_project_type_created_at ON tasks(project_id, type, created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_tasks_project_status_created_at ON tasks(project_id, status, created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_attack_executions_project_status_created_at ON attack_executions(project_id, status, created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_attack_executions_project_source_created_at ON attack_executions(project_id, source, created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_assets_type_priority_created_at ON assets(type, priority DESC, created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_assets_group_priority_created_at ON assets(\"group\", priority DESC, created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_assets_test_status_priority_created_at ON assets(test_status, priority DESC, created_at DESC)",
	}
}

func applyPerformanceIndexes(db *gorm.DB) error {
	var errs []error

	for _, stmt := range performanceIndexStatements() {
		if err := db.Exec(stmt).Error; err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", stmt, err))
		}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	return nil
}

// 初始化数据库连接
func initDatabase() (*gorm.DB, *database.ConnectionPoolMonitor, error) {
	// 使用固定的数据库连接信息
	dbHost := "127.0.0.1"
	dbPort := "9487"
	dbUser := "postgres"
	dbPassword := "d4a8d#48!ad64a64@486"
	dbName := "yokandb"

	// 从环境变量获取数据库连接参数(如果有设置)
	if envHost := os.Getenv("DB_HOST"); envHost != "" {
		dbHost = envHost
	}
	if envPort := os.Getenv("DB_PORT"); envPort != "" {
		dbPort = envPort
	}
	if envUser := os.Getenv("DB_USER"); envUser != "" {
		dbUser = envUser
	}
	if envPassword := os.Getenv("DB_PASSWORD"); envPassword != "" {
		dbPassword = envPassword
	}
	if envName := os.Getenv("DB_NAME"); envName != "" {
		dbName = envName
	}

	// 🔥 打印数据库连接信息（隐藏密码）
	log.Printf("📡 尝试连接数据库: host=%s port=%s user=%s dbname=%s", dbHost, dbPort, dbUser, dbName)

	dsn := fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		dbHost, dbPort, dbUser, dbPassword, dbName,
	)

	// 优化GORM配置以提升性能
	config := &gorm.Config{
		// 跳过默认事务，提升性能
		SkipDefaultTransaction: true,
		// 禁用外键约束检查，加速迁移
		DisableForeignKeyConstraintWhenMigrating: true,
		// 准备语句缓存
		PrepareStmt: database.PrepareStatementsEnabled(),
	}

	db, err := gorm.Open(postgres.Open(dsn), config)
	if err != nil {
		log.Printf("❌ 数据库连接失败: %v", err)
		log.Println("💡 请检查:")
		log.Println("   1. PostgreSQL 服务是否正在运行")
		log.Println("   2. 数据库 '" + dbName + "' 是否存在")
		log.Println("   3. 用户名/密码是否正确")
		log.Println("   4. 可通过环境变量设置: DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME")
		return nil, nil, err
	}

	// 🔥 显示连接的数据库信息（用于调试）
	var currentDB string
	db.Raw("SELECT current_database()").Scan(&currentDB)
	log.Printf("📌 后端已连接到数据库: %s (Host: %s)", currentDB, dbHost)

	// 🔥 使用优化的连接池配置模块
	poolConfig := database.DefaultConnectionPoolConfig()
	poolMonitor, err := database.ApplyConnectionPoolConfig(db, poolConfig)
	if err != nil {
		log.Printf("⚠️ 应用连接池配置失败: %v", err)
		poolMonitor = nil
	} else {
		// 打印初始统计信息
		poolMonitor.PrintStats()
	}

	// 检查是否需要执行数据库迁移
	skipMigration := os.Getenv("SKIP_MIGRATION")
	if skipMigration != "true" {
		log.Println("开始数据库模型迁移...")

		// 首先单独迁移指纹相关表（确保指纹功能可用）
		fingerprintModels := []interface{}{
			&models.FingerprintRule{},
			&models.FingerprintResult{},
		}

		log.Println("优先迁移指纹相关表...")
		for _, model := range fingerprintModels {
			err = database.AutoMigrate(db, model)
			if err != nil {
				log.Printf("❌ 迁移模型 %T 失败: %v", model, err)
			} else {
				log.Printf("✅ 成功迁移模型: %T", model)
			}
		}

		// 检查指纹表是否创建成功
		if !db.Migrator().HasTable(&models.FingerprintResult{}) {
			log.Println("⚠️ fingerprint_results 表不存在，使用SQL强制创建...")

			// 使用原始SQL创建表
			createFingerprintResultsSQL := `
			CREATE TABLE IF NOT EXISTS fingerprint_results (
				id SERIAL PRIMARY KEY,
				url VARCHAR(500) NOT NULL,
				ip VARCHAR(45),
				port INTEGER DEFAULT 0,
				protocol VARCHAR(10),
				title VARCHAR(200),
				status_code INTEGER DEFAULT 0,
				server VARCHAR(100),
				fingerprints TEXT,
				headers TEXT,
				body TEXT,
				screenshot VARCHAR(500),
				project_id INTEGER DEFAULT 0,
				task_id INTEGER DEFAULT 0,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				deleted_at TIMESTAMP NULL
			);`

			if err := db.Exec(createFingerprintResultsSQL).Error; err != nil {
				log.Printf("❌ SQL创建 fingerprint_results 表失败: %v", err)
			} else {
				log.Println("✅ SQL创建 fingerprint_results 表成功")
			}

			// 创建索引
			indexesSQL := []string{
				"CREATE INDEX IF NOT EXISTS idx_fingerprint_results_project_id ON fingerprint_results(project_id);",
				"CREATE INDEX IF NOT EXISTS idx_fingerprint_results_task_id ON fingerprint_results(task_id);",
				"CREATE INDEX IF NOT EXISTS idx_fingerprint_results_deleted_at ON fingerprint_results(deleted_at);",
			}

			for _, indexSQL := range indexesSQL {
				if err := db.Exec(indexSQL).Error; err != nil {
					log.Printf("⚠️ 创建索引失败: %v", err)
				}
			}
			log.Println("✅ fingerprint_results 索引创建完成")
		} else {
			log.Println("✅ fingerprint_results 表已存在")
		}

		if !db.Migrator().HasTable(&models.FingerprintRule{}) {
			log.Println("⚠️ fingerprint_rules 表不存在，使用SQL强制创建...")

			// 使用原始SQL创建表
			createFingerprintRulesSQL := `
			CREATE TABLE IF NOT EXISTS fingerprint_rules (
				id SERIAL PRIMARY KEY,
				name VARCHAR(100) NOT NULL,
				category VARCHAR(50) NOT NULL,
				version VARCHAR(50),
				description VARCHAR(500),
				author VARCHAR(100),
				references TEXT,
				rules TEXT NOT NULL,
				enabled BOOLEAN DEFAULT true,
				priority INTEGER DEFAULT 1,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				deleted_at TIMESTAMP NULL
			);`

			if err := db.Exec(createFingerprintRulesSQL).Error; err != nil {
				log.Printf("❌ SQL创建 fingerprint_rules 表失败: %v", err)
			} else {
				log.Println("✅ SQL创建 fingerprint_rules 表成功")
			}

			// 创建索引
			indexesSQL := []string{
				"CREATE INDEX IF NOT EXISTS idx_fingerprint_rules_category ON fingerprint_rules(category);",
				"CREATE INDEX IF NOT EXISTS idx_fingerprint_rules_enabled ON fingerprint_rules(enabled);",
				"CREATE INDEX IF NOT EXISTS idx_fingerprint_rules_deleted_at ON fingerprint_rules(deleted_at);",
			}

			for _, indexSQL := range indexesSQL {
				if err := db.Exec(indexSQL).Error; err != nil {
					log.Printf("⚠️ 创建索引失败: %v", err)
				}
			}
			log.Println("✅ fingerprint_rules 索引创建完成")
		} else {
			log.Println("✅ fingerprint_rules 表已存在")
		}

		// 批量自动迁移所有模型（约束问题已彻底清理）
		otherModels := []interface{}{
			&assets.Project{},
			&task.Task{},
			&models.Tool{},
			&models.ExploitChain{},
			&models.ExploitChainStep{},
			&models.AttackChain{},
			&models.AttackModule{},
			&models.AttackModuleTool{},
			&models.AttackExecution{},
			&models.AttackExecutionStep{},
			&models.AttackChainResult{},
			&models.AttackChainExportJob{},
			&models.PocYaml{},
			// VulnerabilityPOC 已废弃，统一使用 PocYaml 表
			&models.POCScanTask{}, // 🔥 POC异步扫描任务
			&models.FingerprintRulePocMapping{},
			&models.FileLeakScanTask{},        // 🔥 文件泄露扫描任务
			&models.FileLeakResult{},          // 🔥 文件泄露扫描结果
			&models.FileLeakDiscoveredRoute{}, // 🔥 文件泄露路由/端点候选
			&models.FileLeakDict{},            // 🔥 文件泄露字典配置
			&models.SensitiveInfo{},           // 🔥 敏感信息发现结果
			&models.AIPentestProject{},
			&models.AIPentestProjectTarget{},
			&models.AIPentestExecution{},
			&models.AIPentestExecutionLog{},
			&models.AIPentestGraphNode{},
			&models.AIPentestGraphEdge{},
			&models.AIPentestEvidence{},
			&models.AIPentestAgentConfig{},
			&models.AIPentestMCPServer{},
			&models.AIPentestMCPTool{},
			&models.AIPentestSkill{},
			&models.AIPentestPrompt{},
			&models.AIPentestBlackboardFact{},
			&models.AIPentestBlackboardIntent{},
			&models.AIPentestBlackboardIntentSource{},
			&models.AIPentestBlackboardHint{},
			&models.AIPentestBlackboardSetting{},
			&assets.Asset{},
			&assets.AssetTag{},
			&assets.Company{},
			&assets.Domain{},
			&assets.IP{},
			&assets.Port{},
			&assets.URL{},
			&assets.Fingerprint{},
			&assets.Task{},
			&assets.Vulnerability{},
			&models.EngineConfig{},
			&models.AsyncTask{}, // 🔥 异步任务记录（asynq + Redis）
			&models.SubdomainQueryResult{},
		}

		log.Println("迁移其他模型...")

		// 🔥 数据库修复已移至独立工具: yokantest2/cmd/dbfix
		// 如果遇到数据库结构问题，请运行: cd yokantest2/cmd/dbfix && go run main.go
		log.Println("💡 提示: 如遇数据库结构问题，可运行独立修复工具: yokantest2/cmd/dbfix")

		// 约束清理完成后，让GORM正常处理所有模型
		log.Println("🔧 约束清理完成，开始正常迁移所有模型...")

		err = database.AutoMigrate(db, otherModels...)
		if err != nil {
			log.Printf("⚠️ 模型自动迁移失败，但保留数据库连接继续启动: %v", err)
		} else {
			log.Println("✅ 所有模型自动迁移完成")
		}

		// 在创建唯一索引之前，清理重复的工具名称
		if err := cleanDuplicateTools(db); err != nil {
			log.Printf("警告: 清理重复工具失败: %v", err)
		}

		// 🔥 为POC扫描任务表创建索引
		log.Println("检查POC扫描任务表索引...")
		if db.Migrator().HasTable(&models.POCScanTask{}) {
			// 创建性能优化索引
			indexStatements := []string{
				"CREATE INDEX IF NOT EXISTS idx_poc_scan_tasks_status ON poc_scan_tasks(status)",
				"CREATE INDEX IF NOT EXISTS idx_poc_scan_tasks_fingerprint ON poc_scan_tasks(fingerprint_result_id)",
				"CREATE INDEX IF NOT EXISTS idx_poc_scan_tasks_user ON poc_scan_tasks(user_id)",
				"CREATE INDEX IF NOT EXISTS idx_poc_scan_tasks_created_at ON poc_scan_tasks(created_at DESC)",
			}

			for _, stmt := range indexStatements {
				if err := db.Exec(stmt).Error; err != nil {
					log.Printf("⚠️ 创建索引失败: %v", err)
				}
			}
			log.Println("✅ POC扫描任务表索引检查完成")
		}

		// 🔥 assets 表由 assets.Asset 创建，不包含 group / test_status / priority 三列；
		// 这三列定义在 models.Asset 上，而对 models.Asset 的迁移原本只发生在 routes.go 里，
		// 时机晚于下面的 applyPerformanceIndexes，导致全新数据库首次启动时这三个热路径
		// 组合索引因列不存在而创建失败（第二次启动才会补上）。
		// 这里在建索引前单独补一次迁移。注意必须“单独调用”：把 &models.Asset{} 放进上面的
		// otherModels 同一个 AutoMigrate 调用里时，GORM 会因 assets 相关外键报错而提前中止，
		// 反而补不上这三列（已实测验证）。
		if err := database.AutoMigrate(db, &models.Asset{}); err != nil {
			log.Printf("⚠️ assets 表列迁移失败: %v", err)
		}

		log.Println("检查热路径组合索引...")
		if err := applyPerformanceIndexes(db); err != nil {
			log.Printf("⚠️ 创建热路径组合索引失败: %v", err)
		}
		log.Println("✅ 热路径组合索引检查完成")

		// 初始化攻击链相关数据表
		log.Println("初始化攻击链数据表...")
		if err := api.InitializeAttackChainTables(db); err != nil {
			log.Printf("⚠️ 攻击链数据表初始化失败（服务继续运行）: %v", err)
		} else {
			log.Println("✅ 攻击链数据表初始化完成")
		}

		// 检查并添加tasks表的新字段
		log.Println("检查tasks表结构...")
		if db.Migrator().HasTable(&task.Task{}) {
			// 检查targets字段是否存在
			if !db.Migrator().HasColumn(&task.Task{}, "targets") {
				log.Println("⚠️ tasks表缺少targets字段，正在添加...")
				if err := db.Exec("ALTER TABLE tasks ADD COLUMN targets TEXT").Error; err != nil {
					log.Printf("❌ 添加targets字段失败: %v", err)
				} else {
					log.Println("✅ 成功添加targets字段")
				}
			}

			// 检查config字段是否存在
			if !db.Migrator().HasColumn(&task.Task{}, "config") {
				log.Println("⚠️ tasks表缺少config字段，正在添加...")
				if err := db.Exec("ALTER TABLE tasks ADD COLUMN config TEXT").Error; err != nil {
					log.Printf("❌ 添加config字段失败: %v", err)
				} else {
					log.Println("✅ 成功添加config字段")
				}
			}

			log.Println("✅ tasks表结构检查完成")
		}

		log.Println("✅ 数据库模型迁移完成")
	} else {
		log.Println("⏭️  跳过数据库迁移（SKIP_MIGRATION=true）")
	}

	return db, poolMonitor, nil
}

// 🔥 数据库修复函数已移至独立工具: yokantest2/cmd/dbfix/main.go
// 如需修复数据库结构问题，请运行独立修复工具

// initNucleiIgnoreFile 初始化 nuclei-ignore 文件（如果不存在则创建空文件）
func initNucleiIgnoreFile() error {
	// 获取用户主目录
	homeDir, err := os.UserHomeDir()
	if err != nil {
		// 如果无法获取主目录，使用默认路径
		homeDir = "/root"
	}

	// 构建 nuclei 配置目录路径
	nucleiConfigDir := filepath.Join(homeDir, ".config", "nuclei")
	nucleiIgnoreFile := filepath.Join(nucleiConfigDir, ".nuclei-ignore")

	// 检查文件是否已存在
	if _, err := os.Stat(nucleiIgnoreFile); err == nil {
		// 文件已存在，不需要初始化
		return nil
	}

	// 确保目录存在
	if err := os.MkdirAll(nucleiConfigDir, 0755); err != nil {
		return fmt.Errorf("创建 nuclei 配置目录失败: %v", err)
	}

	// 创建空的 .nuclei-ignore 文件
	if err := os.WriteFile(nucleiIgnoreFile, []byte(""), 0644); err != nil {
		return fmt.Errorf("创建 .nuclei-ignore 文件失败: %v", err)
	}

	log.Printf("✅ 已创建 nuclei-ignore 文件: %s", nucleiIgnoreFile)
	return nil
}

// initGlobalConfig 初始化全局配置文件（如果不存在则创建默认配置）
func initGlobalConfig() error {
	configFile := "data/global-config.json"

	// 检查文件是否存在
	if _, err := os.Stat(configFile); err == nil {
		// 文件已存在，不需要初始化
		return nil
	}

	// 确保 data 目录存在
	if err := os.MkdirAll("data", 0755); err != nil {
		return fmt.Errorf("创建 data 目录失败: %v", err)
	}

	// 创建默认配置（不包含私人 API key）
	defaultConfig := map[string]interface{}{
		"app_collector": map[string]interface{}{
			"aldzs":      map[string]interface{}{},
			"qimai":      map[string]interface{}{"cookie": ""},
			"xiaolanben": map[string]interface{}{"cookie": ""},
		},
		"deepseek": map[string]interface{}{
			"api_key":  "",
			"base_url": "https://api.deepseek.com/v1/chat/completions",
		},
		"dns_enumeration": map[string]interface{}{
			"concurrency": 100,
			"enabled":     false,
		},
		"fingerprint_engine": map[string]interface{}{
			"auto_poc_scan":         true,
			"cache_expire_time":     3600,
			"case_sensitive":        false,
			"connect_timeout":       3,
			"enable_cache":          true,
			"enable_favicon_cache":  true,
			"enable_fuzzy_match":    true,
			"favicon_cache_size":    2000,
			"favicon_cache_ttl":     7200,
			"match_threshold":       80,
			"max_body_size":         2000,
			"max_redirects":         2,
			"max_workers":           100,
			"max_workers_limit":     200,
			"mode":                  "precise",
			"read_timeout":          5,
			"request_delay":         500,
			"request_timeout":       8,
			"retry_delay":           100,
			"retry_times":           1,
			"rule_match_workers":    100,
			"smart_index_enabled":   true,
			"smart_index_min_score": 3,
		},
		"fofa": map[string]interface{}{
			"api_key": "",
			"email":   "",
		},
		"github": map[string]interface{}{
			"token": "",
		},
		"global": map[string]interface{}{
			"default_timeout":        30,
			"delay_between_requests": 1000,
			"max_threads":            10,
			"retry_times":            3,
		},
		"hunter": map[string]interface{}{
			"api_key": "",
		},
		"port_scan": map[string]interface{}{
			"batch_size":      1000,
			"default_mode":    "top100",
			"default_threads": 200,
			"default_timeout": 2000,
			"max_threads":     500,
			"memory_limit_mb": 600,
		},
		"proxy": map[string]interface{}{
			"enabled":     false,
			"http_proxy":  "",
			"https_proxy": "",
		},
		"proxy_pool": map[string]interface{}{
			"enabled":                   false,
			"strategy":                  "round_robin",
			"rotation_interval_seconds": 60,
			"healthcheck_url":           "https://www.baidu.com",
			"timeout_ms":                5000,
			"apply_to": map[string]interface{}{
				"third_party_api": true,
				"target_probe":    true,
				"fingerprint":     true,
				"file_leak":       true,
				"subdomain":       true,
				"icp":             true,
			},
			"proxies": []interface{}{},
		},
		"quark": map[string]interface{}{
			"api_key": "",
		},
		"redis": map[string]interface{}{
			"addr":     "127.0.0.1:10090",
			"password": "@DJWIudwia.!bdwi*@@",
			"db":       0,
		},
		"shodan": map[string]interface{}{
			"api_key": "",
		},
		"subdomain_sources": map[string]interface{}{
			"alienvault": map[string]interface{}{
				"api_key": "",
			},
			"censys": map[string]interface{}{
				"api_id":     "",
				"api_secret": "",
			},
			"securitytrails": map[string]interface{}{
				"api_key": "",
			},
			"virustotal": map[string]interface{}{
				"api_key": "",
			},
			"zoomeye": map[string]interface{}{
				"api_key": "",
			},
		},
		"subsidiary": map[string]interface{}{
			"aiqicha": map[string]interface{}{
				"base_url": "",
				"cookie":   "",
				"token":    "",
			},
			"riskbird": map[string]interface{}{
				"base_url": "",
				"cookie":   "",
				"token":    "",
			},
			"fengbird": map[string]interface{}{
				"base_url": "",
				"cookie":   "",
				"token":    "",
			},
			"tianyancha": map[string]interface{}{
				"base_url": "",
				"cookie":   "",
				"token":    "",
				"tycid":    "",
			},
		},
		"tools": map[string]interface{}{
			"brute_force": map[string]interface{}{
				"concurrency": 10,
				"timeout":     5000,
			},
			"dns_resolve": map[string]interface{}{
				"concurrency": 20,
				"timeout":     5000,
			},
			"file_leak_scan": map[string]interface{}{
				"concurrency": 150,
				"timeout":     8000,
			},
			"icp_query": map[string]interface{}{
				"concurrency": 2,
				"timeout":     45000,
			},
			"nuclei_scan": map[string]interface{}{
				"concurrency": 25,
				"rate_limit":  150,
				"severity":    "critical,high,medium",
				"timeout":     300000,
			},
			"port_scan": map[string]interface{}{
				"concurrency":  200,
				"default_mode": "top100",
				"timeout":      3000,
			},
			"subdomain_collect": map[string]interface{}{
				"concurrency": 50,
				"timeout":     180000,
			},
			"subsidiary_query": map[string]interface{}{
				"concurrency":       5,
				"timeout":           30000,
				"max_depth":         5,
				"min_holding_ratio": 50,
			},
			"url_alive": map[string]interface{}{
				"concurrency": 200,
				"timeout":     10000,
			},
		},
		"zhipu": map[string]interface{}{
			"api_key":  "",
			"base_url": "https://open.bigmodel.cn/api/paas/v4/chat/completions",
		},
	}

	// 将配置写入文件
	configJSON, err := json.MarshalIndent(defaultConfig, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化默认配置失败: %v", err)
	}

	if err := os.WriteFile(configFile, configJSON, 0644); err != nil {
		return fmt.Errorf("写入配置文件失败: %v", err)
	}

	log.Printf("✅ 已创建默认配置文件: %s", configFile)
	return nil
}

func main() {
	// 🔥 最先初始化日志捕获，确保所有后续 log.*/fmt.* 输出都被 worker-logs 记录
	api.NewLogsHandler()

	// 设置日志格式
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("======================================")
	log.Println("Yokantest2服务器启动中...")
	log.Println("======================================")

	// 🔥 初始化 nuclei-ignore 文件（如果不存在则创建）
	if err := initNucleiIgnoreFile(); err != nil {
		log.Printf("⚠️ 初始化 nuclei-ignore 文件失败: %v", err)
		log.Println("Nuclei 功能可能受影响，但将尝试继续启动")
	}

	// 🔥 初始化全局配置文件（如果不存在则创建）
	if err := initGlobalConfig(); err != nil {
		log.Printf("⚠️ 初始化全局配置文件失败: %v", err)
		log.Println("将尝试继续启动，但某些功能可能不可用")
	}
	utils.InstallManagedHTTPDefaults()
	gatewayCtx, gatewayCancel := context.WithCancel(context.Background())
	defer gatewayCancel()
	if gateway, err := proxygateway.StartFromEnv(gatewayCtx, log.Default()); err != nil {
		log.Printf("⚠️ 代理池网关启动失败: %v", err)
	} else if gateway != nil {
		defer gateway.Close()
		log.Printf("✅ 代理池出口网关已启用: socks=%s http=%s", gateway.Status().SOCKSAddr, gateway.Status().HTTPAddr)
	}

	// 初始化数据库连接
	db, poolMonitor, err := initDatabase()
	if err != nil {
		log.Printf("警告: 数据库初始化失败: %v", err)
		log.Println("将使用内存模式运行")
		db = nil
		poolMonitor = nil
	} else {
		log.Println("数据库连接成功")
		// 在服务器关闭时停止连接池监控
		if poolMonitor != nil {
			defer poolMonitor.Stop()
		}
	}

	// 🔥 检查是否需要初始化管理员用户
	if db != nil && api.CheckNeedInitUser(db) {
		// 检查是否在 Docker 环境（通过环境变量 DOCKER_ENV 判断）
		dockerEnv := os.Getenv("DOCKER_ENV")
		adminUsername := os.Getenv("ADMIN_USERNAME")
		adminPassword := os.Getenv("ADMIN_PASSWORD")

		// 仅在 Docker 环境且环境变量存在时，使用自动创建
		if dockerEnv == "true" && adminUsername != "" && adminPassword != "" {
			// Docker 环境：使用环境变量自动创建管理员
			log.Println("🐳 检测到 Docker 环境，使用环境变量自动创建管理员账户...")
			if err := api.CreateDefaultUser(db, adminUsername, adminPassword); err != nil {
				log.Printf("❌ 创建管理员账户失败: %v", err)
				log.Fatal("无法启动服务器: 管理员账户创建失败")
			}
			log.Printf("✅ 管理员账户创建成功: %s", adminUsername)
		} else {
			// 本地环境：使用交互式输入（保持原有行为）
			initializeAdminUser(db)
		}
	}

	// 🔥 自动加载指纹规则文件
	if db != nil {
		autoLoadFingerprintRules(db)
	}

	// 🔥 初始化认证处理器
	authHandler := api.NewAuthHandler(db)
	log.Println("认证处理器初始化成功")

	// 初始化信息收集处理器
	infoGatheringHandler := api.NewInfoGatheringHandler(db)
	log.Println("信息收集处理器初始化成功")

	// 初始化项目处理器
	projectHandler := api.NewProjectHandler(db)
	log.Println("项目处理器初始化成功")

	// 🔥 初始化持久化POC缓存（异步同步，不阻塞启动）
	var pocCacheManager *poccache.PersistentCacheManager
	if db != nil {
		log.Println("======================================")
		log.Println("正在初始化POC持久化缓存...")
		log.Println("======================================")
		pocCacheManager = poccache.NewPersistentCacheManager(db)

		// 🔥 异步同步POC到缓存（避免阻塞服务器启动）
		go func() {
			log.Println("🔄 启动异步POC缓存同步...")
			if err := pocCacheManager.SyncAllPOCs(); err != nil {
				log.Printf("⚠️ POC缓存同步失败: %v", err)
				log.Println("⚠️ 扫描功能可能受影响，POC将在导入时增量同步")
			} else {
				stats := pocCacheManager.GetStats()
				log.Printf("✅ POC缓存同步完成: %v", stats)
			}
		}()

		log.Println("✅ POC缓存管理器初始化完成（后台同步中）")
		log.Println("======================================")
	} else {
		log.Println("⚠️ 数据库未连接，跳过POC缓存初始化")
	}

	// 🔥 初始化慢POC黑名单（已知会导致扫描hang的POC）
	log.Println("正在初始化慢POC黑名单...")
	blacklist := models.GetSlowPOCBlacklist()
	blacklist.Add("CVE-2023-25157") // SQL注入POC，需要30秒超时
	log.Println("✅ 慢POC黑名单初始化完成: [CVE-2023-25157]")
	log.Println("======================================")

	// 初始化Gin路由器
	log.Println("正在初始化Web服务器...")
	gin.SetMode(gin.ReleaseMode)
	// 🔥 将 gin 的输出重定向到已接管的 os.Stdout（此时已是 pipe 写端）
	gin.DefaultWriter = os.Stdout
	gin.DefaultErrorWriter = os.Stderr
	router := gin.New()
	// 跳过高频轮询接口，避免刷屏日志
	loggerMiddleware := gin.LoggerWithConfig(gin.LoggerConfig{Output: os.Stdout})
	router.Use(func(c *gin.Context) {
		path := c.Request.URL.Path
		if shouldSkipGzip(path) {
			c.Next()
			return
		}
		loggerMiddleware(c)
	})
	router.Use(gin.Recovery())
	router.Use(gzipMiddleware())

	// 注册路由 - 使用包含利用链的完整路由注册函数
	log.Println("注册API路由...")

	// 🔥 初始化 Redis + asynq 任务队列
	log.Println("======================================")
	log.Println("正在初始化 Redis + asynq 任务队列...")
	redisOpt := taskqueue.GetRedisOpt()
	redisCfg := taskqueue.RedisConfig{Addr: redisOpt.Addr, Password: redisOpt.Password, DB: redisOpt.DB}
	if err := taskqueue.InitTaskStore(redisCfg); err != nil {
		log.Printf("⚠️ Redis 任务存储初始化失败: %v", err)
		log.Println("⚠️ 异步任务队列不可用，阻塞型接口将无法正常工作")
	}
	taskClient := taskqueue.NewTaskClient(redisOpt)
	defer taskClient.Close()

	startEmbeddedWorker := embeddedWorkerEnabled()
	var taskServer *taskqueue.TaskServer
	if startEmbeddedWorker {
		workerConcurrency := 10
		if raw := strings.TrimSpace(os.Getenv("WORKER_CONCURRENCY")); raw != "" {
			if parsed, parseErr := strconv.Atoi(raw); parseErr == nil && parsed > 0 {
				workerConcurrency = parsed
			} else {
				log.Printf("⚠️ 无效的 WORKER_CONCURRENCY=%q，继续使用默认值 %d", raw, workerConcurrency)
			}
		}

		taskServer = taskqueue.NewTaskServer(redisOpt, workerConcurrency)
		// 注册 Worker handlers（攻击链 Worker 在 routes.go 中注册，因为 executor 在那里创建）
		taskServer.RegisterHandler(taskqueue.TypeFingerprintBatch,
			tqhandlers.NewFingerprintBatchHandler(db, nil))
		taskServer.RegisterHandler(taskqueue.TypePortScanSync,
			api.NewPortScanTaskHandler(db))
		taskServer.RegisterHandler(taskqueue.TypeHostCollision,
			api.NewHostCollisionTaskHandler(db))
		taskServer.RegisterHandler(taskqueue.TypeSubsidiaryQuery,
			api.NewSubsidiaryQueryTaskHandler(db))
		taskServer.RegisterHandler(taskqueue.TypeSubdomainQuery,
			tqhandlers.NewSubdomainQueryHandler(db))
		taskServer.RegisterHandler(taskqueue.TypeICPQuery,
			tqhandlers.NewICPQueryHandler(db))
		taskServer.RegisterHandler(taskqueue.TypeFileLeakScan,
			tqhandlers.NewFileLeakScanHandler(db))
		log.Printf("✅ asynq 任务队列初始化完成（内嵌 Worker 并发=%d）", workerConcurrency)
	} else {
		log.Println("✅ asynq 任务队列初始化完成（内嵌 Worker 已禁用，仅保留 API 入队能力）")
	}
	log.Println("======================================")

	api.RegisterRoutesWithProjectHandler(router, authHandler, infoGatheringHandler, projectHandler, db, taskClient, redisOpt, taskServer)

	// 🔥 所有 Worker 注册完毕后再启动 asynq Server
	if taskServer != nil {
		go func() {
			if err := taskServer.Start(); err != nil {
				log.Printf("⚠️ asynq Worker 启动失败: %v", err)
			}
		}()
	}

	// 注册POC相关路由
	// 注意:vulnerabilities路由已在routes.go中的RegisterRoutesWithProjectHandler中注册
	// 不再重复注册以避免路径冲突

	log.Println("所有API路由注册完成")

	// 检查关键路由
	log.Println("检查关键API路由...")

	// 添加路由调试信息
	log.Println("==== 注册的路由清单 ====")
	routes := router.Routes()
	for _, route := range routes {
		if route.Method == "POST" || route.Method == "GET" {
			log.Printf("%s %s", route.Method, route.Path)
		}
	}
	log.Println("======================")

	// 添加诊断路由（仅保留通用健康检查）
	router.GET("/api/v1/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status": "ok",
			"time":   time.Now().Format(time.RFC3339),
		})
	})

	// 启动HTTP服务器
	port := os.Getenv("PORT")
	if port == "" {
		port = "8692" // 🔥 默认使用8692端口,与Docker配置一致
	}

	// 🔥 支持通过环境变量配置监听地址
	// 默认监听 0.0.0.0（所有网络接口），支持局域网访问
	host := os.Getenv("SERVER_HOST")
	if host == "" {
		host = "0.0.0.0" // 默认监听所有接口，支持局域网访问
	}

	addr := host + ":" + port

	log.Printf("服务器启动在 http://%s:%s", host, port)
	log.Printf("本地访问: http://localhost:%s", port)
	log.Println("诊断API: http://localhost:" + port + "/api/v1/health")

	// 🔥 如果监听0.0.0.0，显示局域网访问提示
	if host == "0.0.0.0" {
		log.Println("======================================")
		log.Println("✅ 服务器监听所有网络接口 (0.0.0.0)")
		log.Println("✅ 支持通过局域网IP访问")
		log.Println("💡 局域网访问示例: http://你的IP:" + port)
		log.Println("💡 查看本机IP: ipconfig (Windows) 或 ifconfig (Linux/Mac)")
		log.Println("======================================")
	}

	// 🔥 配置HTTP服务器超时（支持大规模长时间扫描任务）
	srv := &http.Server{
		Addr:         addr,
		Handler:      router,
		ReadTimeout:  60 * time.Minute,  // 读取请求超时：1小时
		WriteTimeout: 60 * time.Minute,  // 写入响应超时：1小时（支持大量目标扫描）
		IdleTimeout:  120 * time.Second, // 空闲连接超时
	}

	// 优雅关闭
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("启动服务器失败: %v", err)
		}
	}()

	// 等待中断信号
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("正在关闭服务器...")

	// 🔥 先关闭 asynq Worker
	if taskServer != nil {
		taskServer.Shutdown()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("服务器强制关闭: %v", err)
	}

	log.Println("服务器已优雅关闭")
}

// cleanDuplicateTools 清理重复的工具名称
func cleanDuplicateTools(db *gorm.DB) error {
	if !db.Migrator().HasTable(&models.Tool{}) {
		log.Println("⏭️ tools 表不存在，跳过重复工具清理")
		return nil
	}

	log.Println("🧹 开始清理重复的工具名称...")

	// 查找重复的工具名称
	var duplicateNames []string
	err := db.Raw(`
		SELECT name 
		FROM tools 
		WHERE deleted_at IS NULL 
		GROUP BY name 
		HAVING COUNT(*) > 1
	`).Scan(&duplicateNames).Error

	if err != nil {
		return err
	}

	if len(duplicateNames) == 0 {
		log.Println("✅ 没有发现重复的工具名称")
		return nil
	}

	log.Printf("🔍 发现 %d 个重复的工具名称: %v", len(duplicateNames), duplicateNames)

	// 对于每个重复的名称，保留最新的记录，删除其他的
	for _, name := range duplicateNames {
		var tools []models.Tool
		err := db.Where("name = ? AND deleted_at IS NULL", name).
			Order("created_at DESC").
			Find(&tools).Error

		if err != nil {
			log.Printf("❌ 查询重复工具失败: %v", err)
			continue
		}

		if len(tools) <= 1 {
			continue
		}

		// 保留第一个（最新的），删除其他的
		keepTool := tools[0]
		deletedCount := 0

		for i := 1; i < len(tools); i++ {
			err := db.Delete(&tools[i]).Error
			if err != nil {
				log.Printf("❌ 删除重复工具失败: %v", err)
			} else {
				deletedCount++
			}
		}

		log.Printf("✅ 工具 '%s': 保留ID=%d，删除了%d个重复项", name, keepTool.ID, deletedCount)
	}

	log.Println("🧹 重复工具清理完成")
	return nil
}

// isStrongPassword 检查密码强度（至少8位，包含大小写字母、数字、特殊字符中的至少3种）
func isStrongPassword(password string) (bool, string) {
	if len(password) < 8 {
		return false, "密码长度至少8位"
	}

	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, c := range password {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case strings.ContainsRune("!@#$%^&*()_+-=[]{}|;':\",./<>?`~", c):
			hasSpecial = true
		}
	}

	count := 0
	if hasUpper {
		count++
	}
	if hasLower {
		count++
	}
	if hasDigit {
		count++
	}
	if hasSpecial {
		count++
	}

	if count < 3 {
		return false, "密码需包含大写字母、小写字母、数字、特殊字符中的至少3种"
	}

	return true, ""
}

// initializeAdminUser 交互式初始化管理员用户
func initializeAdminUser(db *gorm.DB) {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("")
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║           🎉 欢迎使用 Yokan 安全测试平台                   ║")
	fmt.Println("║           检测到新数据库，请创建管理员账户                 ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println("")

	// 输入用户名
	var username string
	for {
		fmt.Print("请输入管理员用户名 (默认: Yokadmin): ")
		input, _ := reader.ReadString('\n')
		username = strings.TrimSpace(input)
		if username == "" {
			username = "Yokadmin"
		}
		if len(username) >= 3 {
			break
		}
		fmt.Println("❌ 用户名至少需要3个字符，请重新输入")
	}

	// 输入密码（隐藏输入）
	fmt.Println("")
	fmt.Println("📋 密码要求：")
	fmt.Println("   • 长度至少8位")
	fmt.Println("   • 包含大写字母、小写字母、数字、特殊字符中的至少3种")
	fmt.Println("")

	var password string
	for {
		fmt.Print("请输入管理员密码: ")
		// 尝试使用隐藏输入
		if pwBytes, err := term.ReadPassword(int(syscall.Stdin)); err == nil {
			password = string(pwBytes)
			fmt.Println() // 换行
		} else {
			// 如果隐藏输入失败，使用普通输入
			input, _ := reader.ReadString('\n')
			password = strings.TrimSpace(input)
		}

		if ok, msg := isStrongPassword(password); ok {
			break
		} else {
			fmt.Printf("❌ %s，请重新输入\n", msg)
		}
	}

	// 确认密码
	for {
		fmt.Print("请再次输入密码确认: ")
		var confirmPassword string
		if pwBytes, err := term.ReadPassword(int(syscall.Stdin)); err == nil {
			confirmPassword = string(pwBytes)
			fmt.Println() // 换行
		} else {
			input, _ := reader.ReadString('\n')
			confirmPassword = strings.TrimSpace(input)
		}

		if confirmPassword == password {
			break
		}
		fmt.Println("❌ 两次输入的密码不一致，请重新输入密码")
		fmt.Print("请输入管理员密码: ")
		if pwBytes, err := term.ReadPassword(int(syscall.Stdin)); err == nil {
			password = string(pwBytes)
			fmt.Println()
		} else {
			input, _ := reader.ReadString('\n')
			password = strings.TrimSpace(input)
		}
		// 重新验证密码强度
		if ok, msg := isStrongPassword(password); !ok {
			fmt.Printf("❌ %s，请重新输入\n", msg)
			continue
		}
	}

	// 创建用户
	fmt.Println("")
	fmt.Println("正在创建管理员账户...")

	if err := api.CreateDefaultUser(db, username, password); err != nil {
		fmt.Printf("❌ 创建管理员账户失败: %v\n", err)
		fmt.Println("请检查数据库连接后重试")
		os.Exit(1)
	}

	fmt.Println("")
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║           ✅ 管理员账户创建成功！                          ║")
	fmt.Println("╠════════════════════════════════════════════════════════════╣")
	fmt.Printf("║   用户名: %-48s ║\n", username)
	fmt.Println("╠════════════════════════════════════════════════════════════╣")
	fmt.Println("║   请妥善保管您的登录凭据！                                 ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println("")
}

// autoLoadFingerprintRules 自动加载指纹规则文件
func autoLoadFingerprintRules(db *gorm.DB) {
	// 🔥 修复：使用实际存在的文件名
	fingerprintFile := "data/fingerprint_rules.json"

	// 检查文件是否存在
	if _, err := os.Stat(fingerprintFile); os.IsNotExist(err) {
		log.Printf("⚠️ 指纹规则文件不存在: %s", fingerprintFile)
		return
	}

	// 检查数据库中是否已有指纹规则
	var count int64
	if err := db.Model(&models.FingerprintRule{}).Count(&count).Error; err != nil {
		log.Printf("⚠️ 检查指纹规则数量失败: %v", err)
		return
	}

	// 如果已有指纹规则，跳过自动导入
	if count > 0 {
		log.Printf("✅ 数据库中已有 %d 条指纹规则，跳过自动导入", count)
		return
	}

	log.Println("======================================")
	log.Printf("📥 检测到空指纹库，开始自动导入: %s", fingerprintFile)
	log.Println("======================================")

	// 读取指纹文件
	content, err := os.ReadFile(fingerprintFile)
	if err != nil {
		log.Printf("❌ 读取指纹文件失败: %v", err)
		return
	}

	// 解析JSON文件
	var fingerprintData struct {
		Data []struct {
			Name        string `json:"名称"`
			Category    string `json:"分类"`
			Version     string `json:"版本"`
			Description string `json:"描述"`
			Author      string `json:"作者"`
			References  string `json:"参考链接"`
			Rules       string `json:"识别规则"`
		} `json:"data"`
	}

	if err := json.Unmarshal(content, &fingerprintData); err != nil {
		log.Printf("❌ 解析指纹文件失败: %v", err)
		return
	}

	if len(fingerprintData.Data) == 0 {
		log.Println("⚠️ 指纹文件中没有数据")
		return
	}

	log.Printf("📊 准备导入 %d 条指纹规则...", len(fingerprintData.Data))

	// 转换为数据库模型
	var rules []models.FingerprintRule
	parser := api.NewFingerprintImportHandler(db).Parser

	for _, item := range fingerprintData.Data {
		// 计算优先级
		priority := parser.CalculatePriority(item.Name, item.Category, 1)

		rule := models.FingerprintRule{
			Name:        item.Name,
			Category:    item.Category,
			Version:     item.Version,
			Description: item.Description,
			Author:      item.Author,
			References:  item.References,
			Rules:       item.Rules,
			Priority:    priority,
		}
		rules = append(rules, rule)
	}

	// 批量导入（每批1000条）
	batchSize := 1000
	successCount := 0
	failedCount := 0

	for i := 0; i < len(rules); i += batchSize {
		end := i + batchSize
		if end > len(rules) {
			end = len(rules)
		}

		batch := rules[i:end]
		if err := db.CreateInBatches(batch, len(batch)).Error; err != nil {
			log.Printf("❌ 批量导入失败 (批次 %d-%d): %v", i+1, end, err)
			failedCount += len(batch)
		} else {
			successCount += len(batch)
			log.Printf("✅ 成功导入批次 %d-%d (%d 条规则)", i+1, end, len(batch))
		}
	}

	log.Println("======================================")
	log.Printf("✅ 指纹规则自动导入完成！")
	log.Printf("   成功: %d 条", successCount)
	log.Printf("   失败: %d 条", failedCount)
	log.Printf("   总计: %d 条", len(rules))
	log.Println("======================================")
}
