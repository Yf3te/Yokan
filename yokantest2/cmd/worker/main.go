package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"yokantest2/internal/api"
	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/internal/proxygateway"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"
	tqhandlers "yokantest2/internal/taskqueue/handlers"
	"yokantest2/internal/utils"
)

// activeTaskCount 活跃任务计数（用于优雅关闭和健康检查）
var activeTaskCount int64

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("======================================")
	log.Println("Yokan Worker 进程启动中...")
	log.Println("======================================")

	// 1. 初始化全局配置
	if err := initGlobalConfig(); err != nil {
		log.Printf("⚠️ 初始化全局配置失败: %v", err)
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

	// 2. 初始化数据库（使用共享配置）
	dbCfg := database.DefaultDBConfig()
	db, err := database.Connect(dbCfg)
	if err != nil {
		log.Fatalf("❌ 数据库初始化失败: %v", err)
	}
	log.Println("✅ 数据库连接成功")

	if _, err := database.ApplyConnectionPoolConfig(db, database.WorkerConnectionPoolConfig()); err != nil {
		log.Fatalf("❌ Worker 数据库连接池配置失败: %v", err)
	}
	log.Println("✅ Worker 连接池配置完成")

	// Worker 迁移自身会处理的异步任务表，避免独立 worker 首次启动时缺表
	if err := database.AutoMigrate(db,
		&models.AttackChain{},
		&models.AttackModule{},
		&models.AttackModuleTool{},
		&models.AttackExecution{},
		&models.AttackExecutionStep{},
		&models.Tool{},
		&models.AsyncTask{},
		&models.SubdomainQueryResult{},
		&models.FileLeakScanTask{},
		&models.FileLeakResult{},
		&models.FileLeakDiscoveredRoute{},
		&models.FileLeakDict{},
		&models.SensitiveInfo{},
	); err != nil {
		log.Printf("⚠️ 数据库迁移警告: %v", err)
	}

	// 3. 初始化 Redis + asynq
	log.Println("正在初始化 Redis + asynq...")
	redisOpt := taskqueue.GetRedisOpt()
	redisCfg := taskqueue.RedisConfig{Addr: redisOpt.Addr, Password: redisOpt.Password, DB: redisOpt.DB}
	if err := taskqueue.InitTaskStore(redisCfg); err != nil {
		log.Fatalf("❌ Redis 初始化失败: %v", err)
	}
	log.Println("✅ Redis 连接成功")

	// 4. 创建 AttackChainExecutor
	toolService := services.NewToolService(db)
	executor := services.NewAttackChainExecutor(db, toolService)
	executor.TaskClient = taskqueue.NewTaskClient(redisOpt)
	defer executor.TaskClient.Close()
	log.Println("✅ AttackChainExecutor 初始化成功")

	// 5. 创建 asynq Worker 服务
	concurrency := 10
	if envConc := os.Getenv("WORKER_CONCURRENCY"); envConc != "" {
		if n, err := fmt.Sscanf(envConc, "%d", &concurrency); n == 1 && err == nil {
			log.Printf("📋 Worker 并发数从环境变量读取: %d", concurrency)
		}
	}

	taskServer := taskqueue.NewTaskServer(redisOpt, concurrency)

	// 注册 handlers
	taskServer.RegisterHandler(taskqueue.TypeFingerprintBatch,
		tqhandlers.NewFingerprintBatchHandler(db, nil))
	taskServer.RegisterHandler(taskqueue.TypeAttackChain,
		tqhandlers.NewAttackChainWorker(executor, db))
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
	log.Println("✅ asynq Worker handlers 注册完成")

	// 6. 启动健康检查 HTTP 端点（TODO 3）
	healthPort := os.Getenv("WORKER_HEALTH_PORT")
	if healthPort == "" {
		healthPort = "8693"
	}
	startHealthServer(healthPort)

	// 7. 启动 asynq server
	go func() {
		log.Println("🚀 asynq Worker 服务启动...")
		if err := taskServer.Start(); err != nil {
			log.Fatalf("❌ asynq Worker 启动失败: %v", err)
		}
	}()

	log.Println("======================================")
	log.Println("✅ Yokan Worker 进程启动完成")
	log.Printf("   - 健康检查: http://0.0.0.0:%s/healthz", healthPort)
	log.Println("   - 消费 Redis 任务队列")
	log.Println("   - 支持断点续传")
	log.Println("======================================")

	// 8. 监听 SIGINT/SIGTERM，优雅关闭（TODO 7: 去掉硬等待）
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("正在优雅关闭 Worker...")

	// 先停止接收新任务（asynq Shutdown 会等待 in-flight 任务完成）
	taskServer.Shutdown()

	// 停止 executor 清理例程
	executor.StopCleanup()
	executor.StopBatchFlush()

	// 等待活跃任务归零（最多等 60 秒）
	deadline := time.After(60 * time.Second)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		active := atomic.LoadInt64(&activeTaskCount)
		if active <= 0 {
			log.Println("✅ 所有活跃任务已完成")
			break
		}
		select {
		case <-deadline:
			log.Printf("⚠️ 关闭超时，仍有 %d 个活跃任务未完成，强制退出", active)
			goto done
		case <-ticker.C:
			log.Printf("⏳ 等待 %d 个活跃任务完成...", active)
		}
	}
done:
	log.Println("✅ Worker 进程已优雅关闭")
}

// startHealthServer 启动轻量健康检查 HTTP 服务（TODO 3）
func startHealthServer(port string) {
	mux := http.NewServeMux()
	startTime := time.Now()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		active := atomic.LoadInt64(&activeTaskCount)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":       "ok",
			"uptime":       time.Since(startTime).String(),
			"active_tasks": active,
			"time":         time.Now().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		// readiness: 只要 Redis 可用就算 ready
		rdb := taskqueue.GetRedisClient()
		if rdb == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(map[string]string{"status": "not_ready", "reason": "redis_unavailable"})
			return
		}
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
	})

	go func() {
		addr := "0.0.0.0:" + port
		log.Printf("🏥 健康检查服务启动: http://%s/healthz", addr)
		if err := http.ListenAndServe(addr, mux); err != nil {
			log.Printf("⚠️ 健康检查服务启动失败: %v", err)
		}
	}()
}

// initGlobalConfig 初始化全局配置文件
func initGlobalConfig() error {
	configFile := "data/global-config.json"

	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		if err := os.MkdirAll("data", 0755); err != nil {
			return err
		}
		defaultConfig := map[string]interface{}{
			"redis": map[string]interface{}{
				"addr":     "127.0.0.1:10090",
				"password": "@DJWIudwia.!bdwi*@@",
				"db":       0,
			},
		}
		data, _ := json.MarshalIndent(defaultConfig, "", "  ")
		return os.WriteFile(configFile, data, 0644)
	}
	return nil
}
