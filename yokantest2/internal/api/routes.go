package api

import (
	"fmt"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/hibiken/asynq"

	"yokantest2/internal/auth"
	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"
	tqhandlers "yokantest2/internal/taskqueue/handlers"
	"yokantest2/pkg/poccache"

	"gorm.io/gorm"
)

// RegisterRoutesWithProjectHandler 注册所有API路由，包括项目处理器
func RegisterRoutesWithProjectHandler(router *gin.Engine, authHandler *auth.Handler, infoGatheringHandler *InfoGatheringHandler, projectHandler *ProjectHandler, db *gorm.DB, taskClient *taskqueue.TaskClient, redisOpt asynq.RedisClientOpt, taskServer *taskqueue.TaskServer) {
	// 🔥 手动CORS中间件 - 修复跨域认证问题
	router.Use(func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")

		// 🔥 开发环境：允许所有来源（动态返回请求的Origin）
		// 这样可以支持任意IP地址访问，包括局域网内的各种设备
		allowOrigin := origin
		if origin == "" {
			// 🔥 当Origin为空时（如直接访问API），不设置Credentials，使用通配符
			allowOrigin = "*"
			c.Writer.Header().Set("Access-Control-Allow-Origin", allowOrigin)
			c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD")
			c.Writer.Header().Set("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization, X-Requested-With, Cache-Control, X-CSRF-Token, Cookie")
			c.Writer.Header().Set("Access-Control-Expose-Headers", "Content-Length, Content-Type, Authorization, Cache-Control, X-Request-Id, Set-Cookie")
			c.Writer.Header().Set("Access-Control-Max-Age", "43200") // 12小时
		} else {
			// 🔥 有Origin时，返回具体Origin并允许Credentials
			c.Writer.Header().Set("Access-Control-Allow-Origin", allowOrigin)
			c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
			c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD")
			c.Writer.Header().Set("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization, X-Requested-With, Cache-Control, X-CSRF-Token, Cookie")
			c.Writer.Header().Set("Access-Control-Expose-Headers", "Content-Length, Content-Type, Authorization, Cache-Control, X-Request-Id, Set-Cookie")
			c.Writer.Header().Set("Access-Control-Max-Age", "43200") // 12小时
		}

		// 处理OPTIONS预检请求
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusOK) // 🔥 改为200而不是204，某些浏览器对204处理有问题
			return
		}

		c.Next()
	})

	// 健康检查
	router.GET("/__health", func(c *gin.Context) {
		c.String(http.StatusOK, "OK")
	})
	// 站点截图、上传工具等本地生成文件。截图结果会返回 /uploads/... 给前端直接预览。
	router.Static("/uploads", services.ResolveUploadRoot())

	// 初始化设置处理器
	settingsHandler := NewSettingsHandler()
	proxyPoolHandler := NewProxyPoolHandler()

	// 初始化工具处理器
	toolHandler := NewToolHandler(db)

	// 初始化子公司查询处理器
	subsidiaryHandler := NewSubsidiaryHandler()
	subsidiaryHandler.TaskClient = taskClient
	subsidiaryHandler.DB = db

	// 初始化指纹识别处理器
	fingerprintAPIHandler := NewFingerprintAPIHandler(db)
	fingerprintAPIHandler.TaskClient = taskClient

	// 初始化指纹导入处理器
	fingerprintImportHandler := NewFingerprintImportHandler(db)

	// 初始化文件泄露处理器
	fileLeakHandler := NewFileLeakHandler(db, taskClient)
	fileLeakDictHandler := NewFileLeakDictHandler(db)

	// 初始化 Swagger 自动测试处理器
	swaggerHandler := NewSwaggerTesterHandler(db)

	// 初始化站点突破扫描处理器
	siteBreakthroughHandler := NewSiteBreakthroughHandler(db)

	// 初始化 AI 自动化渗透处理器
	aiPentestHandler := NewAIPentestHandler(db)

	// 初始化 GitHub 泄露扫描处理器
	githubLeakHandler := NewGitHubLeakHandler(db, "") // 空token，后续从配置读取

	// 🔥 只有在数据库连接有效时才执行迁移和初始化
	if db != nil {
		// 🔥 首先迁移用户表，确保表存在
		fmt.Println("📦 初始化 users 数据表...")
		if err := database.AutoMigrate(db, &auth.User{}); err != nil {
			fmt.Printf("❌ users 数据表迁移失败: %v\n", err)
		} else {
			fmt.Println("✅ users 数据表迁移完成")
			// 🔥 初始化默认管理员用户
			initializeDefaultUser(db)
		}

		// 🔥 迁移 tools 表，确保表存在
		fmt.Println("📦 初始化 tools 数据表...")
		if err := database.AutoMigrate(db, &models.Tool{}); err != nil {
			fmt.Printf("❌ tools 数据表迁移失败: %v\n", err)
		} else {
			fmt.Println("✅ tools 数据表迁移完成")
		}

		// 初始化工具数据到数据库（表已存在）
		toolHandler.InitializeTools()

		// 初始化指纹规则到数据库
		if fingerprintAPIHandler.Engine != nil && fingerprintAPIHandler.Engine.DB != nil {
			if err := database.AutoMigrate(fingerprintAPIHandler.Engine.DB, &models.FingerprintRule{}, &models.FingerprintResult{}); err != nil {
				fmt.Printf("指纹数据库迁移失败: %v\n", err)
			}
		}

		if err := database.AutoMigrate(db, &models.SwaggerCollection{}, &models.SwaggerEndpoint{}, &models.SwaggerParamHistory{}); err != nil {
			fmt.Printf("swagger 测试数据库迁移失败: %v\n", err)
		}

		// 初始化 GitHub 泄露扫描表
		if err := database.AutoMigrate(db, &models.GitHubLeakTask{}, &models.GitHubLeakResult{}); err != nil {
			fmt.Printf("GitHub 泄露扫描数据库迁移失败: %v\n", err)
		}

		// 初始化资产管理表
		if err := database.AutoMigrate(db, &models.Asset{}); err != nil {
			fmt.Printf("资产管理数据库迁移失败: %v\n", err)
		}
		if err := database.AutoMigrate(db, &models.AttackChainResult{}, &models.AttackChainExportJob{}); err != nil {
			fmt.Printf("攻击链结构化结果表迁移失败: %v\n", err)
		}
		if err := database.AutoMigrate(db, &models.FileLeakScanTask{}, &models.FileLeakResult{}, &models.FileLeakDiscoveredRoute{}, &models.FileLeakDict{}, &models.SensitiveInfo{}); err != nil {
			fmt.Printf("文件泄露扫描数据库迁移失败: %v\n", err)
		}
	} else {
		fmt.Println("⚠️ 数据库连接为空，跳过数据表迁移和工具初始化")
	}

	// 初始化攻击链处理器（新的模块化攻击链），供项目结算复用执行器
	attackChainHandler := NewAttackChainHandler(db)
	attackChainHandler.Executor.TaskClient = taskClient // 🔥 注入 asynq 客户端
	projectHandler.Executor = attackChainHandler.Executor

	// 🔥 注册攻击链 asynq Worker（executor 在此处创建，只能在此注册）
	if taskServer != nil {
		taskServer.RegisterHandler(taskqueue.TypeAttackChain,
			tqhandlers.NewAttackChainWorker(attackChainHandler.Executor, db))
		log.Println("✅ 内嵌攻击链 Worker 已注册")
	}
	// 初始化传统利用链处理器
	var exploitChainHandler *ExploitChainHandler
	exploitChainHandler = NewExploitChainHandler(projectHandler.DB)

	// API路由组
	apiV1 := router.Group("/api/v1")

	// 🔥 公开路由 - 不需要认证
	{
		// 认证相关路由（登录、注册）
		if authHandler != nil {
			apiV1.POST("/auth/login", authHandler.Login)
			apiV1.POST("/auth/register", authHandler.Register)
		}

		// 🔥 MCP Server 路由（使用 API Key 认证，不需要 JWT）
		mcpHandler := NewMCPHandler(db)
		mcpGroup := apiV1.Group("/mcp")
		mcpGroup.Use(MCPAPIKeyMiddleware()) // 应用 API Key 认证
		{
			mcpGroup.POST("", mcpHandler.HandleMCP)       // JSON-RPC / Streamable HTTP 请求入口
			mcpGroup.GET("", mcpHandler.HandleMCPSSE)     // Streamable HTTP / SSE 订阅入口
			mcpGroup.GET("/sse", mcpHandler.HandleMCPSSE) // 兼容旧版 HTTP+SSE 客户端
			mcpGroup.GET("/tools", func(c *gin.Context) { // 工具列表（便于调试）
				c.JSON(200, gin.H{"tools": mcpTools})
			})
		}
	}

	// 🔥 受保护的路由组 - 需要认证
	protected := apiV1.Group("")
	protected.Use(auth.AuthMiddleware())
	{
		// 🔥 统一异步任务状态查询 API（asynq + Redis）
		asyncTaskHandler := NewAsyncTaskHandler(db, redisOpt, taskClient)
		tasksGroup := protected.Group("/tasks")
		{
			tasksGroup.GET("/:task_id/status", asyncTaskHandler.GetTaskStatus)
			tasksGroup.GET("/:task_id/runtime", asyncTaskHandler.GetTaskRuntime)
			tasksGroup.GET("/:task_id/result", asyncTaskHandler.GetTaskResult)
			tasksGroup.POST("/:task_id/cancel", asyncTaskHandler.CancelTask)
		}

		// 利用链管理API（传统利用链）
		exploitChainGroup := protected.Group("/exploit-chains")
		{
			exploitChainGroup.GET("", exploitChainHandler.GetAllChains)
			exploitChainGroup.POST("", exploitChainHandler.CreateChain)
			exploitChainGroup.PUT(":id", exploitChainHandler.UpdateChain)
			exploitChainGroup.DELETE(":id", exploitChainHandler.DeleteChain)
			exploitChainGroup.POST(":id/steps", exploitChainHandler.AddStep)
			exploitChainGroup.PUT(":id/steps/:step_id", exploitChainHandler.UpdateStep)
			exploitChainGroup.DELETE(":id/steps/:step_id", exploitChainHandler.DeleteStep)
			exploitChainGroup.PUT(":id/steps/order", exploitChainHandler.UpdateStepOrder)
			exploitChainGroup.POST(":id/execute", exploitChainHandler.ExecuteChain)
			// 备份和恢复API
			exploitChainGroup.GET("/backup", exploitChainHandler.ExportBackup)
			exploitChainGroup.POST("/backup", exploitChainHandler.ImportBackup)
			exploitChainGroup.DELETE("/backup", exploitChainHandler.ClearAllData)
		}

		// 攻击链管理API（新的模块化攻击链）
		attackChainGroup := protected.Group("/attack-chains")
		{
			attackChainGroup.POST("", attackChainHandler.CreateAttackChain)              // 创建攻击链
			attackChainGroup.GET("", attackChainHandler.GetAttackChains)                 // 获取攻击链列表
			attackChainGroup.GET("/:id", attackChainHandler.GetAttackChain)              // 获取单个攻击链
			attackChainGroup.PUT("/:id", attackChainHandler.UpdateAttackChain)           // 更新攻击链
			attackChainGroup.DELETE("/:id", attackChainHandler.DeleteAttackChain)        // 删除攻击链
			attackChainGroup.POST("/:id/execute", attackChainHandler.ExecuteAttackChain) // 执行攻击链
		}

		// 攻击链执行相关API
		executionGroup := protected.Group("/executions")
		{
			executionGroup.GET("/:execution_id", attackChainHandler.GetExecutionStatus)                  // 获取执行状态
			executionGroup.GET("/:execution_id/incremental", attackChainHandler.GetExecutionIncremental) // 获取执行增量
			executionGroup.GET("/:execution_id/results", attackChainHandler.GetExecutionResults)         // 结构化分页结果
			executionGroup.POST("/:execution_id/results/export", attackChainHandler.CreateExecutionResultsExport)
			executionGroup.GET("/:execution_id/results/export/:job_id", attackChainHandler.GetExecutionResultsExportStatus)
			executionGroup.GET("/:execution_id/results/export/:job_id/download", attackChainHandler.DownloadExecutionResultsExport)
			executionGroup.POST("/:execution_id/results/export/:job_id/cancel", attackChainHandler.CancelExecutionResultsExport)
			executionGroup.GET("/:execution_id/stream", attackChainHandler.StreamExecutionUpdates)  // SSE实时推送
			executionGroup.POST("/:execution_id/stop", attackChainHandler.StopExecution)            // 停止执行
			executionGroup.POST("/:execution_id/force-stop", attackChainHandler.ForceStopExecution) // 强制停止执行
			executionGroup.GET("", attackChainHandler.GetExecutionHistory)                          // 获取执行历史
		}

		// 信息收集API
		infoGatheringGroup := protected.Group("/info-gathering")
		{
			// 综合扫描
			infoGatheringGroup.POST("/scan", infoGatheringHandler.StartScan)
			infoGatheringGroup.GET("/scan/:task_id/status", infoGatheringHandler.GetScanStatus)
			infoGatheringGroup.GET("/scan/:task_id/result", infoGatheringHandler.GetScanResult)
			infoGatheringGroup.POST("/scan/:task_id/stop", infoGatheringHandler.StopScan)
			infoGatheringGroup.GET("/scan/:task_id/export", infoGatheringHandler.ExportResult)

			// 子域名爆破
			infoGatheringGroup.POST("/subdomain-brute", infoGatheringHandler.SubdomainBrute)

			// 指纹识别
			infoGatheringGroup.POST("/fingerprint", infoGatheringHandler.Fingerprint)

			// 端口扫描（旧接口，保持兼容）
			infoGatheringGroup.POST("/port-scan", infoGatheringHandler.PortScan)

			// 端口扫描（新接口，独立模块）
			portScanHandler := NewPortScanHandler()
			portScanHandler.TaskClient = taskClient
			portScanHandler.DB = db
			portScanGroup := infoGatheringGroup.Group("/port-scanner")
			{
				portScanGroup.POST("/scan", portScanHandler.Scan)
				portScanGroup.POST("/async-scan", portScanHandler.StartAsyncScan)
				portScanGroup.GET("/tasks/:task_id/results", portScanHandler.GetTaskResults)
				portScanGroup.POST("/tasks/:task_id/stop", portScanHandler.StopTask)
				portScanGroup.GET("/presets", portScanHandler.GetPresets)
				portScanGroup.GET("/services", portScanHandler.GetServiceMap)
			}

			// URL存活检测
			infoGatheringGroup.POST("/url-check", infoGatheringHandler.UrlCheck)

			// Host碰撞检测（新实现）
			hostCollisionHandler := NewHostCollisionHandler()
			hostCollisionHandler.TaskClient = taskClient
			hostCollisionHandler.Inspector = asynq.NewInspector(redisOpt)
			hostCollisionHandler.DB = db
			hostCollisionGroup := infoGatheringGroup.Group("/host-collision")
			{
				hostCollisionGroup.POST("/scan", hostCollisionHandler.Scan)
				hostCollisionGroup.POST("/tasks/:task_id/cancel", hostCollisionHandler.CancelTask)
				hostCollisionGroup.POST("/check", hostCollisionHandler.SingleCheck)
			}
			// 保留旧接口兼容
			infoGatheringGroup.POST("/host-collision", infoGatheringHandler.HostCollision)

			// 目录扫描
			infoGatheringGroup.POST("/directory-scan", infoGatheringHandler.DirectoryScan)

			// 搜索引擎信息收集
			infoGatheringGroup.POST("/search-info", infoGatheringHandler.SearchInfo)

			// Swagger 自动测试
			swaggerGroup := infoGatheringGroup.Group("/swagger")
			{
				swaggerGroup.POST("/import", swaggerHandler.ImportSwagger)
				swaggerGroup.GET("/collections", swaggerHandler.ListCollections)
				swaggerGroup.DELETE("/collections/:id", swaggerHandler.DeleteCollection)
				swaggerGroup.GET("/endpoints", swaggerHandler.ListEndpoints)
				swaggerGroup.GET("/endpoints/:id", swaggerHandler.GetEndpoint)
				swaggerGroup.PUT("/endpoints/:id", swaggerHandler.UpdateEndpoint)
				swaggerGroup.POST("/auto-test", swaggerHandler.AutoTest)
				swaggerGroup.POST("/replay", swaggerHandler.Replay)
				// Parameter history routes
				swaggerGroup.GET("/param-history", swaggerHandler.GetParamHistory)
				swaggerGroup.POST("/param-history", swaggerHandler.SaveParamHistory)
				swaggerGroup.POST("/param-history/batch", swaggerHandler.SaveParamHistoryBatch)
				swaggerGroup.DELETE("/param-history/:id", swaggerHandler.DeleteParamHistory)
				swaggerGroup.DELETE("/param-history/collection/:collection_id", swaggerHandler.ClearParamHistory)
			}
		}

		// 项目管理API
		projectGroup := protected.Group("/projects")
		{
			projectGroup.GET("", projectHandler.GetProjects)
			projectGroup.POST("", projectHandler.CreateProject)
			projectGroup.GET(":id", projectHandler.GetProject)
			projectGroup.PUT(":id", projectHandler.UpdateProject)
			projectGroup.DELETE(":id", projectHandler.DeleteProject)
			// 项目资产相关API
			projectGroup.POST("/validate-assets", projectHandler.ValidateAssets)
			projectGroup.POST("/import-assets", projectHandler.ImportAssets)
			// 项目汇总和结算API
			projectGroup.GET(":id/summary", projectHandler.GetProjectSummary)
			projectGroup.GET(":id/assets", projectHandler.GetProjectAssets)
			projectGroup.GET(":id/vulnerabilities", projectHandler.GetProjectVulnerabilities)
			projectGroup.GET(":id/settlement", projectHandler.GetProjectSettlement)
			projectGroup.GET(":id/settlement/asset-lineage/summary", projectHandler.GetProjectSettlementAssetLineageSummary)
			projectGroup.GET(":id/settlement/asset-lineage/rows", projectHandler.GetProjectSettlementAssetLineageRows)
			projectGroup.POST(":id/export", projectHandler.ExportProjectData)
			// 项目控制API
			projectGroup.POST(":id/pause", projectHandler.PauseProject)
			projectGroup.POST(":id/resume", projectHandler.ResumeProject)
			projectGroup.GET(":id/progress", projectHandler.GetProjectProgress)

			// 项目信息收集API
			projectInfoGathering := projectGroup.Group(":id/info-gathering")
			{
				// 创建信息收集任务
				projectInfoGathering.POST("/tasks", infoGatheringHandler.CreateInfoGatheringTask)
				// 获取项目的信息收集任务列表
				projectInfoGathering.GET("/tasks", infoGatheringHandler.GetInfoGatheringTasks)
				// 获取特定任务的结果
				projectInfoGathering.GET("/tasks/:task_id/result", infoGatheringHandler.GetInfoGatheringTaskResult)
				// 获取任务状态
				projectInfoGathering.GET("/tasks/:task_id/status", infoGatheringHandler.GetScanStatus)
				// 获取任务结果
				projectInfoGathering.GET("/tasks/:task_id/results", infoGatheringHandler.GetScanResult)
			}
		}

		// 初始化统一工具执行器（在最外层，供多个handler使用）
		unifiedExecutor := NewUnifiedToolExecutor(db, "tools") // 外部工具存储目录，与导入时保存的目录一致

		// 工具管理API - 唯一定义
		// 初始化工具执行处理器
		toolExecutionHandler := &ToolExecutionHandler{
			DB:              db,
			UnifiedExecutor: unifiedExecutor,
		}

		// 🔥 初始化外部工具专用执行处理器
		externalToolHandler := NewExternalToolExecutionHandler(db, unifiedExecutor, taskClient)
		if taskServer != nil {
			taskServer.RegisterHandler(taskqueue.TypeExternalToolExecute, externalToolHandler)
			log.Println("✅ 内嵌外部工具 Worker 已注册")
		}

		toolFixHandler := NewToolFixHandler(db)
		toolsGroup := protected.Group("/tools")
		{
			toolsGroup.GET("", toolExecutionHandler.GetTools)                                 // 获取工具列表
			toolsGroup.GET("/:id", toolExecutionHandler.GetToolByID)                          // 获取单个工具详情（用于攻击链配置继承）
			toolsGroup.POST("", toolExecutionHandler.CreateTool)                              // 创建工具
			toolsGroup.PUT("/:id", toolExecutionHandler.UpdateTool)                           // 更新工具
			toolsGroup.PATCH("/:id/debug-config", toolExecutionHandler.UpdateToolDebugConfig) // 更新工具调试配置
			toolsGroup.DELETE("/:id", toolExecutionHandler.DeleteTool)                        // 删除工具
			toolsGroup.POST("/execute", toolExecutionHandler.ExecuteTool)                     // 通过名称执行工具（推荐）
			toolsGroup.POST("/check-environment", toolExecutionHandler.CheckEnvironment)      // 检查执行环境
			toolsGroup.POST("/:id/execute", ExecTool)                                         // 通过ID执行工具（兼容性）
			toolsGroup.POST("/import-folder", toolExecutionHandler.ImportToolFolder)          // 导入工具文件夹

			// 字典配置子组
			dictGroup := toolsGroup.Group("/dict")
			{
				dictGroup.GET("/config", GetDictConfig)     // 获取字典配置
				dictGroup.POST("/config", UpdateDictConfig) // 更新字典配置
				dictGroup.GET("/content", GetDictContent)   // 获取字典内容
			}

			// 🔥 外部工具专用执行路由
			toolsGroup.POST("/execute-external", externalToolHandler.ExecuteExternalToolOnly)        // 专门执行外部工具
			toolsGroup.POST("/execute-external/async", externalToolHandler.ExecuteExternalToolAsync) // 异步执行外部工具，避免调试页长请求卡死
			toolsGroup.GET("/execute-external/info", externalToolHandler.GetExternalToolInfo)        // 获取外部工具API说明
			toolsGroup.POST("/import-remote", toolExecutionHandler.ImportRemoteTool)                 // 远程下载工具
			toolsGroup.POST("/fix-execution-type", toolFixHandler.FixToolExecutionType)              // 修复执行类型}

			// 🔥 初始化POC持久化缓存管理器
			pocCacheManager := poccache.NewPersistentCacheManager(db)

			// 🔥 POC异步任务管理（需要先初始化）
			pocTaskManager := NewPOCTaskManager(db, unifiedExecutor)
			pocTaskHandler := NewPOCTaskHandler(db, pocTaskManager)

			// 添加POC管理API（需要在unifiedExecutor初始化之后）
			pocHandler := NewPOCHandler(db, pocCacheManager)
			pocImportHandler := NewPOCImportHandler(db, pocCacheManager)
			pocScanHandler := NewPOCScanHandler(db, unifiedExecutor)
			pocScanHandler.TaskManager = pocTaskManager                        // 🔥 注入TaskManager以使用Nuclei SDK
			pocDuplicateHandler := NewPOCDuplicateHandler(db, pocCacheManager) // 🔥 POC去重检测（带热加载）

			// 🔥 将TaskManager注入到UnifiedToolExecutor，支持Nuclei异步执行
			unifiedExecutor.POCTaskManager = pocTaskManager

			// 🔥 将TaskManager注入到FingerprintAPIHandler，支持自动POC扫描
			fingerprintAPIHandler.TaskManager = pocTaskManager
			pocGroup := protected.Group("/poc")
			{
				// 基础CRUD
				pocGroup.GET("/list", pocHandler.ListPOCs)
				pocGroup.GET("/count", pocHandler.GetPOCCount) // 获取POC总数
				pocGroup.GET("/:id", pocHandler.GetPOCByID)    // 获取POC详情（包含完整YAML）
				pocGroup.POST("/create", pocHandler.CreatePOC)
				pocGroup.PUT("/:id", pocHandler.UpdatePOC)
				pocGroup.DELETE("/:id", pocHandler.DeletePOC)
				pocGroup.GET("/:id/export", pocHandler.ExportPOC)

				// POC导入（支持多种格式）
				pocGroup.POST("/import", pocHandler.ImportPOC)                       // 通用导入（兼容旧版）
				pocGroup.POST("/import-yaml", pocImportHandler.ImportYAML)           // Nuclei YAML单文件导入
				pocGroup.POST("/import-yaml-content", pocHandler.ImportYAMLPOC)      // YAML内容导入
				pocGroup.POST("/import-zip", pocImportHandler.ImportZIP)             // Nuclei ZIP批量导入
				pocGroup.POST("/import-folder", pocImportHandler.ImportFolder)       // Nuclei文件夹导入
				pocGroup.GET("/import-progress", pocImportHandler.GetImportProgress) // 查询导入进度

				// 指纹关联查询
				pocGroup.GET("/by-fingerprint", pocHandler.GetPOCsByFingerprint)                  // 根据指纹查询POC
				pocGroup.GET("/by-product", pocHandler.GetPOCsByProduct)                          // 根据产品名查询POC
				pocGroup.GET("/by-fingerprint-result", pocScanHandler.GetPOCsByFingerprintResult) // 根据指纹结果查询POC
				pocGroup.GET("/suggested", pocScanHandler.GetSuggestedPOCs)                       // 获取推荐POC

				// POC扫描执行（通过nuclei工具）
				pocGroup.POST("/build-nuclei-command", pocScanHandler.BuildNucleiCommand) // 构建nuclei命令
				pocGroup.POST("/execute-scan", pocScanHandler.ExecutePOCScan)             // 执行POC扫描

				// 🔥 POC测试（漏洞管理POC测试页面）
				pocGroup.POST("/test", pocScanHandler.TestPOC)         // 测试自定义POC
				pocGroup.POST("/replay", pocScanHandler.ReplayRequest) // 重放测试结果中的原始请求

				// 🔥 POC去重检测
				pocGroup.GET("/duplicates/check", pocDuplicateHandler.CheckDuplicatesWithProgress) // SSE实时检测重复POC
				pocGroup.POST("/duplicates/remove", pocDuplicateHandler.RemoveDuplicates)          // 删除重复POC

				// 🔥 POC异步任务管理
				pocGroup.POST("/tasks/submit", pocTaskHandler.SubmitTask)           // 提交扫描任务
				pocGroup.GET("/tasks/list", pocTaskHandler.ListTasks)               // 获取任务列表
				pocGroup.GET("/tasks/:id", pocTaskHandler.GetTask)                  // 获取任务详情
				pocGroup.POST("/tasks/:id/cancel", pocTaskHandler.CancelTask)       // 取消任务
				pocGroup.DELETE("/tasks/:id", pocTaskHandler.DeleteTask)            // 删除任务
				pocGroup.GET("/tasks/:id/progress", pocTaskHandler.GetTaskProgress) // SSE获取任务进度
				pocGroup.GET("/tasks/:id/result", pocTaskHandler.GetTaskResult)     // 获取任务结果
			}

			// 设置管理API
			settingsGroup := protected.Group("/settings")
			{
				settingsGroup.GET("/global-config", settingsHandler.GetGlobalConfig)
				settingsGroup.POST("/global-config", settingsHandler.SaveGlobalConfig)
				settingsGroup.POST("/test-api-key", settingsHandler.TestAPIKey)              // 🔥 API Key 测试接口
				settingsGroup.POST("/test-proxy", settingsHandler.TestProxy)                 // 🔥 代理连通性测试
				settingsGroup.GET("/nday-fingerprints", settingsHandler.GetNdayFingerprints) // 🔥 Nday指纹库
			}

			// 代理池管理 API（原 /ai 页面已替换为全局代理池）
			proxyPoolGroup := protected.Group("/proxy-pool")
			{
				proxyPoolGroup.GET("/config", proxyPoolHandler.GetConfig)
				proxyPoolGroup.GET("/gateway", proxyPoolHandler.GetGatewayInfo)
				proxyPoolGroup.PUT("/config", proxyPoolHandler.SaveConfig)
				proxyPoolGroup.POST("/proxies", proxyPoolHandler.AddProxies)
				proxyPoolGroup.PATCH("/proxies/:id", proxyPoolHandler.UpdateProxy)
				proxyPoolGroup.DELETE("/proxies/:id", proxyPoolHandler.DeleteProxy)
				proxyPoolGroup.POST("/proxies/test", proxyPoolHandler.TestProxy)
				proxyPoolGroup.POST("/test-all", proxyPoolHandler.TestAll)
				proxyPoolGroup.GET("/test-progress", proxyPoolHandler.GetTestProgress)
				proxyPoolGroup.POST("/fetch", proxyPoolHandler.FetchProxies)
			}

			// 指纹识别API
			fingerprintAPIGroup := protected.Group("/fingerprint")
			{
				// 扫描相关
				fingerprintAPIGroup.POST("/scan/single", fingerprintAPIHandler.ScanSingleURL)
				fingerprintAPIGroup.POST("/scan/batch", fingerprintAPIHandler.ScanBatchURLs)

				// 结果查询
				fingerprintAPIGroup.GET("/results", fingerprintAPIHandler.GetFingerprintResults)

				// 规则管理
				fingerprintAPIGroup.GET("/rules", fingerprintAPIHandler.GetFingerprintRules)
				fingerprintAPIGroup.GET("/rules/:id", fingerprintAPIHandler.GetFingerprintRule)
				fingerprintAPIGroup.POST("/rules", fingerprintAPIHandler.CreateFingerprintRule)
				fingerprintAPIGroup.PUT("/rules/:id", fingerprintAPIHandler.UpdateFingerprintRule)
				fingerprintAPIGroup.DELETE("/rules/:id", fingerprintAPIHandler.DeleteFingerprintRule)

				// 批量操作
				fingerprintAPIGroup.POST("/rules/batch-delete", fingerprintAPIHandler.BatchDeleteFingerprintRules)
				fingerprintAPIGroup.POST("/rules/batch-update", fingerprintAPIHandler.BatchUpdateFingerprintRules)
				fingerprintAPIGroup.DELETE("/rules/clear-all", fingerprintAPIHandler.ClearAllFingerprintRules)

				// 重复规则管理
				fingerprintAPIGroup.GET("/rules/detect-duplicates", fingerprintAPIHandler.DetectDuplicateRules)
				fingerprintAPIGroup.POST("/rules/merge-duplicates", fingerprintAPIHandler.MergeDuplicateRules)
				fingerprintAPIGroup.GET("/rules/check-duplicates-progress", fingerprintAPIHandler.CheckDuplicatesWithProgress)
				fingerprintAPIGroup.POST("/rules/check-duplicates", fingerprintAPIHandler.CheckDuplicates)
				fingerprintAPIGroup.POST("/rules/smart-merge", fingerprintAPIHandler.SmartMerge)
				fingerprintAPIGroup.POST("/rules/batch-import", fingerprintAPIHandler.BatchImport)

				// 规则导出
				fingerprintAPIGroup.GET("/rules/export", fingerprintAPIHandler.ExportFingerprintRules)

				// 规则测试
				fingerprintAPIGroup.POST("/rules/test", fingerprintAPIHandler.TestFingerprintRule)

				// 分类获取
				fingerprintAPIGroup.GET("/categories", fingerprintAPIHandler.GetFingerprintCategories)

				// 指纹导入相关
				fingerprintAPIGroup.POST("/import", fingerprintImportHandler.ImportFingerprintFile)
				fingerprintAPIGroup.POST("/validate", fingerprintImportHandler.ValidateFingerprintFile)
				fingerprintAPIGroup.GET("/formats", fingerprintImportHandler.GetSupportedFormats)
				fingerprintAPIGroup.GET("/import/history", fingerprintImportHandler.GetImportHistory)
			}

			// 指纹导入进度查询
			fingerprintImportGroup := protected.Group("/fingerprint/import")
			{
				fingerprintImportGroup.GET("/progress/:taskId", fingerprintImportHandler.GetImportProgress)
			}

			// 添加文件泄露扫描API
			fileLeakGroup := protected.Group("/file-leak")
			{
				// 快速扫描（类似指纹引擎）
				fileLeakGroup.POST("/quick-scan", fileLeakDictHandler.QuickScan) // 快速扫描

				// 任务管理
				fileLeakGroup.POST("/scan", fileLeakHandler.CreateScan)                          // 创建扫描任务
				fileLeakGroup.POST("/replay", fileLeakHandler.Replay)                            // 🔥 重发/调试 raw HTTP 请求（可保存）
				fileLeakGroup.POST("/replay-fuzz", fileLeakHandler.ReplayFuzz)                   // 🔥 类 Intruder 的批量重发（不自动保存）
				fileLeakGroup.GET("/tasks", fileLeakHandler.GetTaskList)                         // 获取任务列表
				fileLeakGroup.GET("/tasks/:id", fileLeakHandler.GetTaskDetail)                   // 获取任务详情
				fileLeakGroup.GET("/tasks/:id/results", fileLeakHandler.GetTaskResults)          // 获取任务结果
				fileLeakGroup.GET("/tasks/:id/routes", fileLeakHandler.GetDiscoveredRoutes)      // 🔥 获取发现的路由/端点
				fileLeakGroup.POST("/ai-fuzz", fileLeakHandler.AIFuzzGenerate)                   // 🔥 AI智能Fuzz路径生成
				fileLeakGroup.DELETE("/tasks/:id", fileLeakHandler.DeleteTask)                   // 删除任务
				fileLeakGroup.POST("/tasks/batch-delete", fileLeakHandler.DeleteTasks)           // 🔥 批量删除任务
				fileLeakGroup.POST("/tasks/:id/stop", fileLeakHandler.StopScan)                  // 🔥 停止扫描任务
				fileLeakGroup.GET("/results/:id/download", fileLeakHandler.DownloadFile)         // 下载文件
				fileLeakGroup.GET("/statistics", fileLeakHandler.GetStatistics)                  // 获取统计信息
				fileLeakGroup.GET("/tasks/:id/sensitive-info", fileLeakHandler.GetSensitiveInfo) // 🔥 获取敏感信息发现结果

				// 字典配置管理
				fileLeakGroup.GET("/dicts", fileLeakDictHandler.GetDicts)                   // 获取字典列表
				fileLeakGroup.GET("/dicts/:id", fileLeakDictHandler.GetDict)                // 获取字典详情
				fileLeakGroup.POST("/dicts", fileLeakDictHandler.CreateDict)                // 创建字典
				fileLeakGroup.PUT("/dicts/:id", fileLeakDictHandler.UpdateDict)             // 更新字典
				fileLeakGroup.DELETE("/dicts/:id", fileLeakDictHandler.DeleteDict)          // 删除字典
				fileLeakGroup.GET("/dicts/default", fileLeakDictHandler.GetDefaultDict)     // 获取默认字典
				fileLeakGroup.PUT("/dicts/:id/set-default", fileLeakDictHandler.SetDefault) // 设置默认字典
			}

			// 🔥 GitHub 泄露扫描API
			githubLeakGroup := protected.Group("/github-leak")
			{
				githubLeakGroup.POST("/scan", githubLeakHandler.CreateScanTask)                  // 创建扫描任务
				githubLeakGroup.GET("/tasks", githubLeakHandler.GetTaskList)                     // 获取任务列表
				githubLeakGroup.GET("/tasks/:id", githubLeakHandler.GetTaskDetail)               // 获取任务详情
				githubLeakGroup.GET("/tasks/:id/results", githubLeakHandler.GetTaskResults)      // 获取任务结果
				githubLeakGroup.POST("/tasks/:id/cancel", githubLeakHandler.CancelTask)          // 取消任务
				githubLeakGroup.DELETE("/tasks/:id", githubLeakHandler.DeleteTask)               // 删除任务
				githubLeakGroup.GET("/tasks/:id/statistics", githubLeakHandler.GetStatistics)    // 获取统计信息
				githubLeakGroup.PUT("/results/:id/status", githubLeakHandler.UpdateResultStatus) // 更新结果状态
				githubLeakGroup.GET("/tasks/:id/export", githubLeakHandler.ExportResults)        // 导出结果
			}

			// 添加子公司查询API
			subsidiaryGroup := protected.Group("/subsidiary")
			{
				subsidiaryGroup.POST("/query", subsidiaryHandler.QuerySubsidiaries) // 查询子公司
				subsidiaryGroup.GET("/config", subsidiaryHandler.GetAPIConfig)      // 获取API配置
				subsidiaryGroup.POST("/config", subsidiaryHandler.UpdateAPIConfig)  // 更新API配置
			}

			// 添加搜索引擎API（新增路由）
			searchEngineHandler := NewSearchEngineHandler(db)
			searchEngineGroup := protected.Group("/search-engines")
			{
				searchEngineGroup.POST("/fofa", searchEngineHandler.SearchFOFA)     // FOFA搜索
				searchEngineGroup.POST("/hunter", searchEngineHandler.SearchHunter) // Hunter搜索
				searchEngineGroup.POST("/quark", searchEngineHandler.SearchQuark)   // Quark搜索
				searchEngineGroup.POST("/shodan", searchEngineHandler.SearchShodan) // Shodan搜索
			}

			// 🔥 小程序&APP收集API
			appCollectorHandler := NewAppCollectorHandler()
			appCollectorGroup := protected.Group("/app-collector")
			{
				appCollectorGroup.POST("/collect", appCollectorHandler.StartCollect)                 // 开始收集
				appCollectorGroup.POST("/quick-search", appCollectorHandler.QuickSearch)             // 快速搜索（同步）
				appCollectorGroup.GET("/tasks/:task_id/results", appCollectorHandler.GetTaskResults) // 获取任务结果
				appCollectorGroup.POST("/tasks/:task_id/stop", appCollectorHandler.StopTask)         // 停止任务
				appCollectorGroup.GET("/sources", appCollectorHandler.GetSources)                    // 获取数据源列表
				appCollectorGroup.GET("/search", appCollectorHandler.SearchByCompany)                // 按公司名搜索
			}

			// ICP备案查询API
			icpHandler := NewICPHandler()
			icpHandler.TaskClient = taskClient
			icpHandler.DB = db
			icpGroup := protected.Group("/icp")
			{
				icpGroup.POST("/query", icpHandler.Query) // 查询ICP备案
			}

			// 站点突破扫描API
			siteBreakthroughGroup := protected.Group("/site-breakthrough")
			{
				siteBreakthroughGroup.POST("/scan", siteBreakthroughHandler.Scan)
				siteBreakthroughGroup.POST("/tasks", siteBreakthroughHandler.StartTask)
				siteBreakthroughGroup.GET("/tasks/:task_id/status", siteBreakthroughHandler.GetTaskStatus)
				siteBreakthroughGroup.GET("/tasks/:task_id/result", siteBreakthroughHandler.GetTaskResult)
				siteBreakthroughGroup.POST("/tasks/:task_id/cancel", siteBreakthroughHandler.CancelTask)
			}

			// AI 自动化渗透API
			aiPentestGroup := protected.Group("/ai-pentest")
			{
				aiPentestGroup.GET("/projects", aiPentestHandler.ListProjects)
				aiPentestGroup.POST("/projects", aiPentestHandler.CreateProject)
				aiPentestGroup.GET("/projects/:id", aiPentestHandler.GetProject)
				aiPentestGroup.PUT("/projects/:id", aiPentestHandler.UpdateProject)
				aiPentestGroup.GET("/projects/:id/protocol-blackboard", aiPentestHandler.GetProtocolBlackboard)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/hints", aiPentestHandler.CreateProtocolBlackboardHint)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/intents", aiPentestHandler.CreateProtocolBlackboardIntent)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/intents/:intent_id/claim", aiPentestHandler.ClaimProtocolBlackboardIntent)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/intents/:intent_id/heartbeat", aiPentestHandler.HeartbeatProtocolBlackboardIntent)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/intents/:intent_id/release", aiPentestHandler.ReleaseProtocolBlackboardIntent)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/intents/:intent_id/conclude", aiPentestHandler.ConcludeProtocolBlackboardIntent)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/reason/claim", aiPentestHandler.ClaimProtocolBlackboardReason)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/reason/heartbeat", aiPentestHandler.HeartbeatProtocolBlackboardReason)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/reason/release", aiPentestHandler.ReleaseProtocolBlackboardReason)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/complete", aiPentestHandler.CompleteProtocolBlackboardProject)
				aiPentestGroup.POST("/projects/:id/protocol-blackboard/reopen", aiPentestHandler.ReopenProtocolBlackboardProject)
				aiPentestGroup.GET("/projects/:id/protocol-blackboard/export", aiPentestHandler.ExportProtocolBlackboard)
				aiPentestGroup.GET("/protocol-blackboard/settings", aiPentestHandler.GetProtocolBlackboardSettings)
				aiPentestGroup.PUT("/protocol-blackboard/settings", aiPentestHandler.UpdateProtocolBlackboardSettings)
				aiPentestGroup.GET("/protocol-blackboard/remote-projects", aiPentestHandler.ListProtocolRemoteProjects)
				aiPentestGroup.GET("/protocol-blackboard/dispatcher/status", aiPentestHandler.GetProtocolDispatcherStatus)
				aiPentestGroup.POST("/protocol-blackboard/dispatcher/healthcheck", aiPentestHandler.RunProtocolDispatcherHealthcheck)
				aiPentestGroup.DELETE("/projects/:id", aiPentestHandler.DeleteProject)
				aiPentestGroup.GET("/projects/:id/targets", aiPentestHandler.ListTargets)
				aiPentestGroup.POST("/projects/:id/targets", aiPentestHandler.AddTargets)
				aiPentestGroup.PUT("/targets/:target_id", aiPentestHandler.UpdateTarget)
				aiPentestGroup.DELETE("/targets/:target_id", aiPentestHandler.DeleteTarget)
				aiPentestGroup.POST("/projects/:id/executions", aiPentestHandler.StartExecution)
				aiPentestGroup.GET("/projects/:id/executions", aiPentestHandler.ListExecutions)
				aiPentestGroup.GET("/executions/:execution_id", aiPentestHandler.GetExecution)
				aiPentestGroup.POST("/executions/:execution_id/pause", aiPentestHandler.PauseExecution)
				aiPentestGroup.POST("/executions/:execution_id/resume", aiPentestHandler.ResumeExecution)
				aiPentestGroup.POST("/executions/:execution_id/stop", aiPentestHandler.StopExecution)
				aiPentestGroup.POST("/executions/:execution_id/force-stop", aiPentestHandler.ForceStopExecution)
				aiPentestGroup.POST("/executions/:execution_id/human-review", aiPentestHandler.HumanReviewExecution)
				aiPentestGroup.GET("/executions/:execution_id/snapshot", aiPentestHandler.GetExecutionSnapshot)
				aiPentestGroup.GET("/executions/:execution_id/stream", aiPentestHandler.StreamExecutionEvents)
				aiPentestGroup.GET("/executions/:execution_id/logs", aiPentestHandler.GetLogs)
				aiPentestGroup.GET("/executions/:execution_id/graph", aiPentestHandler.GetGraph)
				aiPentestGroup.GET("/executions/:execution_id/blackboard", aiPentestHandler.GetBlackboard)

				aiPentestGroup.GET("/config/ai/providers", aiPentestHandler.ListAIProviders)
				aiPentestGroup.POST("/config/ai/models", aiPentestHandler.ListAIModels)
				aiPentestGroup.POST("/config/ai/test", aiPentestHandler.TestAIConfig)

				aiPentestGroup.GET("/config/agent", aiPentestHandler.ListAgentConfigs)
				aiPentestGroup.POST("/config/agent", aiPentestHandler.CreateAgentConfig)
				aiPentestGroup.PUT("/config/agent/:config_id", aiPentestHandler.UpdateAgentConfig)
				aiPentestGroup.DELETE("/config/agent/:config_id", aiPentestHandler.DeleteAgentConfig)
				aiPentestGroup.POST("/config/agent/:config_id/test", aiPentestHandler.TestAgentConfig)

				aiPentestGroup.GET("/config/mcp", aiPentestHandler.ListMCPServers)
				aiPentestGroup.POST("/config/mcp", aiPentestHandler.CreateMCPServer)
				aiPentestGroup.PUT("/config/mcp/:server_id", aiPentestHandler.UpdateMCPServer)
				aiPentestGroup.DELETE("/config/mcp/:server_id", aiPentestHandler.DeleteMCPServer)
				aiPentestGroup.POST("/config/mcp/:server_id/test", aiPentestHandler.TestMCPServer)

				aiPentestGroup.GET("/config/skills", aiPentestHandler.ListSkills)
				aiPentestGroup.POST("/config/skills", aiPentestHandler.CreateSkill)
				aiPentestGroup.PUT("/config/skills/:skill_id", aiPentestHandler.UpdateSkill)
				aiPentestGroup.DELETE("/config/skills/:skill_id", aiPentestHandler.DeleteSkill)

				aiPentestGroup.GET("/config/prompts", aiPentestHandler.ListPrompts)
				aiPentestGroup.POST("/config/prompts", aiPentestHandler.CreatePrompt)
				aiPentestGroup.PUT("/config/prompts/:prompt_id", aiPentestHandler.UpdatePrompt)
				aiPentestGroup.DELETE("/config/prompts/:prompt_id", aiPentestHandler.DeletePrompt)
			}

			// 子域名查询API
			subdomainQueryHandler := NewSubdomainQueryHandler(db)
			subdomainQueryHandler.TaskClient = taskClient
			subdomainQueryGroup := protected.Group("/subdomain-query")
			{
				subdomainQueryGroup.POST("/query", subdomainQueryHandler.Query)
				subdomainQueryGroup.GET("/tasks/:task_id/results", subdomainQueryHandler.GetTaskResults)
			}

			// 🔥 资产管理API
			assetHandler := NewAssetHandler(db)
			assetsGroup := protected.Group("/assets")
			{
				assetsGroup.GET("", assetHandler.GetAssets)
				assetsGroup.POST("", assetHandler.CreateAsset)
				assetsGroup.PUT("/:id", assetHandler.UpdateAsset)
				assetsGroup.DELETE("/:id", assetHandler.DeleteAsset)
				assetsGroup.POST("/import", assetHandler.ImportAssets)
				assetsGroup.POST("/batch-delete", assetHandler.BatchDeleteAssets)
				assetsGroup.GET("/export", assetHandler.ExportAssets)
				assetsGroup.GET("/groups", assetHandler.GetAssetGroups)
				assetsGroup.PUT("/:id/status", assetHandler.UpdateAssetStatus)
				assetsGroup.PUT("/:id/notes", assetHandler.UpdateAssetNotes)
			}

			// 🔥 密码爆破API
			bruteForceHandler := NewBruteForceHandler()
			bruteForceGroup := protected.Group("/brute-force")
			{
				bruteForceGroup.POST("/scan", bruteForceHandler.StartBruteForce)
				bruteForceGroup.GET("/tasks", bruteForceHandler.GetTaskList)
				bruteForceGroup.GET("/tasks/:task_id", bruteForceHandler.GetTaskStatus)
				bruteForceGroup.POST("/tasks/:task_id/stop", bruteForceHandler.StopTask)
				bruteForceGroup.GET("/tasks/:task_id/export", bruteForceHandler.ExportResults)
				bruteForceGroup.GET("/services", bruteForceHandler.GetSupportedServices)
				bruteForceGroup.GET("/dict-config", bruteForceHandler.GetDictConfig)
				bruteForceGroup.GET("/dict/:service", bruteForceHandler.GetServiceDict)
				bruteForceGroup.PUT("/dict/:service", bruteForceHandler.UpdateServiceDict)
				bruteForceGroup.POST("/exec", bruteForceHandler.ExecCmd)
			}

			// 🔥 Worker日志API
			logsHandler := NewLogsHandler()
			logsGroup := protected.Group("/logs")
			{
				logsGroup.GET("/stream", logsHandler.StreamLogs)         // HTTP轮询日志
				logsGroup.GET("/runtime", logsHandler.StreamRuntimeLogs) // 工具运行日志（跨 worker/API 进程）
				logsGroup.GET("/stats", logsHandler.GetLogStats)         // 日志统计
			}
		}
	}

}

// CheckNeedInitUser 检查是否需要初始化用户（导出供main.go调用）
// 会先确保用户表存在
func CheckNeedInitUser(db *gorm.DB) bool {
	// 🔥 先确保用户表存在
	if err := database.AutoMigrate(db, &auth.User{}); err != nil {
		fmt.Printf("❌ 用户表迁移失败: %v\n", err)
		return false
	}

	var count int64
	db.Model(&auth.User{}).Count(&count)
	return count == 0
}

// CreateDefaultUser 创建默认管理员用户（导出供main.go调用，不需要邮箱）
func CreateDefaultUser(db *gorm.DB, username, password string) error {
	// 哈希密码
	hashedPassword, err := auth.HashPassword(password)
	if err != nil {
		return fmt.Errorf("密码哈希失败: %v", err)
	}

	// 创建用户（邮箱使用默认值）
	user := auth.User{
		Username: username,
		Password: hashedPassword,
		Email:    username + "@yokan.local",
	}

	if err := db.Create(&user).Error; err != nil {
		return fmt.Errorf("创建用户失败: %v", err)
	}

	return nil
}

// initializeDefaultUser 初始化默认管理员用户（内部调用，检查是否已有用户）
func initializeDefaultUser(db *gorm.DB) {
	// 检查是否已有用户
	var count int64
	db.Model(&auth.User{}).Count(&count)

	if count > 0 {
		fmt.Printf("📋 数据库已有 %d 个用户，跳过默认用户初始化\n", count)
		return
	}

	// 🔥 如果没有用户，提示需要在启动时交互式创建
	fmt.Println("")
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║   ⚠️  检测到新数据库，需要创建管理员账户                   ║")
	fmt.Println("║   请重启服务器，系统将引导您创建管理员账户                 ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println("")
}
