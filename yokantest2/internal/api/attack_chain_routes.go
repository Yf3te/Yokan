package api

import (
	"fmt"

	"yokantest2/internal/database"
	"yokantest2/internal/models"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// SetupAttackChainRoutes 设置攻击链相关路由
func SetupAttackChainRoutes(router *gin.Engine, db *gorm.DB) {
	handler := NewAttackChainHandler(db)

	// 攻击链管理路由组
	v1 := router.Group("/api/v1")
	{
		attackChains := v1.Group("/attack-chains")
		{
			// 攻击链CRUD操作
			attackChains.POST("", handler.CreateAttackChain)       // 创建攻击链
			attackChains.GET("", handler.GetAttackChains)          // 获取攻击链列表
			attackChains.GET("/:id", handler.GetAttackChain)       // 获取单个攻击链
			attackChains.PUT("/:id", handler.UpdateAttackChain)    // 更新攻击链
			attackChains.DELETE("/:id", handler.DeleteAttackChain) // 删除攻击链

			// 攻击链执行
			attackChains.POST("/:id/execute", handler.ExecuteAttackChain) // 执行攻击链

			// 模块管理
			attackChains.PUT("/:id/modules/status", handler.UpdateModuleStatus) // 更新模块状态
		}

		// 执行记录路由组
		executions := v1.Group("/executions")
		{
			executions.GET("", handler.GetExecutions)                           // 获取执行记录列表
			executions.GET("/:id", handler.GetExecution)                        // 获取单个执行记录
			executions.GET("/:id/incremental", handler.GetExecutionIncremental) // 🔥 P0-1: 增量更新API（修复前端调用超时）
			executions.GET("/:id/stream", handler.StreamExecutionUpdates)       // 🔥 P0-1: SSE实时推送
			executions.POST("/:id/stop", handler.StopExecution)                 // 停止执行
			executions.POST("/:id/force-stop", handler.ForceStopExecution)      // 强制停止执行
			executions.DELETE("/:id", handler.DeleteExecution)                  // 删除执行记录
		}
	}
}

// InitializeAttackChainTables 初始化攻击链相关数据表
func InitializeAttackChainTables(db *gorm.DB) error {
	// 自动迁移数据表 - 使用数据库模型而不是API层结构
	err := database.AutoMigrate(db,
		&models.AttackChain{},
		&models.AttackModule{},
		&models.AttackModuleTool{},
		&models.AttackExecution{},
		&models.AttackExecutionStep{},
		&models.AttackChainResult{},
		&models.AttackChainExportJob{},
	)
	if err != nil {
		fmt.Printf("⚠️ 攻击链 AutoMigrate 失败，继续执行存在性检查与默认数据恢复: %v\n", err)
	}

	// 🔥 检查是否存在默认攻击链（通过名称检查）
	var existingChain models.AttackChain
	result := db.Where("name = ?", "全量1").First(&existingChain)
	if result.Error != nil {
		// 默认攻击链不存在，创建它们
		fmt.Println("📦 初始化默认攻击链...")
		initializeDefaultAttackChains(db)
	} else {
		fmt.Println("✅ 默认攻击链已存在，跳过初始化")
	}

	return nil
}

// initializeDefaultAttackChains 初始化默认攻击链（使用tool_nodes格式）
// 根据用户最新配置更新 - 2025/12/12
func initializeDefaultAttackChains(db *gorm.DB) {
	// ========== 攻击链1: 全量1 ==========
	toolNodes1 := `[{"id":"node-1765429443334","name":"智能目标处理器","type":"domain-discovery","description":"智能目标处理器 工具","icon":"🔧","color":"#1890ff","position":{"x":216.2,"y":34.6},"config":{"concurrency":5,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429446542","node-1765429453271","node-1765429468949"],"parent_id":""},{"id":"node-1765429446542","name":"子公司查询","type":"domain-discovery","description":"子公司查询 工具","icon":"🔧","color":"#1890ff","position":{"x":55.2,"y":83.6},"config":{"concurrency":3,"ports":"web","timeout":60},"enabled":true,"children":["node-1765429448043"],"parent_id":""},{"id":"node-1765429448043","name":"增强ICP备案查询","type":"domain-discovery","description":"增强ICP备案查询 工具","icon":"🔧","color":"#1890ff","position":{"x":63.2,"y":174.6},"config":{"concurrency":2,"ports":"web","timeout":90},"enabled":true,"children":["node-1765429468949"],"parent_id":""},{"id":"node-1765429451660","name":"Nuclei漏洞扫描","type":"vuln-scan","description":"Nuclei漏洞扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":564.2,"y":51.6},"config":{"concurrency":25,"ports":"web","timeout":1800},"enabled":true,"children":[],"parent_id":""},{"id":"node-1765429453271","name":"端口扫描","type":"port-scan","description":"端口扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":378.2,"y":115.6},"config":{"concurrency":200,"ports":"web","timeout":600},"enabled":true,"children":["node-1765429522327"],"parent_id":""},{"id":"node-1765429456151","name":"域名解析","type":"subdomain","description":"域名解析 工具","icon":"🔧","color":"#1890ff","position":{"x":204.2,"y":297.6},"config":{"concurrency":20,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429453271"],"parent_id":""},{"id":"node-1765429457853","name":"指纹识别","type":"fingerprint","description":"指纹识别 工具","icon":"🔧","color":"#1890ff","position":{"x":619.2,"y":199.6},"config":{"concurrency":5,"ports":"web","timeout":600},"enabled":true,"children":["node-1765429451660"],"parent_id":""},{"id":"node-1765429468949","name":"子域名收集","type":"subdomain","description":"子域名收集 工具","icon":"🔧","color":"#1890ff","position":{"x":218.2,"y":135.6},"config":{"concurrency":100,"ports":"web","timeout":300},"enabled":true,"children":["node-1765429456151","node-1765429522327"],"parent_id":""},{"id":"node-1765429522327","name":"URL资产构造器","type":"url-alive","description":"URL资产构造器 工具","icon":"🔧","color":"#1890ff","position":{"x":432.2,"y":289.6},"config":{"concurrency":10,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429539531"],"parent_id":""},{"id":"node-1765429539531","name":"URL测活","type":"url-alive","description":"URL测活 工具","icon":"🔧","color":"#1890ff","position":{"x":560.2,"y":376.6},"config":{"concurrency":200,"ports":"web","timeout":5},"enabled":true,"children":["node-1765429457853"],"parent_id":""}]`

	chain1 := &models.AttackChain{
		Name:        "全量1",
		Description: "完整的资产测绘和漏洞扫描流程，包含子公司查询、ICP备案、子域名收集、域名解析、端口扫描、URL测活、指纹识别、Nuclei漏洞扫描",
		Category:    "full_scan",
		TargetType:  "any",
		Type:        "visual",
		Status:      "active",
		ToolNodes:   toolNodes1,
	}
	if err := db.Create(chain1).Error; err == nil {
		fmt.Printf("✅ 创建攻击链: %s\n", chain1.Name)
	}

	// ========== 攻击链2: 全量2（无域名解析）==========
	toolNodes2 := `[{"id":"node-1765429587864","name":"智能目标处理器","type":"domain-discovery","description":"智能目标处理器 工具","icon":"🔧","color":"#1890ff","position":{"x":232.2,"y":6.6},"config":{"concurrency":5,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429596883","node-1765429594849","node-1765429607507"],"parent_id":""},{"id":"node-1765429589650","name":"URL资产构造器","type":"url-alive","description":"URL资产构造器 工具","icon":"🔧","color":"#1890ff","position":{"x":415.2,"y":268.6},"config":{"concurrency":10,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429598849"],"parent_id":""},{"id":"node-1765429590748","name":"增强ICP备案查询","type":"domain-discovery","description":"增强ICP备案查询 工具","icon":"🔧","color":"#1890ff","position":{"x":98.2,"y":158.6},"config":{"concurrency":2,"ports":"web","timeout":90},"enabled":true,"children":["node-1765429607507"],"parent_id":""},{"id":"node-1765429593155","name":"Nuclei漏洞扫描","type":"vuln-scan","description":"Nuclei漏洞扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":561.2,"y":34.6},"config":{"concurrency":25,"ports":"web","timeout":1800},"enabled":true,"children":[],"parent_id":""},{"id":"node-1765429594849","name":"端口扫描","type":"port-scan","description":"端口扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":390.2,"y":71.6},"config":{"concurrency":200,"ports":"web","timeout":600},"enabled":true,"children":["node-1765429589650"],"parent_id":""},{"id":"node-1765429596883","name":"子公司查询","type":"domain-discovery","description":"子公司查询 工具","icon":"🔧","color":"#1890ff","position":{"x":109.2,"y":60.6},"config":{"concurrency":3,"ports":"web","timeout":60},"enabled":true,"children":["node-1765429590748"],"parent_id":""},{"id":"node-1765429598849","name":"URL测活","type":"url-alive","description":"URL测活 工具","icon":"🔧","color":"#1890ff","position":{"x":503.2,"y":368.6},"config":{"concurrency":200,"ports":"web","timeout":5},"enabled":true,"children":["node-1765429632865"],"parent_id":""},{"id":"node-1765429607507","name":"子域名收集","type":"subdomain","description":"子域名收集 工具","icon":"🔧","color":"#1890ff","position":{"x":217.2,"y":236.6},"config":{"concurrency":100,"ports":"web","timeout":300},"enabled":true,"children":["node-1765429589650"],"parent_id":""},{"id":"node-1765429632865","name":"指纹识别","type":"fingerprint","description":"指纹识别 工具","icon":"🔧","color":"#1890ff","position":{"x":600,"y":184.6},"config":{"concurrency":5,"ports":"web","timeout":600},"enabled":true,"children":["node-1765429593155"],"parent_id":""}]`

	chain2 := &models.AttackChain{
		Name:        "全量2",
		Description: "完整的资产测绘和漏洞扫描流程（不含域名解析），包含子公司查询、ICP备案、子域名收集、端口扫描、URL测活、指纹识别、Nuclei漏洞扫描",
		Category:    "full_scan",
		TargetType:  "any",
		Type:        "visual",
		Status:      "active",
		ToolNodes:   toolNodes2,
	}
	if err := db.Create(chain2).Error; err == nil {
		fmt.Printf("✅ 创建攻击链: %s\n", chain2.Name)
	}

	// ========== 攻击链3: 无子公司+域名解析 ==========
	toolNodes3 := `[{"id":"node-1765429726186","name":"智能目标处理器","type":"domain-discovery","description":"智能目标处理器 工具","icon":"🔧","color":"#1890ff","position":{"x":245.2,"y":34.6},"config":{"concurrency":5,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429769174","node-1765429733623"],"parent_id":""},{"id":"node-1765429728033","name":"URL资产构造器","type":"url-alive","description":"URL资产构造器 工具","icon":"🔧","color":"#1890ff","position":{"x":309.2,"y":246.6},"config":{"concurrency":10,"ports":"web","timeout":30},"enabled":true,"children":["node-1765429781992"],"parent_id":""},{"id":"node-1765429733623","name":"端口扫描","type":"port-scan","description":"端口扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":365.2,"y":119.6},"config":{"concurrency":200,"ports":"web","timeout":600},"enabled":true,"children":["node-1765429728033"],"parent_id":""},{"id":"node-1765429742253","name":"Nuclei漏洞扫描","type":"vuln-scan","description":"Nuclei漏洞扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":600,"y":93.6},"config":{"concurrency":25,"ports":"web","timeout":1800},"enabled":true,"children":[],"parent_id":""},{"id":"node-1765429769174","name":"子域名收集","type":"subdomain","description":"子域名收集 工具","icon":"🔧","color":"#1890ff","position":{"x":162.2,"y":165.4},"config":{"concurrency":100,"ports":"web","timeout":300},"enabled":true,"children":["node-1765429728033"],"parent_id":""},{"id":"node-1765429781992","name":"URL测活","type":"url-alive","description":"URL测活 工具","icon":"🔧","color":"#1890ff","position":{"x":360.2,"y":359.4},"config":{"concurrency":200,"ports":"web","timeout":5},"enabled":true,"children":["node-1765429801766"],"parent_id":""},{"id":"node-1765429801766","name":"指纹识别","type":"fingerprint","description":"指纹识别 工具","icon":"🔧","color":"#1890ff","position":{"x":559.2,"y":280.4},"config":{"concurrency":5,"ports":"web","timeout":600},"enabled":true,"children":["node-1765429742253"],"parent_id":""}]`

	chain3 := &models.AttackChain{
		Name:        "无子公司+域名解析",
		Description: "简化的资产测绘和漏洞扫描流程（不含子公司查询和域名解析），包含子域名收集、端口扫描、URL测活、指纹识别、Nuclei漏洞扫描",
		Category:    "quick_scan",
		TargetType:  "domain",
		Type:        "visual",
		Status:      "active",
		ToolNodes:   toolNodes3,
	}
	if err := db.Create(chain3).Error; err == nil {
		fmt.Printf("✅ 创建攻击链: %s\n", chain3.Name)
	}

	// ========== 攻击链4: 单站渗透1 ==========
	toolNodes4 := `[{"id":"node-1765533939194","name":"智能目标处理器","type":"domain-discovery","description":"智能目标处理器 工具","icon":"🔧","color":"#1890ff","position":{"x":263.2,"y":30.6},"config":{"concurrency":5,"ports":"web","timeout":30},"enabled":true,"children":["node-1765534180317","node-1765534167360"],"parent_id":""},{"id":"node-1765534167360","name":"URL测活","type":"url-alive","description":"URL测活 工具","icon":"🔧","color":"#1890ff","position":{"x":383.2,"y":202.6},"config":{"concurrency":200,"ports":"web","timeout":5},"enabled":true,"children":["node-1765534174498","node-1765534171948"],"parent_id":""},{"id":"node-1765534171948","name":"指纹识别","type":"fingerprint","description":"指纹识别 工具","icon":"🔧","color":"#1890ff","position":{"x":370.2,"y":309.6},"config":{"concurrency":10,"ports":"web","timeout":600},"enabled":true,"children":["node-1765534194803"],"parent_id":""},{"id":"node-1765534174498","name":"智能文件泄露扫描","type":"other","description":"智能文件泄露扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":530.2,"y":211.6},"config":{"concurrency":150,"ports":"web","timeout":5},"enabled":true,"children":[],"parent_id":""},{"id":"node-1765534177275","name":"端口扫描","type":"port-scan","description":"端口扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":125.2,"y":247.6},"config":{"concurrency":200,"ports":"web","timeout":2},"enabled":true,"children":[],"parent_id":""},{"id":"node-1765534180317","name":"域名解析","type":"subdomain","description":"域名解析 工具","icon":"🔧","color":"#1890ff","position":{"x":92.2,"y":148.6},"config":{"concurrency":20,"ports":"web","timeout":30},"enabled":true,"children":["node-1765534177275"],"parent_id":""},{"id":"node-1765534194803","name":"Nuclei漏洞扫描","type":"vuln-scan","description":"Nuclei漏洞扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":571.2,"y":325.6},"config":{"concurrency":25,"ports":"web","timeout":1800},"enabled":true,"children":[],"parent_id":""}]`

	chain4 := &models.AttackChain{
		Name:        "单站渗透1",
		Description: "域名解析+端口扫描、文件泄露、指纹识别、漏扫",
		Category:    "single_target",
		TargetType:  "url",
		Type:        "visual",
		Status:      "active",
		ToolNodes:   toolNodes4,
	}
	if err := db.Create(chain4).Error; err == nil {
		fmt.Printf("✅ 创建攻击链: %s\n", chain4.Name)
	}

	// ========== 攻击链5: 单站渗透2 ==========
	toolNodes5 := `[{"id":"node-1765534205637","name":"智能目标处理器","type":"domain-discovery","description":"智能目标处理器 工具","icon":"🔧","color":"#1890ff","position":{"x":296.2,"y":68.6},"config":{"concurrency":5,"ports":"web","timeout":30},"enabled":true,"children":["node-1765534211804"],"parent_id":""},{"id":"node-1765534211804","name":"URL测活","type":"url-alive","description":"URL测活 工具","icon":"🔧","color":"#1890ff","position":{"x":278.2,"y":183.6},"config":{"concurrency":200,"ports":"web","timeout":5},"enabled":true,"children":["node-1765534218463","node-1765534216268"],"parent_id":""},{"id":"node-1765534216268","name":"智能文件泄露扫描","type":"other","description":"智能文件泄露扫描 工具","icon":"🔧","color":"#1890ff","position":{"x":498.2,"y":293.6},"config":{"concurrency":150,"ports":"web","timeout":5},"enabled":true,"children":[],"parent_id":""},{"id":"node-1765534218463","name":"指纹识别","type":"fingerprint","description":"指纹识别 工具","icon":"🔧","color":"#1890ff","position":{"x":210.2,"y":326.6},"config":{"concurrency":10,"ports":"web","timeout":600},"enabled":true,"children":[],"parent_id":""}]`

	chain5 := &models.AttackChain{
		Name:        "单站渗透2",
		Description: "指纹识别、文件泄露",
		Category:    "single_target",
		TargetType:  "url",
		Type:        "visual",
		Status:      "active",
		ToolNodes:   toolNodes5,
	}
	if err := db.Create(chain5).Error; err == nil {
		fmt.Printf("✅ 创建攻击链: %s\n", chain5.Name)
	}

	fmt.Println("✅ 默认攻击链初始化完成")
}
