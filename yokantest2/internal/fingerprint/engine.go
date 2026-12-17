package fingerprint

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"

	"github.com/panjf2000/ants/v2"
	"github.com/spaolacci/murmur3"
	"gorm.io/gorm"
)

// FingerprintEngine 指纹识别引擎
type FingerprintEngine struct {
	DB      *gorm.DB
	Client  *http.Client
	initErr error
	Rules   []*models.FingerprintRule
	// 预处理的规则索引，按类型分组
	RulesByType map[string][]*models.FingerprintRule
	// 编译后的正则表达式缓存
	RegexCache map[string]*regexp.Regexp
	// 缓存解析后的规则数据，避免重复JSON解析
	ParsedRulesCache map[uint][]models.FingerprintRuleData
	// 🔥 智能规则索引（用于快速预筛选）
	SmartIndex *SmartRuleIndex
	// 🔥 Favicon缓存（避免重复请求同一favicon）
	FaviconCache      map[string]*FaviconCacheItem
	FaviconCacheMutex sync.RWMutex
	// 🔥 并发安全锁：保护RulesByType、RegexCache、ParsedRulesCache
	CacheMutex sync.RWMutex // 导出以便外部访问（如删除规则时）
	// 🔥 全局CPU任务池（防止Goroutine爆炸）
	CPUPool *ants.Pool
	// 配置
	Config *EngineConfig
}

func newFingerprintHTTPClient(config *EngineConfig) (*http.Client, error) {
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:          500,
		MaxIdleConnsPerHost:   50,
		MaxConnsPerHost:       100,
		IdleConnTimeout:       60 * time.Second,
		DisableCompression:    true,
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: time.Duration(config.ReadTimeout) * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(config.ConnectTimeout) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	managedTransport, err := utils.CreateManagedHTTPTransport(tr, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassFingerprint,
	})
	if err != nil {
		return nil, err
	}

	return &http.Client{
		Transport: managedTransport,
		Timeout:   time.Duration(config.RequestTimeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= config.MaxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
}

// FaviconCacheItem Favicon缓存项
type FaviconCacheItem struct {
	URL      string
	Body     []byte
	Exists   bool
	Hash     string
	CachedAt time.Time
	HitCount int32 // 🔥 P0-1: 改为int32以支持atomic操作
}

// EngineConfig 引擎配置（从配置文件读取）
type EngineConfig struct {
	// 超时配置
	HTTPTimeout    int `json:"http_timeout"`
	RequestTimeout int `json:"request_timeout"`
	ConnectTimeout int `json:"connect_timeout"`
	ReadTimeout    int `json:"read_timeout"`

	// 线程配置
	MaxWorkers        int `json:"max_workers"`        // 目标并发数（同时扫描多少个URL）
	RuleMatchWorkers  int `json:"rule_match_workers"` // 规则匹配并发数（单个目标内部匹配规则的goroutine数）
	MaxWorkersLimit   int `json:"max_workers_limit"`
	ConcurrentTargets int `json:"concurrent_targets"`
	MaxThreads        int `json:"max_threads"`

	// 重试配置
	RetryTimes int `json:"retry_times"`
	RetryDelay int `json:"retry_delay"`

	// 性能配置
	RequestDelay int `json:"request_delay"`
	MaxBodySize  int `json:"max_body_size"`
	MaxRedirects int `json:"max_redirects"`

	// 缓存配置
	EnableFaviconCache bool `json:"enable_favicon_cache"`
	FaviconCacheSize   int  `json:"favicon_cache_size"`
	FaviconCacheTTL    int  `json:"favicon_cache_ttl"`

	// 智能索引配置
	SmartIndexEnabled           bool `json:"smart_index_enabled"`
	SmartIndexMinScore          int  `json:"smart_index_min_score"`
	SmartIndexFallbackThreshold int  `json:"smart_index_fallback_threshold"`
}

// NewFingerprintEngine 创建新的指纹识别引擎
func NewFingerprintEngine(db *gorm.DB) *FingerprintEngine {
	// 🔥 从配置文件加载配置
	config := loadEngineConfigFromFile()

	client, clientErr := newFingerprintHTTPClient(config)
	if clientErr != nil {
		client = utils.NewFailingHTTPClient(time.Duration(config.RequestTimeout)*time.Second, clientErr)
	}

	// 🔥 创建全局CPU任务池（防止Goroutine爆炸）
	// 池大小 = CPU核心数 × 2，专门处理CPU密集型任务（正则匹配、字符串搜索）
	poolSize := runtime.NumCPU() * 2
	cpuPool, err := ants.NewPool(poolSize, ants.WithPreAlloc(true), ants.WithNonblocking(false))
	if err != nil {
		fmt.Printf("⚠️ 创建CPU任务池失败: %v，将使用默认并发模式\n", err)
		cpuPool = nil
	} else {
		fmt.Printf("✅ 创建CPU任务池: %d workers (CPU核心数: %d)\n", poolSize, runtime.NumCPU())
	}

	engine := &FingerprintEngine{
		DB:           db,
		Client:       client,
		initErr:      clientErr,
		RulesByType:  make(map[string][]*models.FingerprintRule),
		RegexCache:   make(map[string]*regexp.Regexp),
		SmartIndex:   NewSmartRuleIndex(),                // 🔥 初始化智能索引
		FaviconCache: make(map[string]*FaviconCacheItem), // 🔥 初始化favicon缓存
		CPUPool:      cpuPool,                            // 🔥 初始化CPU任务池
		Config:       config,
	}

	// 加载指纹规则
	fmt.Printf("🚀 正在初始化指纹识别引擎...\n")
	if err := engine.LoadRules(); err != nil {
		fmt.Printf("❌ 初始化时加载规则失败: %v\n", err)
	}
	return engine
}

// Close 关闭引擎，释放资源（包括CPU任务池）
func (e *FingerprintEngine) Close() {
	if e.CPUPool != nil {
		e.CPUPool.Release()
		fmt.Printf("✅ CPU任务池已释放\n")
	}
}

// loadEngineConfigFromFile 从配置文件加载引擎配置
func loadEngineConfigFromFile() *EngineConfig {
	// 默认配置（极速优化版）
	defaultConfig := &EngineConfig{
		// 超时配置 - 🔥 P0-3: 调整超时配置
		HTTPTimeout:    3,  // 🔥 3秒HTTP超时
		RequestTimeout: 8,  // 🔥 8秒总请求超时（原30秒）
		ConnectTimeout: 5,  // 🔥 P0-3: 5秒连接超时（原3秒）
		ReadTimeout:    10, // 🔥 P0-3: 10秒读取超时（原5秒）

		// 线程配置 - 🔥 提高并发
		MaxWorkers:        100, // 🔥 目标并发数提升到100
		RuleMatchWorkers:  100, // 🔥 规则匹配并发数提升到100
		MaxWorkersLimit:   200, // 🔥 最大限制提升到200
		ConcurrentTargets: 50,  // 🔥 高并发
		MaxThreads:        100, // 🔥 最大线程数

		// 重试配置 - 🔥 减少重试
		RetryTimes: 1,   // 🔥 只重试1次（原3次）
		RetryDelay: 100, // 🔥 100ms重试延迟（原200ms）

		// 性能配置
		RequestDelay: 100,   // 🔥 P1-2: 主动探测延迟100ms（避免触发WAF）
		MaxBodySize:  20000, // 读取20KB响应体（原5KB，提升指纹覆盖率）
		MaxRedirects: 2,     // 🔥 最多2次重定向（原5次）

		// 缓存配置
		EnableFaviconCache: true,
		FaviconCacheSize:   2000, // 🔥 增大缓存
		FaviconCacheTTL:    7200,

		// 智能索引配置
		SmartIndexEnabled:           true,
		SmartIndexMinScore:          3, // 🔥 更宽松的匹配阈值
		SmartIndexFallbackThreshold: 5, // 🔥 更早触发回退
	}

	// 读取配置文件
	configFile := "data/global-config.json"
	data, err := os.ReadFile(configFile)
	if err != nil {
		fmt.Printf("⚠️ 无法读取配置文件 %s，使用默认配置: %v\n", configFile, err)
		return clampFingerprintEngineConfig(defaultConfig)
	}

	var globalConfig map[string]interface{}
	if err := json.Unmarshal(data, &globalConfig); err != nil {
		fmt.Printf("⚠️ 解析配置文件失败，使用默认配置: %v\n", err)
		return clampFingerprintEngineConfig(defaultConfig)
	}

	// 提取fingerprint_engine配置
	if engineCfg, ok := globalConfig["fingerprint_engine"].(map[string]interface{}); ok {
		configJSON, _ := json.Marshal(engineCfg)
		var loadedConfig EngineConfig
		if err := json.Unmarshal(configJSON, &loadedConfig); err == nil {
			// 🔥 合并默认值（如果某些字段未配置）
			// 超时配置
			if loadedConfig.HTTPTimeout == 0 {
				loadedConfig.HTTPTimeout = defaultConfig.HTTPTimeout
			}
			if loadedConfig.RequestTimeout == 0 {
				loadedConfig.RequestTimeout = defaultConfig.RequestTimeout
			}
			if loadedConfig.ConnectTimeout == 0 {
				loadedConfig.ConnectTimeout = defaultConfig.ConnectTimeout
			}
			if loadedConfig.ReadTimeout == 0 {
				loadedConfig.ReadTimeout = defaultConfig.ReadTimeout
			}

			// 线程配置
			if loadedConfig.MaxWorkers == 0 {
				loadedConfig.MaxWorkers = defaultConfig.MaxWorkers
			}
			if loadedConfig.RuleMatchWorkers == 0 {
				loadedConfig.RuleMatchWorkers = defaultConfig.RuleMatchWorkers
			}
			if loadedConfig.MaxWorkersLimit == 0 {
				loadedConfig.MaxWorkersLimit = defaultConfig.MaxWorkersLimit
			}
			if loadedConfig.ConcurrentTargets == 0 {
				loadedConfig.ConcurrentTargets = defaultConfig.ConcurrentTargets
			}
			if loadedConfig.MaxThreads == 0 {
				loadedConfig.MaxThreads = defaultConfig.MaxThreads
			}

			// 重试配置
			if loadedConfig.RetryTimes == 0 {
				loadedConfig.RetryTimes = defaultConfig.RetryTimes
			}
			if loadedConfig.RetryDelay == 0 {
				loadedConfig.RetryDelay = defaultConfig.RetryDelay
			}

			// 性能配置（RequestDelay可以为0，所以不检查）
			if loadedConfig.MaxBodySize == 0 {
				loadedConfig.MaxBodySize = defaultConfig.MaxBodySize
			}
			if loadedConfig.MaxRedirects == 0 {
				loadedConfig.MaxRedirects = defaultConfig.MaxRedirects
			}

			// 缓存配置
			if loadedConfig.FaviconCacheSize == 0 {
				loadedConfig.FaviconCacheSize = defaultConfig.FaviconCacheSize
			}
			if loadedConfig.FaviconCacheTTL == 0 {
				loadedConfig.FaviconCacheTTL = defaultConfig.FaviconCacheTTL
			}

			// 智能索引配置
			if loadedConfig.SmartIndexMinScore == 0 {
				loadedConfig.SmartIndexMinScore = defaultConfig.SmartIndexMinScore
			}
			if loadedConfig.SmartIndexFallbackThreshold == 0 {
				loadedConfig.SmartIndexFallbackThreshold = defaultConfig.SmartIndexFallbackThreshold
			}

			loadedConfig = *clampFingerprintEngineConfig(&loadedConfig)
			fmt.Printf("✅ 从配置文件加载引擎配置成功:\n")
			fmt.Printf("   - MaxWorkers(目标并发): %d\n", loadedConfig.MaxWorkers)
			fmt.Printf("   - RuleMatchWorkers(规则匹配并发): %d\n", loadedConfig.RuleMatchWorkers)
			fmt.Printf("   - RequestDelay: %dms\n", loadedConfig.RequestDelay)
			fmt.Printf("   - RequestTimeout: %ds\n", loadedConfig.RequestTimeout)
			fmt.Printf("   - ConnectTimeout: %ds\n", loadedConfig.ConnectTimeout)
			return &loadedConfig
		}
	}

	fmt.Printf("⚠️ 配置文件中未找到fingerprint_engine配置，使用默认配置\n")
	return clampFingerprintEngineConfig(defaultConfig)
}

func clampFingerprintEngineConfig(config *EngineConfig) *EngineConfig {
	if config == nil {
		return config
	}
	config.HTTPTimeout = clampInt(config.HTTPTimeout, 1, 15)
	config.RequestTimeout = clampInt(config.RequestTimeout, 1, 15)
	config.ConnectTimeout = clampInt(config.ConnectTimeout, 1, 10)
	config.ReadTimeout = clampInt(config.ReadTimeout, 1, 15)
	config.MaxWorkers = clampInt(config.MaxWorkers, 1, 120)
	config.RuleMatchWorkers = clampInt(config.RuleMatchWorkers, 1, 100)
	config.MaxWorkersLimit = clampInt(config.MaxWorkersLimit, 1, 200)
	config.ConcurrentTargets = clampInt(config.ConcurrentTargets, 1, 120)
	config.MaxThreads = clampInt(config.MaxThreads, 1, 200)
	config.RetryTimes = clampInt(config.RetryTimes, 0, 3)
	config.RetryDelay = clampInt(config.RetryDelay, 0, 5000)
	config.RequestDelay = clampInt(config.RequestDelay, 0, 5000)
	config.MaxBodySize = clampInt(config.MaxBodySize, 1024, 50000)
	config.MaxRedirects = clampInt(config.MaxRedirects, 0, 5)
	config.FaviconCacheSize = clampInt(config.FaviconCacheSize, 100, 10000)
	config.FaviconCacheTTL = clampInt(config.FaviconCacheTTL, 60, 86400)
	return config
}

func clampInt(value, min, max int) int {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

// LoadRules 从数据库加载指纹规则并预处理
func (e *FingerprintEngine) LoadRules() error {
	var rules []*models.FingerprintRule

	// 先检查数据库连接
	if e.DB == nil {
		fmt.Printf("❌ 数据库连接为空\n")
		rules = e.getBuiltinRules()
		e.Rules = rules
		e.preprocessRules()
		fmt.Printf("✅ 使用内置规则，共 %d 条\n", len(rules))
		return nil
	}

	// 先查询所有规则（不限制enabled状态），用于调试
	var allRules []*models.FingerprintRule
	e.DB.Find(&allRules)
	fmt.Printf("🔍 数据库中总共有 %d 条指纹规则\n", len(allRules))

	// 查询所有规则（移除enabled限制，因为所有指纹都应该是启用状态）
	result := e.DB.Order("priority DESC").Find(&rules)
	if result.Error != nil {
		fmt.Printf("❌ 加载指纹规则失败: %v\n", result.Error)
		return result.Error
	}

	fmt.Printf("🔍 加载的指纹规则有 %d 条\n", len(rules))

	// 如果没有规则，使用内置规则
	if len(rules) == 0 {
		fmt.Printf("⚠️ 数据库中没有任何指纹规则，使用内置规则\n")
		rules = e.getBuiltinRules()
	}

	e.Rules = rules

	// 预处理规则：按类型分组，提前编译正则表达式
	e.preprocessRules()

	// 🔥 构建智能规则索引（加速规则匹配）
	if e.SmartIndex != nil {
		e.SmartIndex.BuildIndex(rules)
	}

	fmt.Printf("✅ 成功加载 %d 条指纹规则，预处理完成\n", len(rules))
	return nil
}

// 🔥 P1-3: HotReloadSingleRule 热更新单条指纹规则（Copy-on-Write优化，减少锁阻塞）
func (e *FingerprintEngine) HotReloadSingleRule(ruleID uint) error {
	if e.DB == nil {
		return fmt.Errorf("数据库连接为空")
	}

	fmt.Printf("🔥 开始热更新指纹规则 ID=%d...\n", ruleID)

	// 1. 从数据库加载最新的规则
	var newRule models.FingerprintRule
	if err := e.DB.Where("id = ?", ruleID).First(&newRule).Error; err != nil {
		return fmt.Errorf("加载规则失败: %v", err)
	}

	// 2. 🔥 P1-3: 预先解析规则（在锁外完成，减少锁持有时间）
	var ruleData []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(newRule.Rules), &ruleData); err != nil {
		// 尝试解析包装格式
		var wrappedRules struct {
			Rules []models.FingerprintRuleData `json:"rules"`
		}
		if err2 := json.Unmarshal([]byte(newRule.Rules), &wrappedRules); err2 != nil {
			return fmt.Errorf("解析规则JSON失败: %v, %v", err, err2)
		}
		ruleData = wrappedRules.Rules
	}

	// 3. 🔥 P1-3: 预编译正则表达式（在锁外完成）
	newRegexCache := make(map[string]*regexp.Regexp)
	for _, rd := range ruleData {
		if rd.Method == "regex" && rd.Content != "" {
			cacheKey := fmt.Sprintf("%s-%d-%s", rd.Type, newRule.ID, rd.Content)
			if compiled, err := regexp.Compile(rd.Content); err == nil {
				newRegexCache[cacheKey] = compiled
			}
		}
	}

	// 4. 🔥 P1-3: Copy-on-Write - 复制需要修改的数据结构
	e.CacheMutex.RLock()
	newRules := make([]*models.FingerprintRule, len(e.Rules))
	copy(newRules, e.Rules)
	newRulesByType := make(map[string][]*models.FingerprintRule)
	for k, v := range e.RulesByType {
		newRulesByType[k] = v
	}
	e.CacheMutex.RUnlock()

	// 5. 在副本上进行修改（无锁操作）
	ruleUpdated := false
	for i, rule := range newRules {
		if rule.ID == ruleID {
			newRules[i] = &newRule
			ruleUpdated = true
			break
		}
	}
	if !ruleUpdated {
		newRules = append(newRules, &newRule)
	}

	// 6. 更新 RulesByType 副本
	for ruleType, rules := range newRulesByType {
		newTypeRules := make([]*models.FingerprintRule, 0, len(rules))
		for _, rule := range rules {
			if rule.ID != ruleID {
				newTypeRules = append(newTypeRules, rule)
			}
		}
		newRulesByType[ruleType] = newTypeRules
	}
	for _, rd := range ruleData {
		if newRulesByType[rd.Type] == nil {
			newRulesByType[rd.Type] = make([]*models.FingerprintRule, 0)
		}
		newRulesByType[rd.Type] = append(newRulesByType[rd.Type], &newRule)
	}

	// 7. 🔥 P1-3: 快速写锁 - 只替换指针（毫秒级）
	e.CacheMutex.Lock()
	e.Rules = newRules
	e.RulesByType = newRulesByType
	e.ParsedRulesCache[newRule.ID] = ruleData
	for k, v := range newRegexCache {
		e.RegexCache[k] = v
	}
	e.CacheMutex.Unlock()

	// 8. 更新智能索引（在锁外完成）
	if e.SmartIndex != nil {
		e.SmartIndex.RemoveRule(ruleID)
		e.SmartIndex.AddRule(&newRule)
		fmt.Printf("✅ 已更新智能索引\n")
	}

	fmt.Printf("🎉 热更新完成！规则 ID=%d (%s) 已即时生效（Copy-on-Write优化）\n", ruleID, newRule.Name)
	return nil
}

// getParsedRuleDataSafe 安全地获取解析后的规则数据（并发安全）
func (e *FingerprintEngine) getParsedRuleDataSafe(rule *models.FingerprintRule) ([]models.FingerprintRuleData, bool) {
	// 🔥 先尝试读锁获取
	e.CacheMutex.RLock()
	ruleData, exists := e.ParsedRulesCache[rule.ID]
	e.CacheMutex.RUnlock()

	if exists {
		return ruleData, true
	}

	// 🔥 缓存未命中，需要解析并写入
	var parsedRuleData []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(rule.Rules), &parsedRuleData); err != nil {
		// 尝试解析包装格式 {"rules": [...]}
		var wrappedRules struct {
			Rules []models.FingerprintRuleData `json:"rules"`
		}
		if err2 := json.Unmarshal([]byte(rule.Rules), &wrappedRules); err2 != nil {
			return nil, false
		}
		parsedRuleData = wrappedRules.Rules
	}

	// 🔥 加写锁写入缓存
	e.CacheMutex.Lock()
	e.ParsedRulesCache[rule.ID] = parsedRuleData
	e.CacheMutex.Unlock()

	return parsedRuleData, true
}

// getCompiledRegexSafe 安全地获取编译后的正则表达式（并发安全）
func (e *FingerprintEngine) getCompiledRegexSafe(cacheKey, pattern string) (*regexp.Regexp, bool) {
	// 🔥 先尝试读锁获取
	e.CacheMutex.RLock()
	re, exists := e.RegexCache[cacheKey]
	e.CacheMutex.RUnlock()

	if exists {
		return re, true
	}

	// 🔥 缓存未命中，编译并写入
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, false
	}

	// 🔥 加写锁写入缓存（永久缓存，不清理）
	// 规则集是有限的（16000条），预编译的正则表达式占用内存很小（几十MB）
	// 永久缓存避免重复编译，内存换CPU算力
	e.CacheMutex.Lock()
	e.RegexCache[cacheKey] = compiled
	e.CacheMutex.Unlock()

	return compiled, true
}

// preprocessRules 预处理规则，提升匹配速度
func (e *FingerprintEngine) preprocessRules() {
	// 🔥 加写锁：正在重建所有缓存
	e.CacheMutex.Lock()
	defer e.CacheMutex.Unlock()

	e.RulesByType = make(map[string][]*models.FingerprintRule)
	e.RegexCache = make(map[string]*regexp.Regexp)

	// 🔧 新增：缓存解析后的规则数据，避免重复JSON解析
	e.ParsedRulesCache = make(map[uint][]models.FingerprintRuleData)

	for _, rule := range e.Rules {
		// 解析规则并缓存
		var ruleData []models.FingerprintRuleData
		if err := json.Unmarshal([]byte(rule.Rules), &ruleData); err != nil {
			// 尝试解析包装格式
			var wrappedRules struct {
				Rules []models.FingerprintRuleData `json:"rules"`
			}
			if err2 := json.Unmarshal([]byte(rule.Rules), &wrappedRules); err2 != nil {
				continue
			}
			ruleData = wrappedRules.Rules
		}

		// 🔧 缓存解析后的规则数据
		e.ParsedRulesCache[rule.ID] = ruleData

		// 按子规则类型分组
		for _, rd := range ruleData {
			if e.RulesByType[rd.Type] == nil {
				e.RulesByType[rd.Type] = make([]*models.FingerprintRule, 0)
			}
			e.RulesByType[rd.Type] = append(e.RulesByType[rd.Type], rule)

			// 预编译正则表达式
			if rd.Method == "regex" {
				cacheKey := fmt.Sprintf("%d_%s_%s", rule.ID, rd.Type, rd.Content)
				if _, exists := e.RegexCache[cacheKey]; !exists {
					if compiled, err := regexp.Compile(rd.Content); err == nil {
						e.RegexCache[cacheKey] = compiled
					}
				}
			}
		}
	}

	fmt.Printf("📊 规则预处理统计:\n")
	for ruleType, rules := range e.RulesByType {
		fmt.Printf("  - %s: %d 条规则\n", ruleType, len(rules))
	}
	fmt.Printf("  - 预编译正则表达式: %d 个\n", len(e.RegexCache))
}

const stableFingerprintUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

func applyFingerprintRequestHeaders(req *http.Request) {
	req.Header.Set("User-Agent", stableFingerprintUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
}

// ScanTarget 扫描目标URL
func (e *FingerprintEngine) ScanTarget(targetURL string, projectID, taskID uint, scanMode ...string) (*models.FingerprintResult, error) {
	return e.scanTargetWithClient(targetURL, projectID, taskID, e.Client, e.Config, scanMode...)
}

func (e *FingerprintEngine) scanTargetWithClient(targetURL string, projectID, taskID uint, client *http.Client, config *EngineConfig, scanMode ...string) (*models.FingerprintResult, error) {
	if e.initErr != nil {
		return nil, e.initErr
	}
	if client == nil {
		client = e.Client
	}
	if config == nil {
		config = e.Config
	}
	// 记录开始时间
	startTime := time.Now()

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}
	applyFingerprintRequestHeaders(req)

	// 发起HTTP请求
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
	}()

	// 🔥 记录最终URL（可能经过重定向）
	finalURL := resp.Request.URL.String()

	// 🔥 根据Content-Type动态调整响应体大小限制
	contentType := resp.Header.Get("Content-Type")
	contentLength := resp.ContentLength

	var maxBodySize int64
	switch {
	case strings.Contains(contentType, "application/json"):
		maxBodySize = 50 * 1024 // JSON: 50KB
	case strings.Contains(contentType, "text/html"):
		maxBodySize = 200 * 1024 // HTML: 200KB（覆盖大型页面、框架页面）
	case strings.Contains(contentType, "text/plain"):
		maxBodySize = 100 * 1024 // 纯文本: 100KB
	case strings.Contains(contentType, "application/xml"), strings.Contains(contentType, "text/xml"):
		maxBodySize = 100 * 1024 // XML: 100KB
	default:
		// 默认使用配置值
		maxBodySize = int64(config.MaxBodySize)
		if maxBodySize <= 0 {
			maxBodySize = 20 * 1024 // 兜底20KB
		}
	}

	// 🔥 如果Content-Length已知且较小，使用实际大小
	if contentLength > 0 && contentLength < maxBodySize {
		maxBodySize = contentLength
	}

	limitedReader := io.LimitReader(resp.Body, maxBodySize)

	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("读取响应体失败: %v", err)
	}

	bodyStr := string(body)

	// 计算响应时间（毫秒）
	responseTime := time.Since(startTime).Milliseconds()

	// 提取基本信息
	result := &models.FingerprintResult{
		URL:          finalURL, // 🔥 使用最终URL（可能经过重定向）
		StatusCode:   resp.StatusCode,
		Server:       resp.Header.Get("Server"),
		Title:        extractTitle(bodyStr),
		Size:         int64(len(body)), // 设置实际响应体大小
		ResponseTime: responseTime,     // 设置响应时间
		ProjectID:    projectID,
		TaskID:       taskID,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	// 🔥 记录重定向信息（如果发生了重定向）
	if finalURL != targetURL {
		fmt.Printf("🔄 URL重定向: %s → %s\n", targetURL, finalURL)
	}

	// 🔥 对于403/401，只尝试最常见的2个路径（减少请求数）
	if resp.StatusCode == 403 || resp.StatusCode == 401 {
		commonPaths := []string{"/", "/login"} // 🔥 只尝试2个最常见路径
		for _, path := range commonPaths {
			if parsedURL, parseErr := url.Parse(finalURL); parseErr == nil {
				parsedURL.Path = path
				parsedURL.RawQuery = ""
				tryURL := parsedURL.String()

				tryReq, _ := http.NewRequest("GET", tryURL, nil)
				applyFingerprintRequestHeaders(tryReq)

				if tryResp, tryErr := client.Do(tryReq); tryErr == nil {
					if tryResp.StatusCode == 200 {
						resp.Body.Close()
						resp = tryResp
						finalURL = tryResp.Request.URL.String()
						limitedReader = io.LimitReader(tryResp.Body, maxBodySize)
						body, _ = io.ReadAll(limitedReader)
						bodyStr = string(body)
						result.URL = finalURL
						result.StatusCode = tryResp.StatusCode
						result.Server = tryResp.Header.Get("Server")
						result.Title = extractTitle(bodyStr)
						result.Size = int64(len(body))
						break
					}
					tryResp.Body.Close()
				}
			}
		}
	}

	// 序列化响应头
	headers, _ := json.Marshal(resp.Header)
	result.Headers = string(headers)

	// 🔧 截取响应体（保留前10000字符，避免数据库插入失败）
	const maxBodyStore = 10000
	if len(bodyStr) > maxBodyStore {
		result.Body = bodyStr[:maxBodyStore] + "... (truncated)"
	} else {
		result.Body = bodyStr
	}

	// 检查规则是否已加载，如果没有则重新加载
	if len(e.Rules) == 0 {
		fmt.Printf("⚠️ 规则未加载，正在重新加载...\n")
		if err := e.LoadRules(); err != nil {
			fmt.Printf("❌ 重新加载规则失败: %v\n", err)
		}
	}

	// 进行指纹识别 - 统一使用精准识别模式
	fmt.Printf("🎯 开始指纹识别: %s (精准模式)\n", finalURL)

	var matches []models.FingerprintMatch
	passiveMatches := e.identifyFingerprintsWithClient(resp, bodyStr, client)

	// 🔥 主动指纹探测：探测带有特定路径的规则
	activeMatches := e.activeProbeWithClient(targetURL, projectID, taskID, client, config)

	// 🔥 按 Category 去重过滤：同一分类保留置信度最高的，不同分类全部保留
	// 这样 Nginx + PHP + WordPress + jQuery 等不同类型指纹都能保留
	passiveMatches = deduplicateByCategory(passiveMatches)
	activeMatches = deduplicateByCategory(activeMatches)

	fmt.Printf("✅ 去重后: 被动%d个 + 主动%d个\n", len(passiveMatches), len(activeMatches))

	// 合并被动和主动指纹（按名称去重）
	seenNames := make(map[string]bool)
	for _, m := range passiveMatches {
		seenNames[m.Name] = true
		matches = append(matches, m)
	}
	for _, m := range activeMatches {
		if !seenNames[m.Name] {
			matches = append(matches, m)
			seenNames[m.Name] = true
		}
	}

	duration := time.Since(startTime)
	fmt.Printf("⏱️ 指纹识别耗时: %s，找到 %d 个匹配\n", duration, len(matches))

	// 🔥 确保指纹数据正确序列化
	if len(matches) > 0 {
		fingerprintsJSON, err := json.Marshal(matches)
		if err != nil {
			fmt.Printf("⚠️ 指纹数据序列化失败: %v\n", err)
			result.Fingerprints = "[]"
		} else {
			result.Fingerprints = string(fingerprintsJSON)
			fmt.Printf("✅ 指纹数据序列化成功: %s (长度: %d)\n", result.Fingerprints, len(result.Fingerprints))
		}
	} else {
		result.Fingerprints = "[]"
		fmt.Printf("ℹ️ 未发现指纹，设置为空数组\n")
	}

	// 🔥 清理非UTF8字符（避免PostgreSQL编码错误）
	// 注意：为了节省数据库空间，不保存 body 和 headers 大字段
	result.Body = ""    // 不保存响应体
	result.Headers = "" // 不保存响应头

	// 🔥 解码 HTML 实体（如 &#25104; -> 成）
	result.Title = html.UnescapeString(toValidUTF8(result.Title))
	result.Server = toValidUTF8(result.Server)

	// 🔥 限制标题长度（防止超长标题）
	if len(result.Title) > 200 {
		result.Title = result.Title[:200] + "..."
	}

	// 🔥 P1-4: 不在ScanTarget中保存数据库，由BatchScan统一批量保存
	// 注意：这里不保存，result.ID 将为0，由BatchScan批量插入后获得ID
	fmt.Printf("✅ 指纹识别完成: URL: %s, 指纹数: %d (待批量保存)\n",
		result.URL, len(matches))

	return result, nil
}

// IdentifyFingerprints 精准识别指纹（极速优化版：批处理+开销分级+正则预过滤）
func (e *FingerprintEngine) IdentifyFingerprints(resp *http.Response, body string) []models.FingerprintMatch {
	return e.identifyFingerprintsWithClient(resp, body, e.Client)
}

func (e *FingerprintEngine) identifyFingerprintsWithClient(resp *http.Response, body string, client *http.Client) []models.FingerprintMatch {
	var matches []models.FingerprintMatch
	seenFingerprints := make(map[string]bool)
	checkedRules := 0

	// 🔥 智能规则预筛选：提取响应特征
	var rulesToCheck []*models.FingerprintRule
	if e.SmartIndex != nil && len(e.SmartIndex.RuleMap) > 0 {
		serverHeader := resp.Header.Get("Server")
		bodyKeywords := ExtractBodyKeywords(body, 20)
		smartRules := e.SmartIndex.GetRelevantRules(serverHeader, bodyKeywords)

		if len(smartRules) < 20 || len(smartRules) < len(e.Rules)/20 {
			fmt.Printf("🎯 精准识别模式: 智能筛选结果太少(%d条)，使用全部规则\n", len(smartRules))
			rulesToCheck = e.Rules
		} else {
			rulesToCheck = smartRules
			fmt.Printf("🎯 精准识别模式: 智能筛选 %d/%d 条规则\n", len(rulesToCheck), len(e.Rules))
		}
	} else {
		rulesToCheck = e.Rules
		fmt.Printf("🎯 精准识别模式: 总共 %d 条规则可用，严格要求 (置信度≥0.7)\n", len(e.Rules))
	}

	// 🔥 优化1：开销分级 - 将规则分为快速规则和慢速规则
	// 同时缓存解析结果，避免匹配阶段重复查 ParsedRulesCache
	type classifiedRule struct {
		rule     *models.FingerprintRule
		ruleData []models.FingerprintRuleData
	}
	var fastRules []classifiedRule // Header/Status/Favicon等极速规则
	var slowRules []classifiedRule // Body Regex等慢速规则

	for _, rule := range rulesToCheck {
		ruleData, exists := e.getParsedRuleDataSafe(rule)
		if !exists {
			continue
		}

		isSlow := false
		for _, rd := range ruleData {
			if rd.Type == "body" && rd.Method == "regex" {
				isSlow = true
				break
			}
		}

		cr := classifiedRule{rule: rule, ruleData: ruleData}
		if isSlow {
			slowRules = append(slowRules, cr)
		} else {
			fastRules = append(fastRules, cr)
		}
	}

	fmt.Printf("🔧 规则分级: 快速规则 %d 条, 慢速规则 %d 条\n", len(fastRules), len(slowRules))

	// 🔥 优化4：预计算 bodyLower，避免每条规则重复 strings.ToLower(body)
	bodyLower := strings.ToLower(body)

	type matchResult struct {
		match   *models.FingerprintMatch
		ruleKey string
	}

	resultChan := make(chan matchResult, len(rulesToCheck))
	var wg sync.WaitGroup

	// 🔥 优化2：快速规则直接串行执行（无需并发，极速完成）
	for _, cr := range fastRules {
		confidence := 0.0
		evidence := make(map[string]string)
		matchedCount := 0

		for _, rd := range cr.ruleData {
			if e.matchRuleWithPrefilterClient(resp, body, bodyLower, &rd, evidence, client) {
				confidence += rd.Confidence
				matchedCount++
			}
		}

		if matchedCount >= 1 && confidence >= 0.7 {
			normalizedName := normalizeFingerprint(cr.rule.Name)
			ruleKey := normalizedName + "|" + strings.ToLower(cr.rule.Category)
			resultChan <- matchResult{
				match: &models.FingerprintMatch{
					Name:       cr.rule.Name,
					Category:   cr.rule.Category,
					Version:    cr.rule.Version,
					Confidence: confidence,
					Evidence:   evidence,
					RuleID:     cr.rule.ID,
				},
				ruleKey: ruleKey,
			}
		}
		checkedRules++
	}

	// 🔥 优化3：慢速规则使用批处理 + 任务池
	if len(slowRules) > 0 {
		// 批处理大小：每批500条规则
		batchSize := 500
		numBatches := (len(slowRules) + batchSize - 1) / batchSize

		fmt.Printf("🔧 慢速规则批处理: %d 批 (每批 %d 条)\n", numBatches, batchSize)

		// 创建批次channel
		type ruleBatch struct {
			rules []classifiedRule
		}
		batchChan := make(chan ruleBatch, numBatches)

		// 准备批次
		for i := 0; i < len(slowRules); i += batchSize {
			end := i + batchSize
			if end > len(slowRules) {
				end = len(slowRules)
			}
			batchChan <- ruleBatch{rules: slowRules[i:end]}
		}
		close(batchChan)

		// 并发处理批次
		numWorkers := runtime.NumCPU() * 2
		if numWorkers > numBatches {
			numWorkers = numBatches
		}

		if e.CPUPool != nil {
			// 使用任务池模式
			for i := 0; i < numWorkers; i++ {
				wg.Add(1)
				_ = e.CPUPool.Submit(func() {
					defer wg.Done()
					for batch := range batchChan {
						for _, cr := range batch.rules {
							confidence := 0.0
							evidence := make(map[string]string)
							matchedCount := 0

							for _, rd := range cr.ruleData {
								if e.matchRuleWithPrefilterClient(resp, body, bodyLower, &rd, evidence, client) {
									confidence += rd.Confidence
									matchedCount++
								}
							}

							if matchedCount >= 1 && confidence >= 0.7 {
								normalizedName := normalizeFingerprint(cr.rule.Name)
								ruleKey := normalizedName + "|" + strings.ToLower(cr.rule.Category)
								resultChan <- matchResult{
									match: &models.FingerprintMatch{
										Name:       cr.rule.Name,
										Category:   cr.rule.Category,
										Version:    cr.rule.Version,
										Confidence: confidence,
										Evidence:   evidence,
										RuleID:     cr.rule.ID,
									},
									ruleKey: ruleKey,
								}
							}
						}
					}
				})
			}
		} else {
			// 回退到传统goroutine模式
			for i := 0; i < numWorkers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for batch := range batchChan {
						for _, cr := range batch.rules {
							confidence := 0.0
							evidence := make(map[string]string)
							matchedCount := 0

							for _, rd := range cr.ruleData {
								if e.matchRuleWithPrefilterClient(resp, body, bodyLower, &rd, evidence, client) {
									confidence += rd.Confidence
									matchedCount++
								}
							}

							if matchedCount >= 1 && confidence >= 0.7 {
								normalizedName := normalizeFingerprint(cr.rule.Name)
								ruleKey := normalizedName + "|" + strings.ToLower(cr.rule.Category)
								resultChan <- matchResult{
									match: &models.FingerprintMatch{
										Name:       cr.rule.Name,
										Category:   cr.rule.Category,
										Version:    cr.rule.Version,
										Confidence: confidence,
										Evidence:   evidence,
										RuleID:     cr.rule.ID,
									},
									ruleKey: ruleKey,
								}
							}
						}
					}
				}()
			}
		}

		checkedRules += len(slowRules)
	}

	// 等待所有工作协程完成
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 收集结果（去重）
	for result := range resultChan {
		if !seenFingerprints[result.ruleKey] {
			seenFingerprints[result.ruleKey] = true
			matches = append(matches, *result.match)
		}
	}

	fmt.Printf("✅ 精准识别完成: 检查了 %d/%d 条规则，找到 %d 个高质量指纹\n", checkedRules, len(e.Rules), len(matches))

	// 🔥 安全机制：如果智能筛选结果太少且没有匹配，触发全量扫描
	if len(matches) == 0 && e.SmartIndex != nil && len(rulesToCheck) < 20 && len(rulesToCheck) < len(e.Rules) {
		fmt.Printf("⚠️ 未找到任何指纹且筛选规则极少(%d条)，触发全量扫描\n", len(rulesToCheck))
		oldSmartIndex := e.SmartIndex
		e.SmartIndex = nil
		fallbackMatches := e.identifyFingerprintsWithClient(resp, body, client)
		e.SmartIndex = oldSmartIndex
		return fallbackMatches
	}

	return matches
}

// MatchRule 匹配单个规则（公开方法供API使用）
func (e *FingerprintEngine) MatchRule(resp *http.Response, body string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	return e.matchRule(resp, body, "", rule, evidence)
}

// matchRuleWithPrefilter 带正则预过滤的规则匹配（优化3：正则预过滤）
// 🔥 核心优化：在执行复杂正则前，先用 strings.Contains 快速预检
func (e *FingerprintEngine) matchRuleWithPrefilter(resp *http.Response, body string, bodyLower string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	return e.matchRuleWithPrefilterClient(resp, body, bodyLower, rule, evidence, e.Client)
}

func (e *FingerprintEngine) matchRuleWithPrefilterClient(resp *http.Response, body string, bodyLower string, rule *models.FingerprintRuleData, evidence map[string]string, client *http.Client) bool {
	// 🔥 优化3：正则预过滤 - 只对 Body Regex 规则生效
	if rule.Type == "body" && rule.Method == "regex" {
		// 从正则表达式中提取关键词进行预过滤
		keyword := extractRegexKeyword(rule.Content)
		if keyword != "" {
			// 先用极快的 strings.Contains 预检（使用预计算的 bodyLower）
			if !strings.Contains(bodyLower, strings.ToLower(keyword)) {
				// 关键词都不存在，正则绝对不可能匹配，直接跳过
				return false
			}
		}
	}

	// 预过滤通过，执行正常的规则匹配
	return e.matchRuleWithClient(resp, body, bodyLower, rule, evidence, client)
}

// extractRegexKeyword 从正则表达式中提取关键词用于预过滤
// 例如：(?i)<script[^>]+src=["'][^"']*vue\.min\.js["'] -> "vue"
func extractRegexKeyword(regexPattern string) string {
	// 移除常见的正则修饰符
	pattern := strings.TrimPrefix(regexPattern, "(?i)")
	pattern = strings.TrimPrefix(pattern, "(?m)")
	pattern = strings.TrimPrefix(pattern, "(?s)")

	// 提取纯文本关键词（至少3个字符的连续字母数字）
	// 优先提取较长的关键词
	var keywords []string

	// 匹配连续的字母数字字符（至少3个）
	matches := regexKeywordExtract.FindAllString(pattern, -1)

	for _, match := range matches {
		// 过滤掉常见的正则关键字
		lower := strings.ToLower(match)
		if lower != "script" && lower != "link" && lower != "href" &&
			lower != "src" && lower != "div" && lower != "span" &&
			lower != "class" && lower != "type" && lower != "name" {
			keywords = append(keywords, match)
		}
	}

	// 返回最长的关键词（更具特征性）
	if len(keywords) > 0 {
		longest := keywords[0]
		for _, kw := range keywords {
			if len(kw) > len(longest) {
				longest = kw
			}
		}
		return longest
	}

	return ""
}

// matchRule 匹配单个规则
func (e *FingerprintEngine) matchRule(resp *http.Response, body string, bodyLower string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	return e.matchRuleWithClient(resp, body, bodyLower, rule, evidence, e.Client)
}

func (e *FingerprintEngine) matchRuleWithClient(resp *http.Response, body string, bodyLower string, rule *models.FingerprintRuleData, evidence map[string]string, client *http.Client) bool {
	// 🔥 判断是否为主动指纹（有实际路径的规则）
	// 被动指纹：path 为空、"/"、"{{BaseURL}}"、"{{baseurl}}" 等 -> 不检查 path，只匹配内容
	// 主动指纹：path 是实际路径如 "/admin"、"/druid" -> 需要检查 path 匹配
	isActiveFingerprint := false
	rulePath := ""

	if rule.Path != "" {
		// 清理规则中的 path（移除 {{BaseURL}} 等）
		rulePath = strings.ReplaceAll(rule.Path, "{{BaseURL}}", "")
		rulePath = strings.ReplaceAll(rulePath, "{{baseurl}}", "")
		rulePath = strings.ReplaceAll(rulePath, "{{Baseurl}}", "")
		rulePath = strings.TrimSpace(rulePath)

		// 判断是否为主动指纹：清理后的路径不为空且不为根路径
		if rulePath != "" && rulePath != "/" {
			isActiveFingerprint = true
		}
	}

	// 🔥 只有主动指纹才检查 path 匹配
	// 被动指纹（path为空/"/"/"{{BaseURL}}"）不检查 path，直接匹配内容
	if isActiveFingerprint {
		currentPath := ""
		if resp.Request != nil && resp.Request.URL != nil {
			currentPath = resp.Request.URL.Path
		}

		// 确保 rulePath 以 / 开头
		if !strings.HasPrefix(rulePath, "/") {
			rulePath = "/" + rulePath
		}

		// 检查当前路径是否匹配规则路径
		// 支持前缀匹配：/druid 可以匹配 /druid、/druid/、/druid/index.html
		if !strings.HasPrefix(currentPath, rulePath) {
			// 路径不匹配，跳过此规则（主动指纹需要通过 ActiveProbe 探测）
			return false
		}
		// 路径匹配，记录到 evidence
		evidence["matched_path"] = currentPath
	}

	// 🔥 检查主规则类型
	var mainMatched bool
	switch rule.Type {
	case "header":
		mainMatched = e.matchHeader(resp, rule, evidence)
	case "body":
		mainMatched = e.matchBody(body, bodyLower, rule, evidence)
	case "title":
		mainMatched = e.matchTitle(body, rule, evidence)
	case "path":
		mainMatched = e.matchPath(resp.Request.URL.Path, rule, evidence)
	case "favicon":
		mainMatched = e.matchFaviconWithClient(resp.Request.URL.String(), rule, evidence, client)
	case "status":
		mainMatched = e.matchStatus(resp.StatusCode, rule, evidence)
	default:
		return false
	}

	// 🔥 如果主规则未匹配，直接返回 false
	if !mainMatched {
		return false
	}

	// 🔥 检查 StatusCode AND 条件（如果存在）
	// 这是 active_fingerprint 格式的关键：status_code 和 keyword 是 AND 关系
	if rule.StatusCode != "" {
		statusStr := fmt.Sprintf("%d", resp.StatusCode)
		statusCodes := strings.Split(rule.StatusCode, "|")
		statusMatched := false
		for _, code := range statusCodes {
			if strings.TrimSpace(code) == statusStr {
				statusMatched = true
				evidence["status_code"] = statusStr
				break
			}
		}
		if !statusMatched {
			// 状态码不匹配，整个规则不匹配
			return false
		}
	}

	// 🔥 检查 Headers AND 条件（如果存在且非空）
	// headers: null 或 {} 直接跳过，不影响匹配结果
	for requiredKey, requiredVal := range rule.Headers {
		actualVal := resp.Header.Get(requiredKey)
		if actualVal == "" {
			return false
		}
		// 值为空字符串表示只检查 key 存在；否则做 contains 匹配
		if requiredVal != "" && !strings.Contains(strings.ToLower(actualVal), strings.ToLower(requiredVal)) {
			return false
		}
		evidence["header_"+requiredKey] = actualVal
	}

	return true
}

// matchHeader 匹配HTTP头
func (e *FingerprintEngine) matchHeader(resp *http.Response, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	// 遍历所有响应头进行匹配（已包含 Server、X-Powered-By 等）
	for headerName, headerValues := range resp.Header {
		for _, headerValue := range headerValues {
			fullHeader := headerName + ": " + headerValue
			if e.matchString(fullHeader, "", rule, evidence, "header") {
				return true
			}
			if e.matchString(headerValue, "", rule, evidence, "header") {
				return true
			}
		}
	}
	return false
}

// matchBody 匹配响应体
func (e *FingerprintEngine) matchBody(body string, bodyLower string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	return e.matchString(body, bodyLower, rule, evidence, "body")
}

// matchTitle 匹配页面标题
func (e *FingerprintEngine) matchTitle(body string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	title := extractTitle(body)
	return e.matchString(title, "", rule, evidence, "title")
}

// matchPath 匹配URL路径
func (e *FingerprintEngine) matchPath(path string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	return e.matchString(path, "", rule, evidence, "path")
}

// matchStatus 匹配HTTP状态码
func (e *FingerprintEngine) matchStatus(statusCode int, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	statusStr := fmt.Sprintf("%d", statusCode)
	return e.matchString(statusStr, "", rule, evidence, "status")
}

// matchFavicon 匹配favicon（智能提取favicon路径 + 缓存）
func (e *FingerprintEngine) matchFavicon(baseURL string, rule *models.FingerprintRuleData, evidence map[string]string) bool {
	return e.matchFaviconWithClient(baseURL, rule, evidence, e.Client)
}

func (e *FingerprintEngine) matchFaviconWithClient(baseURL string, rule *models.FingerprintRuleData, evidence map[string]string, client *http.Client) bool {
	// 🔥 使用favicon缓存
	faviconURL, body := e.getFaviconWithCacheWithClient(baseURL, client)
	if faviconURL == "" || body == nil {
		return false
	}

	// 🔥 支持多种hash方法
	matched := false

	switch rule.Method {
	case "md5":
		// MD5 hash
		hash := md5.Sum(body)
		hashStr := hex.EncodeToString(hash[:])
		if rule.Content == hashStr {
			evidence["favicon_md5"] = hashStr
			matched = true
		}

	case "hash", "mmh3", "faviconhash":
		// MurmurHash3 hash（标准favicon hash）
		mmh3Hash := calculateMMH3Hash(body)
		hashStr := fmt.Sprintf("%d", mmh3Hash)

		// 支持正数和负数形式的匹配
		if rule.Content == hashStr {
			evidence["favicon_hash"] = hashStr
			matched = true
		}

	default:
		// 默认使用字符串匹配（兜底）
		return e.matchString(string(body), "", rule, evidence, "favicon")
	}

	return matched
}

// getFaviconWithCache 使用缓存获取favicon
func (e *FingerprintEngine) getFaviconWithCache(baseURL string) (string, []byte) {
	return e.getFaviconWithCacheWithClient(baseURL, e.Client)
}

func (e *FingerprintEngine) getFaviconWithCacheWithClient(baseURL string, client *http.Client) (string, []byte) {
	if !e.Config.EnableFaviconCache {
		// 缓存未启用，直接获取
		return e.getFaviconWithSmartDetectionWithClient(baseURL, client)
	}

	// 1. 检查缓存
	cacheKey := baseURL
	e.FaviconCacheMutex.RLock()
	if cached, ok := e.FaviconCache[cacheKey]; ok {
		// 检查是否过期
		if time.Since(cached.CachedAt).Seconds() < float64(e.Config.FaviconCacheTTL) {
			// 🔥 P0-1: 使用atomic操作更新HitCount（修复竞态条件）
			atomic.AddInt32(&cached.HitCount, 1)
			e.FaviconCacheMutex.RUnlock()
			// 🔥 缓存命中
			if cached.Exists {
				return cached.URL, cached.Body
			}
			return "", nil
		}
	}
	e.FaviconCacheMutex.RUnlock()

	// 2. 缓存未命中或已过期，重新获取
	faviconURL, body := e.getFaviconWithSmartDetectionWithClient(baseURL, client)

	// 3. 写入缓存
	e.FaviconCacheMutex.Lock()
	defer e.FaviconCacheMutex.Unlock()

	// 清理过期缓存（避免缓存无限增长）
	if len(e.FaviconCache) >= e.Config.FaviconCacheSize {
		e.evictOldestFaviconCache()
	}

	// 保存到缓存
	e.FaviconCache[cacheKey] = &FaviconCacheItem{
		URL:      faviconURL,
		Body:     body,
		Exists:   (body != nil),
		CachedAt: time.Now(),
		HitCount: 0,
	}

	return faviconURL, body
}

// evictOldestFaviconCache 清理最旧的favicon缓存（LRU策略）
func (e *FingerprintEngine) evictOldestFaviconCache() {
	var oldestKey string
	var oldestTime time.Time
	first := true

	for key, item := range e.FaviconCache {
		if first || item.CachedAt.Before(oldestTime) {
			oldestKey = key
			oldestTime = item.CachedAt
			first = false
		}
	}

	if oldestKey != "" {
		delete(e.FaviconCache, oldestKey)
	}
}

// getFaviconWithSmartDetection 智能检测并获取favicon
func (e *FingerprintEngine) getFaviconWithSmartDetection(baseURL string) (string, []byte) {
	return e.getFaviconWithSmartDetectionWithClient(baseURL, e.Client)
}

func (e *FingerprintEngine) getFaviconWithSmartDetectionWithClient(baseURL string, client *http.Client) (string, []byte) {
	if client == nil {
		client = e.Client
	}
	// 🔥 极速优化：直接尝试默认favicon路径，跳过HTML解析
	parsedBaseURL, err := url.Parse(baseURL)
	if err != nil {
		return "", nil
	}

	// 🔥 只尝试默认路径，不解析HTML（节省一次请求）
	defaultFaviconURL := fmt.Sprintf("%s://%s/favicon.ico", parsedBaseURL.Scheme, parsedBaseURL.Host)

	faviconResp, err := client.Get(defaultFaviconURL)
	if err != nil {
		return "", nil
	}
	defer faviconResp.Body.Close()

	if faviconResp.StatusCode == 200 {
		// 🔥 限制favicon大小为100KB
		body, err := io.ReadAll(io.LimitReader(faviconResp.Body, 100*1024))
		if err == nil && len(body) > 0 {
			return defaultFaviconURL, body
		}
	}

	return "", nil
}

// extractFaviconPath 从HTML中提取favicon路径
func extractFaviconPath(html string) string {
	for _, re := range faviconPatterns {
		matches := re.FindStringSubmatch(html)
		if len(matches) > 1 {
			return matches[1]
		}
	}
	return ""
}

// matchString 通用字符串匹配（优化版本，使用缓存的正则表达式）
// contentLower: 预计算的小写内容，避免对同一 body 重复 ToLower（传空则内部计算）
func (e *FingerprintEngine) matchString(content string, contentLower string, rule *models.FingerprintRuleData, evidence map[string]string, matchType string) bool {
	switch rule.Method {
	case "regex":
		// 使用并发安全的正则表达式缓存
		cacheKey := fmt.Sprintf("regex_%s_%s", matchType, rule.Content)
		re, exists := e.getCompiledRegexSafe(cacheKey, rule.Content)
		if !exists {
			return false
		}

		if re.MatchString(content) {
			evidence[matchType] = content
			return true
		}
	case "contains":
		// 🔥 支持 & 分隔的多关键词"与"匹配（AND逻辑）
		// 🔥 支持 | 分隔的多关键词"或"匹配（OR逻辑）
		if contentLower == "" {
			contentLower = strings.ToLower(content)
		}
		ruleContent := rule.Content

		// 🔥 优先检查 & 分隔符（AND逻辑）- 例如 "druid&login"
		if strings.Contains(ruleContent, "&") {
			keywords := strings.Split(ruleContent, "&")
			allMatched := true
			matchedKeywords := make([]string, 0, len(keywords))

			for _, keyword := range keywords {
				keyword = strings.TrimSpace(keyword)
				if keyword == "" {
					continue
				}
				if strings.Contains(contentLower, strings.ToLower(keyword)) {
					matchedKeywords = append(matchedKeywords, keyword)
				} else {
					allMatched = false
					break
				}
			}

			if allMatched && len(matchedKeywords) > 0 {
				// 记录所有匹配的关键词
				evidence[matchType] = strings.Join(matchedKeywords, " & ")
				return true
			}
			return false
		}

		// 检查是否包含 | 分隔符（OR逻辑）- 例如 "druid|login"
		if strings.Contains(ruleContent, "|") {
			keywords := strings.Split(ruleContent, "|")
			for _, keyword := range keywords {
				keyword = strings.TrimSpace(keyword)
				if keyword != "" && strings.Contains(contentLower, strings.ToLower(keyword)) {
					evidence[matchType] = keyword // 记录匹配到的关键词
					return true
				}
			}
			return false
		}

		// 单关键词模式
		if strings.Contains(contentLower, strings.ToLower(ruleContent)) {
			evidence[matchType] = content
			return true
		}
	case "equals":
		eqLower := contentLower
		if eqLower == "" {
			eqLower = strings.ToLower(content)
		}
		if eqLower == strings.ToLower(rule.Content) {
			evidence[matchType] = content
			return true
		}
	}
	return false
}

// 全局预编译正则表达式（避免热路径上重复编译）
var (
	titleRegex          = regexp.MustCompile(`(?i)<title[^>]*>([^<]*)</title>`)
	regexKeywordExtract = regexp.MustCompile(`[a-zA-Z0-9]{3,}`)
	faviconPatterns     = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<link[^>]+rel=["'](?:shortcut )?icon["'][^>]+href=["']([^"']+)["']`),
		regexp.MustCompile(`(?i)<link[^>]+href=["']([^"']+)["'][^>]+rel=["'](?:shortcut )?icon["']`),
	}
)

// extractTitle 提取页面标题（优化版本）
func extractTitle(html string) string {
	matches := titleRegex.FindStringSubmatch(html)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

func normalizeBatchURLKey(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, "http/") || strings.HasPrefix(value, "https/") {
		value = strings.Replace(value, "http/", "http://", 1)
		value = strings.Replace(value, "https/", "https://", 1)
	}
	if !strings.HasPrefix(strings.ToLower(value), "http://") && !strings.HasPrefix(strings.ToLower(value), "https://") {
		value = "http://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "/")
	}
	path := strings.TrimSuffix(parsed.EscapedPath(), "/")
	if path == "/" {
		path = ""
	}
	query := ""
	if parsed.RawQuery != "" {
		query = "?" + parsed.RawQuery
	}
	return strings.ToLower(parsed.Host) + path + query
}

func resultFingerprintCount(result *models.FingerprintResult) int {
	if result == nil || strings.TrimSpace(result.Fingerprints) == "" || result.Fingerprints == "[]" {
		return 0
	}
	var matches []models.FingerprintMatch
	if err := json.Unmarshal([]byte(result.Fingerprints), &matches); err == nil {
		return len(matches)
	}
	return 0
}

func betterFingerprintResult(candidate, current *models.FingerprintResult) bool {
	if current == nil {
		return true
	}
	candidateCount := resultFingerprintCount(candidate)
	currentCount := resultFingerprintCount(current)
	if candidateCount != currentCount {
		return candidateCount > currentCount
	}
	if candidate.StatusCode >= 200 && candidate.StatusCode < 400 && (current.StatusCode < 200 || current.StatusCode >= 400) {
		return true
	}
	return candidate.ResponseTime > 0 && (current.ResponseTime == 0 || candidate.ResponseTime < current.ResponseTime)
}

// BatchScan 批量扫描URL列表 (并发优化版本，支持用户配置)
func (e *FingerprintEngine) BatchScan(urls []string, projectID, taskID uint, userConfig map[string]interface{}, scanMode ...string) ([]*models.FingerprintResult, error) {
	if e.initErr != nil {
		return nil, e.initErr
	}
	if len(urls) == 0 {
		return []*models.FingerprintResult{}, nil
	}

	// 🔥 FINGERPRINT-P0-10: 添加详细日志追踪URL重复问题
	fmt.Printf("\n🔍 [BatchScan] 收到扫描请求:\n")
	fmt.Printf("   - URL数量: %d\n", len(urls))
	fmt.Printf("   - URL列表: %v\n", urls)

	// 🔥 FINGERPRINT-P0-9: URL去重 - 避免重复扫描同一个URL
	urlSet := make(map[string]bool)
	uniqueURLs := make([]string, 0, len(urls))
	duplicateCount := 0
	duplicateURLs := make([]string, 0)

	for _, rawURL := range urls {
		urlValue := strings.TrimSpace(rawURL)
		if urlValue == "" {
			continue
		}
		normalizedURL := normalizeBatchURLKey(urlValue)

		if !urlSet[normalizedURL] {
			urlSet[normalizedURL] = true
			uniqueURLs = append(uniqueURLs, urlValue) // 保留原始URL格式
		} else {
			duplicateCount++
			duplicateURLs = append(duplicateURLs, urlValue)
			fmt.Printf("   ⚠️ 发现重复URL: %s (标准化: %s)\n", urlValue, normalizedURL)
		}
	}

	if duplicateCount > 0 {
		fmt.Printf("🔥 [BatchScan] URL去重: 原始%d个URL，去重后%d个URL，跳过%d个重复URL\n",
			len(urls), len(uniqueURLs), duplicateCount)
		fmt.Printf("   重复的URL: %v\n", duplicateURLs)
	} else {
		fmt.Printf("✅ [BatchScan] 无重复URL，全部%d个URL都是唯一的\n", len(urls))
	}

	// 使用去重后的URL列表
	urls = uniqueURLs
	if len(urls) == 0 {
		return []*models.FingerprintResult{}, nil
	}

	scanConfig := *e.Config
	maxWorkers := scanConfig.MaxWorkers

	// 用户配置只作用于本次批量任务，避免并发批次互相改写共享引擎配置/HTTP Client。
	if userConfig != nil {
		fmt.Printf("📊 用户配置: %+v\n", userConfig)

		if concurrency, ok := userConfig["concurrency"].(float64); ok && concurrency > 0 {
			maxWorkers = int(concurrency)
			fmt.Printf("📊 使用用户配置的concurrency: %d\n", maxWorkers)
		} else if maxWorkersVal, ok := userConfig["maxWorkers"].(float64); ok && maxWorkersVal > 0 {
			maxWorkers = int(maxWorkersVal)
			fmt.Printf("📊 使用用户配置的maxWorkers(float64): %d\n", maxWorkers)
		} else if maxWorkersInt, ok := userConfig["maxWorkers"].(int); ok && maxWorkersInt > 0 {
			maxWorkers = maxWorkersInt
			fmt.Printf("📊 使用用户配置的maxWorkers(int): %d\n", maxWorkers)
		} else if maxThreads, ok := userConfig["maxThreads"].(float64); ok && maxThreads > 0 {
			maxWorkers = int(maxThreads)
			fmt.Printf("📊 使用用户配置的maxThreads: %d\n", maxWorkers)
		}

		if requestTimeout, ok := userConfig["request_timeout"].(float64); ok && requestTimeout > 0 {
			scanConfig.RequestTimeout = int(requestTimeout)
			fmt.Printf("📊 使用用户配置的request_timeout: %d秒\n", scanConfig.RequestTimeout)
		}
		if connectTimeout, ok := userConfig["connect_timeout"].(float64); ok && connectTimeout > 0 {
			scanConfig.ConnectTimeout = int(connectTimeout)
			fmt.Printf("📊 使用用户配置的connect_timeout: %d秒\n", scanConfig.ConnectTimeout)
		}
		if requestDelay, ok := userConfig["request_delay"].(float64); ok && requestDelay >= 0 {
			scanConfig.RequestDelay = int(requestDelay)
			fmt.Printf("📊 使用用户配置的request_delay: %dms\n", scanConfig.RequestDelay)
		}
	}
	scanConfig = *clampFingerprintEngineConfig(&scanConfig)

	if maxWorkers <= 0 {
		maxWorkers = 1
	}

	// 限制最大并发数（从配置文件读取）
	if scanConfig.MaxWorkersLimit > 0 && maxWorkers > scanConfig.MaxWorkersLimit {
		maxWorkers = scanConfig.MaxWorkersLimit
	}

	if len(urls) < maxWorkers {
		maxWorkers = len(urls)
	}
	if maxWorkers <= 0 {
		maxWorkers = 1
	}

	scanClient := e.Client
	if client, err := newFingerprintHTTPClient(&scanConfig); err == nil && client != nil {
		// 本批次使用独立 HTTP Client 承载用户超时配置，避免改写共享引擎状态。
		scanClient = client
	} else {
		fmt.Printf("⚠️ 创建批量扫描本地HTTP客户端失败，已阻止本批次直连: %v\n", err)
		scanClient = utils.NewFailingHTTPClient(time.Duration(scanConfig.RequestTimeout)*time.Second, err)
	}

	fmt.Printf("📊 最终引擎配置: MaxWorkers=%d, RequestTimeout=%d秒, ConnectTimeout=%d秒, RequestDelay=%dms\n",
		maxWorkers, scanConfig.RequestTimeout, scanConfig.ConnectTimeout, scanConfig.RequestDelay)

	fmt.Printf("🚀 批量扫描开始: %d 个URL，并发数: %d\n", len(urls), maxWorkers)

	// 创建channel
	urlChan := make(chan string, len(urls))
	resultChan := make(chan *models.FingerprintResult, len(urls))
	errorChan := make(chan error, len(urls))

	// 启动worker goroutines
	for i := 0; i < maxWorkers; i++ {
		go func() {
			for url := range urlChan {
				// 🔥 修正URL格式（处理缺少://的情况）
				targetURL := url

				// 检测并修正格式错误（如 http/xxx 或 https/xxx）
				if strings.HasPrefix(url, "http/") || strings.HasPrefix(url, "https/") {
					// 修正为正确格式
					targetURL = strings.Replace(url, "http/", "http://", 1)
					targetURL = strings.Replace(targetURL, "https/", "https://", 1)
					fmt.Printf("🔧 修正URL格式: %s → %s\n", url, targetURL)
				} else if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
					// 优先尝试HTTPS
					targetURL = "https://" + url
				}

				fmt.Printf("🚀 开始扫描: %s\n", targetURL)

				// 🔥 应用请求延迟配置
				if scanConfig.RequestDelay > 0 {
					time.Sleep(time.Duration(scanConfig.RequestDelay) * time.Millisecond)
				}

				result, err := e.scanTargetWithClient(targetURL, projectID, taskID, scanClient, &scanConfig, scanMode...)
				if err != nil {
					// 如果HTTPS失败且原URL没有协议前缀，尝试HTTP
					if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
						targetURL = "http://" + url
						fmt.Printf("🔄 HTTPS失败，尝试HTTP: %s\n", targetURL)

						// 🔥 重试前也应用延迟
						if scanConfig.RequestDelay > 0 {
							time.Sleep(time.Duration(scanConfig.RequestDelay) * time.Millisecond)
						}

						if result2, err2 := e.scanTargetWithClient(targetURL, projectID, taskID, scanClient, &scanConfig, scanMode...); err2 == nil {
							fmt.Printf("✅ 扫描完成，发送结果: %s\n", targetURL)
							resultChan <- result2
							continue
						}
					}
					fmt.Printf("⚠️ 扫描 %s 失败: %v\n", url, err)
					errorChan <- err
				} else {
					fmt.Printf("✅ 扫描完成，发送结果: %s\n", targetURL)
					resultChan <- result
				}
			}
		}()
	}

	// 发送URL到channel
	for _, url := range urls {
		urlChan <- url
	}
	close(urlChan)

	// 收集结果：同一站点保留指纹最多/状态更好的结果，避免批量中重复 URL 或协议回退产生不稳定覆盖。
	resultsByURL := make(map[string]*models.FingerprintResult)
	processedCount := 0

	for processedCount < len(urls) {
		select {
		case result := <-resultChan:
			if result != nil {
				key := normalizeBatchURLKey(result.URL)
				if betterFingerprintResult(result, resultsByURL[key]) {
					resultsByURL[key] = result
				}
			}
			processedCount++
			fmt.Printf("📊 进度: %d/%d 个URL已处理\n", processedCount, len(urls))
		case <-errorChan:
			processedCount++
			fmt.Printf("📊 进度: %d/%d 个URL已处理（含失败）\n", processedCount, len(urls))
		}
	}

	results := make([]*models.FingerprintResult, 0, len(resultsByURL))
	for _, result := range resultsByURL {
		results = append(results, result)
	}
	sort.SliceStable(results, func(i, j int) bool {
		return results[i].URL < results[j].URL
	})

	// 🔥 P1-4: 批量插入数据库（提升效率）
	if len(results) > 0 {
		fmt.Printf("💾 开始批量保存 %d 条指纹结果到数据库...\n", len(results))
		batchSize := 100 // 每批100条
		for i := 0; i < len(results); i += batchSize {
			end := i + batchSize
			if end > len(results) {
				end = len(results)
			}
			batch := results[i:end]

			// 使用CreateInBatches批量插入
			if err := e.DB.CreateInBatches(batch, batchSize).Error; err != nil {
				fmt.Printf("⚠️ 批量保存失败 (批次 %d-%d): %v\n", i, end, err)
				// 失败时尝试逐条插入
				for _, result := range batch {
					if err := e.DB.Create(result).Error; err != nil {
						fmt.Printf("⚠️ 单条保存失败: %s - %v\n", result.URL, err)
					}
				}
			} else {
				fmt.Printf("✅ 批量保存成功 (批次 %d-%d)\n", i, end)
			}
		}
		fmt.Printf("✅ 批量扫描完成: %d 个URL，成功 %d 个，已保存到数据库\n", len(urls), len(results))
	} else {
		fmt.Printf("✅ 批量扫描完成: %d 个URL，成功 0 个\n", len(urls))
	}

	return results, nil
}

// getBuiltinRules 获取内置指纹规则
func (e *FingerprintEngine) getBuiltinRules() []*models.FingerprintRule {
	builtinRules := []*models.FingerprintRule{
		{
			ID:       1,
			Name:     "Apache HTTP Server",
			Category: "web-server",
			Version:  "",
			Rules:    `[{"type":"header","method":"contains","content":"Apache","confidence":0.8}]`,
			Priority: 5,
		},
		{
			ID:       2,
			Name:     "Nginx",
			Category: "web-server",
			Version:  "",
			Rules:    `[{"type":"header","method":"contains","content":"nginx","confidence":0.8}]`,
			Priority: 5,
		},
		{
			ID:       3,
			Name:     "WordPress",
			Category: "cms",
			Version:  "",
			Rules:    `[{"type":"body","method":"contains","content":"wp-content","confidence":0.7},{"type":"body","method":"contains","content":"wp-includes","confidence":0.7}]`,
			Priority: 4,
		},
		{
			ID:       4,
			Name:     "PHP",
			Category: "programming-language",
			Version:  "",
			Rules:    `[{"type":"header","method":"contains","content":"PHP","confidence":0.8}]`,
			Priority: 4,
		},
		{
			ID:       5,
			Name:     "IIS",
			Category: "web-server",
			Version:  "",
			Rules:    `[{"type":"header","method":"contains","content":"IIS","confidence":0.8}]`,
			Priority: 5,
		},
		{
			ID:       6,
			Name:     "jQuery",
			Category: "javascript-framework",
			Version:  "",
			Rules:    `[{"type":"body","method":"regex","content":"jquery[.-]([\\d.]+)(?:\\.min)?\\.js","confidence":0.6}]`,
			Priority: 3,
		},
		{
			ID:       7,
			Name:     "Bootstrap",
			Category: "css-framework",
			Version:  "",
			Rules:    `[{"type":"body","method":"contains","content":"bootstrap","confidence":0.6}]`,
			Priority: 3,
		},
	}

	fmt.Printf("📦 加载了 %d 条内置指纹规则\n", len(builtinRules))
	return builtinRules
}

// normalizeFingerprint 标准化指纹名称，只处理分隔符变体
func normalizeFingerprint(name string) string {
	// 转换为小写
	normalized := strings.ToLower(name)

	// 只移除分隔符，保留核心名称
	normalized = strings.ReplaceAll(normalized, "-", "")
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, " ", "")

	return normalized
}

// toValidUTF8 将字符串转换为有效的UTF-8（移除或替换非法字节）
func toValidUTF8(s string) string {
	// 使用strings.ToValidUTF8将非法UTF-8字节替换为�（U+FFFD）
	return strings.ToValidUTF8(s, "?")
}

// calculateMMH3Hash 计算favicon的MurmurHash3值（Shodan/Fofa标准）
func calculateMMH3Hash(faviconData []byte) int32 {
	// 🔥 标准做法：先base64编码，再计算mmh3 hash
	encoded := base64.StdEncoding.EncodeToString(faviconData)

	// 使用murmur3计算hash
	hasher := murmur3.New32()
	hasher.Write([]byte(encoded))
	hash32 := hasher.Sum32()

	// 🔥 转换为int32（支持负数）
	return int32(hash32)
}

// 🔥 ActiveProbe 主动指纹探测：探测带有特定路径的规则
// deduplicateByCategory 按 Category 去重：同一分类只保留置信度最高的一个
// 空 Category 的指纹全部保留（不同名称视为不同指纹）
func deduplicateByCategory(matches []models.FingerprintMatch) []models.FingerprintMatch {
	// 🔥 修复去重逻辑：按 "名称+分类" 去重，而不是只按分类
	// 这样可以保留不同的指纹（如 WordPress、Drupal），即使它们属于同一分类（cms）

	// 先按置信度降序排序
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].Confidence > matches[j].Confidence
	})

	seen := make(map[string]bool)
	var result []models.FingerprintMatch

	for _, m := range matches {
		// 🔥 使用 "名称+分类" 作为唯一键
		name := strings.ToLower(strings.TrimSpace(m.Name))
		cat := strings.ToLower(strings.TrimSpace(m.Category))
		key := name + "|" + cat

		if !seen[key] {
			seen[key] = true
			result = append(result, m)
		}
	}

	return result
}

// simHash 计算字符串的 SimHash 值（64位），用于相似度比较
func simHash(text string) uint64 {
	words := strings.Fields(strings.ToLower(text))
	var v [64]int
	for _, word := range words {
		h := fnv64(word)
		for i := 0; i < 64; i++ {
			if (h>>uint(i))&1 == 1 {
				v[i]++
			} else {
				v[i]--
			}
		}
	}
	var fingerprint uint64
	for i := 0; i < 64; i++ {
		if v[i] > 0 {
			fingerprint |= 1 << uint(i)
		}
	}
	return fingerprint
}

// fnv64 FNV-1a 64位哈希
func fnv64(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// simHashSimilarity 计算两个 SimHash 的相似度（0.0~1.0）
func simHashSimilarity(a, b uint64) float64 {
	xor := a ^ b
	diff := 0
	for xor != 0 {
		diff++
		xor &= xor - 1
	}
	return 1.0 - float64(diff)/64.0
}

// extractDOMStructure 提取 HTML 的标签结构（去除文本内容），用于 DOM 哈希比对
func extractDOMStructure(body string) string {
	re := regexp.MustCompile(`<[a-zA-Z][^>]*>`)
	tags := re.FindAllString(body, -1)
	// 只保留标签名，去除属性
	tagRe := regexp.MustCompile(`<([a-zA-Z][a-zA-Z0-9]*)`)
	var sb strings.Builder
	for _, tag := range tags {
		m := tagRe.FindStringSubmatch(tag)
		if len(m) > 1 {
			sb.WriteString(strings.ToLower(m[1]))
			sb.WriteByte(' ')
		}
	}
	return sb.String()
}

// SPABaseline SPA泛解析基线数据
type SPABaseline struct {
	IsActive    bool   // 是否启用泛解析过滤
	BodyHash    uint64 // 基线 body SimHash
	DOMHash     uint64 // 基线 DOM 结构 SimHash
	Size        int    // 基线响应体大小
	ContentType string // 基线 Content-Type
	WordCount   int    // 基线词汇量
}

// calibrateBaselineWithCtx 采集目标的泛解析基线（请求3个随机不存在路径），支持 context 超时
func (e *FingerprintEngine) calibrateBaselineWithCtx(ctx context.Context, baseURL string, client ...*http.Client) SPABaseline {
	httpClient := e.Client
	if len(client) > 0 && client[0] != nil {
		httpClient = client[0]
	}
	randomPaths := []string{
		fmt.Sprintf("/yokan-probe-%d-notexist", fnv64(baseURL)%100000),
		fmt.Sprintf("/probe-check-%d", fnv64(baseURL+"-2")%100000),
		fmt.Sprintf("/random-baseline-%d", fnv64(baseURL+"-3")%100000),
	}

	type probeResp struct {
		body        string
		contentType string
		statusCode  int
	}
	var probes []probeResp

	for _, path := range randomPaths {
		// 🔥 检查 context 是否已超时
		if ctx.Err() != nil {
			fmt.Printf("⚠️ 泛解析基线: context 已超时，跳过\n")
			return SPABaseline{IsActive: false}
		}
		req, err := http.NewRequestWithContext(ctx, "GET", baseURL+path, nil)
		if err != nil {
			continue
		}
		applyFingerprintRequestHeaders(req)
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 50000))
		resp.Body.Close()
		ct := resp.Header.Get("Content-Type")
		probes = append(probes, probeResp{body: string(body), contentType: ct, statusCode: resp.StatusCode})
	}

	// 如果没有任何探测返回200，说明不是泛解析
	has200 := false
	for _, p := range probes {
		if p.statusCode == 200 && len(p.body) > 100 {
			has200 = true
			break
		}
	}
	if !has200 {
		fmt.Printf("🔍 泛解析基线: 目标返回非200，无需SPA过滤\n")
		return SPABaseline{IsActive: false}
	}

	// 用第一个200响应作为基线
	var baseline probeResp
	for _, p := range probes {
		if p.statusCode == 200 && len(p.body) > 100 {
			baseline = p
			break
		}
	}

	bl := SPABaseline{
		IsActive:    true,
		BodyHash:    simHash(baseline.body),
		DOMHash:     simHash(extractDOMStructure(baseline.body)),
		Size:        len(baseline.body),
		ContentType: baseline.contentType,
		WordCount:   len(strings.Fields(baseline.body)),
	}
	fmt.Printf("🔍 泛解析基线: size=%d, words=%d, ct=%s, bodyHash=%d, domHash=%d\n",
		bl.Size, bl.WordCount, bl.ContentType, bl.BodyHash, bl.DOMHash)
	return bl
}

// isSPAFallback 三级漏斗判断响应是否为 SPA 泛解析兜底页面
// L1: Content-Type 快速校验（纳秒级）
// L2: Size + 词汇量校验（微秒级）
// L3: SimHash + DOM 哈希深度校验（毫秒级）
func isSPAFallback(respBody string, respSize int, respContentType string, probePath string, bl SPABaseline) bool {
	if !bl.IsActive {
		return false
	}

	// === L1: Content-Type 快速校验 ===
	// 如果探测路径暗示非HTML资源，但返回了 text/html，大概率是SPA兜底
	ctLower := strings.ToLower(respContentType)
	isHTMLResponse := strings.Contains(ctLower, "text/html")
	pathLower := strings.ToLower(probePath)

	// 探测的是API/配置/脚本类路径，但返回了HTML → 直接判定为兜底
	nonHTMLExtensions := []string{".json", ".xml", ".env", ".sql", ".js", ".css", ".txt", ".yaml", ".yml", ".conf", ".ini", ".log"}
	for _, ext := range nonHTMLExtensions {
		if strings.HasSuffix(pathLower, ext) && isHTMLResponse {
			fmt.Printf("   L1过滤: 路径%s期望非HTML但返回text/html\n", probePath)
			return true
		}
	}
	// API路径返回HTML也是兜底特征
	apiPrefixes := []string{"/api/", "/v1/", "/v2/", "/graphql", "/rest/"}
	for _, prefix := range apiPrefixes {
		if strings.HasPrefix(pathLower, prefix) && isHTMLResponse {
			fmt.Printf("   L1过滤: API路径%s返回text/html\n", probePath)
			return true
		}
	}

	// === L2: Size + 词汇量快速校验 ===
	// 响应大小与基线误差在5%以内 → 高度可疑
	if bl.Size > 0 {
		sizeDiff := abs(respSize - bl.Size)
		sizeRatio := float64(sizeDiff) / float64(bl.Size)
		wordCount := len(strings.Fields(respBody))
		wordDiff := abs(wordCount - bl.WordCount)
		wordRatio := 0.0
		if bl.WordCount > 0 {
			wordRatio = float64(wordDiff) / float64(bl.WordCount)
		}

		// 大小和词汇量都在5%以内 → 几乎确定是同一页面
		if sizeRatio < 0.05 && wordRatio < 0.05 {
			fmt.Printf("   L2过滤: size差异=%.1f%%, words差异=%.1f%%\n", sizeRatio*100, wordRatio*100)
			return true
		}
	}

	// === L3: SimHash + DOM 深度校验（仅对穿透L1/L2的少量请求执行）===
	bodyHash := simHash(respBody)
	bodySim := simHashSimilarity(bodyHash, bl.BodyHash)
	if bodySim > 0.90 {
		fmt.Printf("   L3过滤: body SimHash相似度=%.2f\n", bodySim)
		return true
	}

	domHash := simHash(extractDOMStructure(respBody))
	domSim := simHashSimilarity(domHash, bl.DOMHash)
	if domSim > 0.95 {
		fmt.Printf("   L3过滤: DOM结构相似度=%.2f\n", domSim)
		return true
	}

	return false
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (e *FingerprintEngine) ActiveProbe(targetURL string, projectID, taskID uint) []models.FingerprintMatch {
	return e.activeProbeWithClient(targetURL, projectID, taskID, e.Client, e.Config)
}

func (e *FingerprintEngine) activeProbeWithClient(targetURL string, projectID, taskID uint, client *http.Client, config *EngineConfig) []models.FingerprintMatch {
	if e.initErr != nil {
		fmt.Printf("⚠️ 主动探测代理初始化失败: %v\n", e.initErr)
		return nil
	}
	if client == nil {
		client = e.Client
	}
	if config == nil {
		config = e.Config
	}
	var matches []models.FingerprintMatch
	seenFingerprints := make(map[string]bool)

	ctx := context.Background()

	// 解析目标URL
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		fmt.Printf("⚠️ 主动探测: 解析URL失败: %v\n", err)
		return matches
	}
	baseURL := fmt.Sprintf("%s://%s", parsedURL.Scheme, parsedURL.Host)

	// 🔥 SPA泛解析基线校准：采集随机路径的响应作为基线
	bl := e.calibrateBaselineWithCtx(ctx, baseURL, client)
	if bl.IsActive {
		fmt.Printf("🎯 主动探测: 检测到可能的SPA泛解析，已启用三级漏斗过滤\n")
	}

	// 🔥 收集所有需要探测的路径和对应的规则
	pathRules := make(map[string][]*activeProbeRule)
	totalActiveRules := 0 // 统计总的主动规则数

	e.CacheMutex.RLock()
	for _, rule := range e.Rules {
		ruleData, exists := e.ParsedRulesCache[rule.ID]
		if !exists {
			continue
		}
		ruleDataCopy := append([]models.FingerprintRuleData(nil), ruleData...)

		for _, rd := range ruleDataCopy {
			// 只处理有路径的规则
			if rd.Path != "" && rd.Path != "/" {
				path := rd.Path
				// 🔥 清理 {{BaseURL}} 格式，如 "{{BaseURL}}/" -> "/" 或 "{{BaseURL}}/admin" -> "/admin"
				path = strings.ReplaceAll(path, "{{BaseURL}}", "")
				path = strings.ReplaceAll(path, "{{baseurl}}", "")
				// 跳过只有根路径的规则
				if path == "" || path == "/" {
					continue
				}
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
				pathRules[path] = append(pathRules[path], &activeProbeRule{
					Rule:     rule,
					RuleData: rd,
				})
				totalActiveRules++
			}
		}
	}
	e.CacheMutex.RUnlock()

	if len(pathRules) == 0 {
		return matches
	}

	// 🔥 统计路径重复情况
	duplicateCount := totalActiveRules - len(pathRules)
	fmt.Printf("🎯 主动探测统计:\n")
	fmt.Printf("   - 总规则数: %d 条\n", totalActiveRules)
	fmt.Printf("   - 唯一路径: %d 个\n", len(pathRules))
	fmt.Printf("   - 路径重复: %d 次 (%.1f%%)\n", duplicateCount, float64(duplicateCount)/float64(totalActiveRules)*100)

	// 🔥 显示重复最多的前5个路径
	type pathStat struct {
		path  string
		count int
	}
	var pathStats []pathStat
	for path, rules := range pathRules {
		if len(rules) > 1 {
			pathStats = append(pathStats, pathStat{path, len(rules)})
		}
	}
	sort.Slice(pathStats, func(i, j int) bool {
		return pathStats[i].count > pathStats[j].count
	})
	if len(pathStats) > 0 {
		fmt.Printf("   - 重复最多的路径:\n")
		for i := 0; i < len(pathStats) && i < 5; i++ {
			fmt.Printf("     %s: %d个规则\n", pathStats[i].path, pathStats[i].count)
		}
	}

	// 🔥 限制并发数，避免对目标造成过大压力
	maxConcurrent := 10
	if len(pathRules) < maxConcurrent {
		maxConcurrent = len(pathRules)
	}

	type probeResult struct {
		Path    string
		Matches []models.FingerprintMatch
	}

	pathChan := make(chan string, len(pathRules))
	resultChan := make(chan probeResult, len(pathRules))
	var wg sync.WaitGroup

	// 启动工作协程
	for i := 0; i < maxConcurrent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range pathChan {
				// 🔥 P1-2: 主动探测速率限制（避免触发WAF）
				if config.RequestDelay > 0 {
					time.Sleep(time.Duration(config.RequestDelay) * time.Millisecond)
				}

				rules := pathRules[path]
				probeURL := baseURL + path

				// 🔥 记录开始时间（用于计算响应时间）
				startTime := time.Now()

				req, err := http.NewRequestWithContext(ctx, "GET", probeURL, nil)
				if err != nil {
					continue
				}
				applyFingerprintRequestHeaders(req)
				req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

				resp, err := client.Do(req)
				if err != nil {
					continue
				}

				// 读取响应体
				maxBodySize := int64(50000) // 主动探测允许更大的响应体
				body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
				resp.Body.Close()
				bodyStr := string(body)

				// 🔥 计算响应时间（毫秒）
				responseTime := time.Since(startTime).Milliseconds()

				// 🔥 SPA泛解析三级漏斗过滤
				if resp.StatusCode == 200 && bl.IsActive {
					ct := resp.Header.Get("Content-Type")
					if isSPAFallback(bodyStr, len(body), ct, path, bl) {
						fmt.Printf("   🚫 跳过路径 %s（SPA泛解析兜底页面）\n", path)
						continue
					}
				}

				// 🔥 提取标题
				title := extractTitle(bodyStr)
				if title == "" {
					title = "未知"
				}

				// 🔥 计算响应体大小
				contentLength := len(body)

				// 匹配规则
				var pathMatches []models.FingerprintMatch
				for _, apr := range rules {
					evidence := make(map[string]string)

					// 🔥 修复BUG：主动指纹必须同时检查状态码和内容
					// 使用 matchRule 统一处理，它会检查所有条件（路径、状态码、内容）
					matched := e.matchRuleWithClient(resp, bodyStr, strings.ToLower(bodyStr), &apr.RuleData, evidence, client)

					if matched {
						// 🔥 保存完整的探测信息
						evidence["probe_path"] = path
						evidence["probe_status"] = fmt.Sprintf("%d", resp.StatusCode)
						evidence["probe_title"] = title                                   // 🔥 保存标题
						evidence["probe_size"] = fmt.Sprintf("%d", contentLength)         // 🔥 保存大小
						evidence["probe_response_time"] = fmt.Sprintf("%d", responseTime) // 🔥 保存响应时间
						pathMatches = append(pathMatches, models.FingerprintMatch{
							Name:       apr.Rule.Name,
							Category:   apr.Rule.Category,
							Version:    apr.Rule.Version,
							Confidence: apr.RuleData.Confidence,
							Evidence:   evidence,
							RuleID:     apr.Rule.ID,
						})
					}
				}

				if len(pathMatches) > 0 {
					// 🔥 详细日志：显示该路径匹配了哪些指纹
					matchNames := make([]string, len(pathMatches))
					for i, m := range pathMatches {
						matchNames[i] = m.Name
					}
					fmt.Printf("   ✅ %s [%d] → %v\n", path, resp.StatusCode, matchNames)
					resultChan <- probeResult{Path: path, Matches: pathMatches}
				} else {
					fmt.Printf("   ⚪ %s [%d] → 无匹配\n", path, resp.StatusCode)
				}
			}
		}()
	}

	// 发送路径到channel
	for path := range pathRules {
		pathChan <- path
	}
	close(pathChan)

	// 等待所有工作协程完成
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 收集结果
	totalMatches := 0
	for result := range resultChan {
		totalMatches += len(result.Matches)
		for _, m := range result.Matches {
			key := m.Name + "|" + m.Category
			if !seenFingerprints[key] {
				seenFingerprints[key] = true
				matches = append(matches, m)
			}
		}
	}

	// 🔥 主动探测结果统计
	duplicateMatches := totalMatches - len(matches)
	fmt.Printf("🎯 主动探测结果:\n")
	fmt.Printf("   - 原始匹配: %d 个\n", totalMatches)
	fmt.Printf("   - 去重后: %d 个\n", len(matches))
	if duplicateMatches > 0 {
		fmt.Printf("   - 去除重复: %d 个 (%.1f%%)\n", duplicateMatches, float64(duplicateMatches)/float64(totalMatches)*100)
	}

	return matches
}

// activeProbeRule 主动探测规则
type activeProbeRule struct {
	Rule     *models.FingerprintRule
	RuleData models.FingerprintRuleData
}
