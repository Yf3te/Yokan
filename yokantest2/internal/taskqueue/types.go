package taskqueue

import "encoding/json"

// 任务类型常量
const (
	TypeFingerprintBatch    = "fingerprint:batch_scan"
	TypeSubdomainQuery      = "subdomain:query"
	TypePortScanSync        = "port_scan:sync"
	TypeHostCollision       = "host_collision:scan"
	TypeSubsidiaryQuery     = "subsidiary:query"
	TypeSwaggerAutoTest     = "swagger:auto_test"
	TypeICPQuery            = "icp:query"
	TypeSearchFOFA          = "search:fofa"
	TypeSearchHunter        = "search:hunter"
	TypeSearchQuark         = "search:quark"
	TypeSearchShodan        = "search:shodan"
	TypeAttackChain         = "attack_chain:execute"
	TypeFileLeakScan        = "file_leak:scan"
	TypeExternalToolExecute = "tool:external_execute"
)

// FingerprintBatchPayload 指纹批量扫描任务载荷
type FingerprintBatchPayload struct {
	TaskID            string   `json:"task_id"`
	URLs              []string `json:"urls"`
	ProjectID         uint     `json:"project_id"`
	TaskDBID          uint     `json:"task_db_id"`
	ScanMode          string   `json:"scan_mode"`
	UserID            uint     `json:"user_id"`
	CaptureScreenshot bool     `json:"capture_screenshot"`
}

// SubdomainQueryPayload 子域名查询任务载荷
type SubdomainQueryPayload struct {
	TaskID           string   `json:"task_id"`
	Domains          []string `json:"domains"`
	Timeout          int      `json:"timeout"`
	Threads          int      `json:"threads"`
	UseBrute         bool     `json:"use_brute"`
	UseJSCrawl       bool     `json:"use_js_crawl"`
	UseZoneTransfer  bool     `json:"use_zone_transfer"`
	UsePermutation   bool     `json:"use_permutation"`
	FilterWildcard   bool     `json:"filter_wildcard"`
	UseHeaderMining  bool     `json:"use_header_mining"`
	UseSearchDorking bool     `json:"use_search_dorking"`
}

// PortScanSyncPayload 端口扫描同步任务载荷
type PortScanSyncPayload struct {
	TaskID      string   `json:"task_id"`
	Targets     []string `json:"targets"`
	Ports       string   `json:"ports"`
	Threads     int      `json:"threads"`
	Timeout     int      `json:"timeout"`
	ServiceScan bool     `json:"service_scan"`
	Fingerprint bool     `json:"fingerprint"`
	PreCheck    bool     `json:"pre_check"`
}

// HostCollisionPayload Host碰撞检测任务载荷
type HostCollisionPayload struct {
	TaskID string `json:"task_id"`
	// 具体字段在改造时补充
	RawRequest json.RawMessage `json:"raw_request"`
}

// SubsidiaryQueryPayload 子公司查询任务载荷
type SubsidiaryQueryPayload struct {
	TaskID     string          `json:"task_id"`
	RawRequest json.RawMessage `json:"raw_request"`
}

// SwaggerAutoTestPayload Swagger自动测试任务载荷
type SwaggerAutoTestPayload struct {
	TaskID     string          `json:"task_id"`
	RawRequest json.RawMessage `json:"raw_request"`
}

// ICPQueryPayload ICP查询任务载荷
type ICPQueryPayload struct {
	TaskID     string          `json:"task_id"`
	RawRequest json.RawMessage `json:"raw_request"`
}

// SearchEnginePayload 搜索引擎查询任务载荷
type SearchEnginePayload struct {
	TaskID     string          `json:"task_id"`
	Engine     string          `json:"engine"` // fofa/hunter/quark/shodan
	RawRequest json.RawMessage `json:"raw_request"`
}

// ProxyConfigSnapshot 将 API 进程当前全局代理配置随任务载荷一起传给独立 Worker。
// Worker 容器可能有自己的 data/global-config.json，不能依赖它读取到用户刚保存的配置。
type ProxyConfigSnapshot struct {
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	HTTPProxy  string `json:"http_proxy"`
	HTTPSProxy string `json:"https_proxy"`
}

// AttackChainPayload 攻击链执行任务载荷
type AttackChainPayload struct {
	TaskID    string                 `json:"task_id"`
	ChainID   uint                   `json:"chain_id"`
	Input     string                 `json:"input"`
	ProjectID uint                   `json:"project_id"`
	Options   map[string]interface{} `json:"options"`
}

// FileLeakScanPayload 文件泄露扫描任务载荷。
// 该任务直接对应 file_leak_scan_tasks.id，扫描结果实时落 PG，状态同步写 Redis + PG。
type FileLeakScanPayload struct {
	TaskID             uint                 `json:"task_id"`
	TargetURLs         []string             `json:"target_urls"`
	ScanModes          []string             `json:"scan_modes"`
	MaxDepth           int                  `json:"max_depth"`
	Concurrency        int                  `json:"concurrency"`
	GlobalConcurrency  int                  `json:"global_concurrency"`
	TargetTimeout      int                  `json:"target_timeout"`
	RequestTimeout     int                  `json:"request_timeout"`
	VerifyFiles        bool                 `json:"verify_files"`
	CustomDict         []string             `json:"custom_dict,omitempty"`
	DictCategory       string               `json:"dict_category,omitempty"`
	ExcludeExtensions  []string             `json:"exclude_extensions"`
	ExcludeStatusCodes []int                `json:"exclude_status_codes"`
	EnableAIFilter     bool                 `json:"enable_ai_filter"`
	CustomHeaders      string               `json:"custom_headers,omitempty"`
	BaseApiPath        string               `json:"base_api_path,omitempty"`
	ProxyConfig        *ProxyConfigSnapshot `json:"proxy_config,omitempty"`
}

// ExternalToolExecutePayload 外部工具异步执行任务载荷。
// 仅保存轻量参数和最终输出预览，避免 /tools/debug 长 HTTP 等待和大输出反复刷前端。
type ExternalToolExecutePayload struct {
	TaskID      string                 `json:"task_id"`
	ToolID      uint                   `json:"tool_id,omitempty"`
	ToolName    string                 `json:"tool_name,omitempty"`
	Params      map[string]interface{} `json:"params,omitempty"`
	FastOutput  bool                   `json:"fast_output"`
	OutputLimit int                    `json:"output_limit,omitempty"`
}
