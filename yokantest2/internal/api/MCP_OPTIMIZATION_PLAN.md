# MCP 代码优化方案

## 📊 当前状态
- **代码行数**: 1957 行
- **函数数量**: 50 个
- **工具覆盖**: 45/45 (100%)
- **代码质量**: ⭐⭐⭐⭐ (4/5)

---

## 🎯 优化目标
1. 减少代码重复，提高可维护性
2. 增强错误处理和日志记录
3. 优化性能和并发处理
4. 改进工作流的智能化程度
5. 增加单元测试覆盖

---

## ⚠️ 发现的问题

### 1. 代码重复严重 (优先级: 高)

**问题描述**:
- 参数提取逻辑重复（每个函数都要做类型断言）
- 任务路径构建逻辑重复（`toolGetTaskStatus` 和 `toolStopTask`）
- 查询参数构建逻辑分散

**影响**:
- 维护成本高（修改一处需要改多处）
- 容易出错（复制粘贴导致的 bug）
- 代码冗长（1957 行可以减少到 1200 行左右）

**解决方案**:
✅ 已创建 `mcp_helpers.go` 提供通用辅助函数：
- `getStringArg()` - 统一字符串参数提取
- `getIntArg()` - 统一整数参数提取
- `getBoolArg()` - 统一布尔参数提取
- `getArrayArg()` - 统一数组参数提取
- `buildTaskPath()` - 统一任务路径构建
- `buildQueryParams()` - 统一查询参数构建

**优化示例**:
```go
// 优化前 (10 行)
func (h *MCPHandler) toolGetTaskStatus(args map[string]interface{}) (string, error) {
    taskID, ok := args["task_id"].(string)
    if !ok || taskID == "" {
        return "", fmt.Errorf("task_id 参数必填")
    }
    taskType, ok := args["task_type"].(string)
    if !ok || taskType == "" {
        return "", fmt.Errorf("task_type 参数必填")
    }
    // ...
}

// 优化后 (5 行)
func (h *MCPHandler) toolGetTaskStatus(args map[string]interface{}) (string, error) {
    taskID, err := getStringArg(args, "task_id", true)
    if err != nil { return "", err }
    taskType, err := getStringArg(args, "task_type", true)
    if err != nil { return "", err }
    // ...
}
```

---

### 2. 自动化工作流不够智能 (优先级: 高)

**问题描述**:
- `toolAutoPentestWorkflow` 是顺序执行，没有利用并发
- 步骤间没有数据传递（端口扫描结果应该传给爆破）
- 没有智能决策（发现 WordPress 应该自动推荐相关 POC）
- 失败处理简单（一个步骤失败不影响后续，但没有重试机制）

**影响**:
- 执行效率低（串行执行浪费时间）
- 智能化程度低（不能根据中间结果调整策略）
- 用户体验差（需要手动分析结果再决定下一步）

**解决方案**:
```go
// 优化建议：
// 1. 并发执行独立步骤（端口扫描和子域名枚举可以并行）
// 2. 数据流转（端口扫描 → 服务识别 → 针对性爆破）
// 3. 智能推荐（指纹识别 → 自动推荐 POC → 自动执行）
// 4. 结果聚合（生成完整的渗透测试报告）

type WorkflowContext struct {
    Target          string
    OpenPorts       []PortInfo
    Subdomains      []string
    Fingerprints    []string
    Vulnerabilities []VulnInfo
    Credentials     []CredInfo
}

func (h *MCPHandler) toolAutoPentestWorkflowV2(args map[string]interface{}) (string, error) {
    ctx := &WorkflowContext{}

    // 阶段 1: 并发信息收集
    var wg sync.WaitGroup
    wg.Add(2)
    go func() { defer wg.Done(); ctx.OpenPorts = h.scanPorts(target) }()
    go func() { defer wg.Done(); ctx.Subdomains = h.enumSubdomains(target) }()
    wg.Wait()

    // 阶段 2: 指纹识别（基于阶段 1 结果）
    ctx.Fingerprints = h.identifyFingerprints(ctx.OpenPorts, ctx.Subdomains)

    // 阶段 3: 智能 POC 推荐和执行
    recommendedPOCs := h.recommendPOCs(ctx.Fingerprints)
    ctx.Vulnerabilities = h.executePOCs(target, recommendedPOCs)

    // 阶段 4: 针对性爆破（基于开放端口）
    ctx.Credentials = h.bruteForceServices(ctx.OpenPorts)

    // 阶段 5: 生成报告
    return h.generateReport(ctx)
}
```

---

### 3. 错误处理不够完善 (优先级: 中)

**问题描述**:
- 错误信息不够详细（只返回 "失败: %v"）
- 没有错误分类（网络错误、参数错误、业务错误）
- 没有错误重试机制
- 没有日志记录

**影响**:
- 调试困难（不知道具体哪里出错）
- 用户体验差（错误信息不友好）
- 问题排查慢（没有日志追踪）

**解决方案**:
```go
// 定义错误类型
type MCPErrorType string

const (
    ErrTypeValidation MCPErrorType = "validation_error"
    ErrTypeNetwork    MCPErrorType = "network_error"
    ErrTypeAPI        MCPErrorType = "api_error"
    ErrTypeTimeout    MCPErrorType = "timeout_error"
)

type MCPError struct {
    Type    MCPErrorType
    Message string
    Details map[string]interface{}
}

// 增强的错误处理
func (h *MCPHandler) callAPIWithRetry(method, path string, body interface{}, retries int) (map[string]interface{}, error) {
    var lastErr error
    for i := 0; i < retries; i++ {
        result, err := h.callAPI(method, path, body)
        if err == nil {
            return result, nil
        }

        // 记录日志
        log.Printf("[MCP] API 调用失败 (尝试 %d/%d): %s %s - %v", i+1, retries, method, path, err)

        // 判断是否需要重试
        if !isRetryableError(err) {
            return nil, err
        }

        lastErr = err
        time.Sleep(time.Second * time.Duration(i+1)) // 指数退避
    }
    return nil, fmt.Errorf("重试 %d 次后仍然失败: %v", retries, lastErr)
}
```

---

### 4. 缺少并发控制 (优先级: 中)

**问题描述**:
- `toolAutoPentestWorkflow` 顺序执行所有步骤
- 批量操作没有并发限制（如批量指纹识别）
- 没有超时控制

**影响**:
- 执行时间长（串行执行浪费时间）
- 资源利用率低（CPU 和网络空闲）
- 可能导致资源耗尽（无限制并发）

**解决方案**:
```go
// 使用 worker pool 控制并发
type WorkerPool struct {
    workers   int
    taskQueue chan func()
    wg        sync.WaitGroup
}

func NewWorkerPool(workers int) *WorkerPool {
    pool := &WorkerPool{
        workers:   workers,
        taskQueue: make(chan func(), workers*2),
    }
    pool.start()
    return pool
}

func (p *WorkerPool) Submit(task func()) {
    p.wg.Add(1)
    p.taskQueue <- task
}

func (p *WorkerPool) Wait() {
    p.wg.Wait()
}

// 使用示例
func (h *MCPHandler) toolFingerprintBatchScanOptimized(args map[string]interface{}) (string, error) {
    urls, _ := getArrayArg(args, "urls", true)

    pool := NewWorkerPool(10) // 10 个并发
    results := make([]interface{}, len(urls))

    for i, url := range urls {
        i, url := i, url // 闭包捕获
        pool.Submit(func() {
            defer pool.wg.Done()
            results[i] = h.scanFingerprint(url.(string))
        })
    }

    pool.Wait()
    return formatResult("批量指纹识别结果", results), nil
}
```

---

### 5. 缺少缓存机制 (优先级: 低)

**问题描述**:
- 重复的 API 调用没有缓存
- 指纹规则每次都查询数据库
- POC 列表每次都重新获取

**影响**:
- 性能差（重复查询浪费资源）
- 响应慢（每次都要等待 API 返回）

**解决方案**:
```go
// 简单的内存缓存
type SimpleCache struct {
    data map[string]cacheEntry
    mu   sync.RWMutex
}

type cacheEntry struct {
    value      interface{}
    expireTime time.Time
}

func (c *SimpleCache) Get(key string) (interface{}, bool) {
    c.mu.RLock()
    defer c.mu.RUnlock()

    entry, ok := c.data[key]
    if !ok || time.Now().After(entry.expireTime) {
        return nil, false
    }
    return entry.value, true
}

func (c *SimpleCache) Set(key string, value interface{}, ttl time.Duration) {
    c.mu.Lock()
    defer c.mu.Unlock()

    c.data[key] = cacheEntry{
        value:      value,
        expireTime: time.Now().Add(ttl),
    }
}

// 使用缓存
var fingerprintCache = &SimpleCache{data: make(map[string]cacheEntry)}

func (h *MCPHandler) toolGetFingerprintRulesWithCache(args map[string]interface{}) (string, error) {
    keyword, _ := getStringArg(args, "keyword", false)
    cacheKey := fmt.Sprintf("fingerprint_rules:%s", keyword)

    // 尝试从缓存获取
    if cached, ok := fingerprintCache.Get(cacheKey); ok {
        return formatResult("指纹规则列表（缓存）", cached.(map[string]interface{})), nil
    }

    // 缓存未命中，调用 API
    result, err := h.callAPI("GET", "/fingerprint/rules?keyword="+keyword, nil)
    if err != nil {
        return "", err
    }

    // 缓存结果（5 分钟）
    fingerprintCache.Set(cacheKey, result, 5*time.Minute)

    return formatResult("指纹规则列表", result), nil
}
```

---

### 6. 缺少单元测试 (优先级: 中)

**问题描述**:
- 没有单元测试
- 没有集成测试
- 没有性能测试

**影响**:
- 代码质量无法保证
- 重构风险高（不知道改动是否破坏功能）
- 回归测试困难

**解决方案**:
```go
// mcp_handler_test.go
package api

import (
    "testing"
    "github.com/stretchr/testify/assert"
)

func TestGetStringArg(t *testing.T) {
    args := map[string]interface{}{
        "target": "example.com",
        "empty":  "",
    }

    // 测试正常情况
    val, err := getStringArg(args, "target", true)
    assert.NoError(t, err)
    assert.Equal(t, "example.com", val)

    // 测试缺失参数
    _, err = getStringArg(args, "missing", true)
    assert.Error(t, err)

    // 测试空值
    _, err = getStringArg(args, "empty", true)
    assert.Error(t, err)
}

func TestToolPortScan(t *testing.T) {
    handler := &MCPHandler{DB: setupTestDB()}

    args := map[string]interface{}{
        "target": "127.0.0.1",
        "ports":  "80,443",
    }

    result, err := handler.toolPortScan(args)
    assert.NoError(t, err)
    assert.Contains(t, result, "端口扫描结果")
}
```

---

## 📋 优化优先级

### 🔴 高优先级（立即实施）
1. ✅ **提取通用辅助函数** - 已完成 `mcp_helpers.go`
2. **优化自动化工作流** - 增加并发、数据流转、智能决策
3. **增强错误处理** - 错误分类、重试机制、日志记录

### 🟡 中优先级（近期实施）
4. **添加并发控制** - Worker Pool、超时控制
5. **增加单元测试** - 覆盖核心函数
6. **改进日志记录** - 结构化日志、追踪 ID

### 🟢 低优先级（长期优化）
7. **添加缓存机制** - 减少重复查询
8. **性能优化** - 减少内存分配、优化序列化
9. **文档完善** - API 文档、使用示例

---

## 🎯 具体优化建议

### 建议 1: 重构 `toolGetTaskStatus` 和 `toolStopTask`

**当前代码**:
```go
// 两个函数有 90% 的代码重复
func (h *MCPHandler) toolGetTaskStatus(args map[string]interface{}) (string, error) {
    taskID, ok := args["task_id"].(string)
    if !ok || taskID == "" {
        return "", fmt.Errorf("task_id 参数必填")
    }
    taskType, ok := args["task_type"].(string)
    if !ok || taskType == "" {
        return "", fmt.Errorf("task_type 参数必填")
    }

    var path string
    switch taskType {
    case "port_scan":
        path = fmt.Sprintf("/info-gathering/port-scanner/task/%s", taskID)
    // ... 重复的 switch
    }

    result, err := h.callAPI("GET", path, nil)
    // ...
}
```

**优化后**:
```go
// 使用辅助函数，代码减少 50%
func (h *MCPHandler) toolGetTaskStatus(args map[string]interface{}) (string, error) {
    taskID, err := getStringArg(args, "task_id", true)
    if err != nil { return "", err }

    taskType, err := getStringArg(args, "task_type", true)
    if err != nil { return "", err }

    path, err := buildTaskPath(taskType, taskID, "")
    if err != nil { return "", err }

    result, err := h.callAPI("GET", path, nil)
    if err != nil {
        return "", fmt.Errorf("查询任务状态失败: %v", err)
    }
    return formatResult("任务状态", result), nil
}

func (h *MCPHandler) toolStopTask(args map[string]interface{}) (string, error) {
    taskID, err := getStringArg(args, "task_id", true)
    if err != nil { return "", err }

    taskType, err := getStringArg(args, "task_type", true)
    if err != nil { return "", err }

    path, err := buildTaskPath(taskType, taskID, "stop")
    if err != nil { return "", err }

    result, err := h.callAPI("POST", path, nil)
    if err != nil {
        return "", fmt.Errorf("停止任务失败: %v", err)
    }
    return formatResult("停止任务结果", result), nil
}
```

---

### 建议 2: 增强 `toolAutoPentestWorkflow` 智能化

**当前问题**:
- 顺序执行，效率低
- 没有数据流转
- 没有智能决策

**优化方案**:
```go
func (h *MCPHandler) toolAutoPentestWorkflowEnhanced(args map[string]interface{}) (string, error) {
    target, _ := getStringArg(args, "target", true)
    depth, _ := getStringArg(args, "depth", false)
    if depth == "" { depth = "normal" }

    ctx := &WorkflowContext{
        Target: target,
        Depth:  depth,
    }

    // 阶段 1: 并发信息收集
    log.Printf("[Workflow] 开始信息收集阶段: %s", target)
    if err := h.executePhase1(ctx); err != nil {
        return "", err
    }

    // 阶段 2: 指纹识别和智能推荐
    log.Printf("[Workflow] 开始指纹识别阶段")
    if err := h.executePhase2(ctx); err != nil {
        return "", err
    }

    // 阶段 3: 漏洞扫描（基于推荐的 POC）
    log.Printf("[Workflow] 开始漏洞扫描阶段")
    if err := h.executePhase3(ctx); err != nil {
        return "", err
    }

    // 阶段 4: 针对性爆破（基于开放端口）
    if ctx.Depth == "deep" {
        log.Printf("[Workflow] 开始密码爆破阶段")
        if err := h.executePhase4(ctx); err != nil {
            return "", err
        }
    }

    // 生成报告
    return h.generateWorkflowReport(ctx), nil
}

// 阶段 1: 并发信息收集
func (h *MCPHandler) executePhase1(ctx *WorkflowContext) error {
    var wg sync.WaitGroup
    errChan := make(chan error, 2)

    // 并发执行端口扫描和子域名枚举
    wg.Add(2)

    go func() {
        defer wg.Done()
        result, err := h.toolPortScan(map[string]interface{}{
            "target": ctx.Target,
            "ports":  getPortsByDepth(ctx.Depth),
        })
        if err != nil {
            errChan <- err
            return
        }
        ctx.PortScanResult = result
    }()

    go func() {
        defer wg.Done()
        if isDomain(ctx.Target) {
            result, err := h.toolSubdomainEnum(map[string]interface{}{
                "domain": ctx.Target,
            })
            if err != nil {
                errChan <- err
                return
            }
            ctx.SubdomainResult = result
        }
    }()

    wg.Wait()
    close(errChan)

    // 检查错误
    for err := range errChan {
        if err != nil {
            return err
        }
    }

    return nil
}

// 阶段 2: 指纹识别和智能推荐
func (h *MCPHandler) executePhase2(ctx *WorkflowContext) error {
    // 指纹识别
    targetURL := ensureHTTPScheme(ctx.Target)
    fpResult, err := h.toolFingerprintScan(map[string]interface{}{
        "url": targetURL,
    })
    if err != nil {
        return err
    }
    ctx.FingerprintResult = fpResult

    // 提取指纹信息（需要解析 JSON）
    fingerprints := extractFingerprints(fpResult)

    // 智能推荐 POC
    if len(fingerprints) > 0 {
        recommendResult, err := h.toolRecommendPOCsByFingerprint(map[string]interface{}{
            "fingerprints": fingerprints,
        })
        if err == nil {
            ctx.RecommendedPOCs = extractPOCIDs(recommendResult)
        }
    }

    return nil
}

// 阶段 3: 漏洞扫描
func (h *MCPHandler) executePhase3(ctx *WorkflowContext) error {
    targetURL := ensureHTTPScheme(ctx.Target)

    // 如果有推荐的 POC，使用推荐的；否则使用全部
    var pocScanArgs map[string]interface{}
    if len(ctx.RecommendedPOCs) > 0 {
        pocScanArgs = map[string]interface{}{
            "target":  targetURL,
            "poc_ids": ctx.RecommendedPOCs,
        }
    } else {
        pocScanArgs = map[string]interface{}{
            "target": targetURL,
        }
    }

    result, err := h.toolPOCScan(pocScanArgs)
    if err != nil {
        return err
    }
    ctx.POCScanResult = result

    return nil
}

// 阶段 4: 针对性爆破
func (h *MCPHandler) executePhase4(ctx *WorkflowContext) error {
    // 从端口扫描结果中提取开放的服务
    services := extractServicesFromPortScan(ctx.PortScanResult)

    // 对每个服务进行爆破
    for _, service := range services {
        result, err := h.toolBruteForce(map[string]interface{}{
            "target":    ctx.Target,
            "service":   service.Name,
            "port":      service.Port,
            "passwords": getDefaultPasswords(),
        })
        if err != nil {
            log.Printf("[Workflow] 爆破 %s 失败: %v", service.Name, err)
            continue
        }
        ctx.BruteForceResults = append(ctx.BruteForceResults, result)
    }

    return nil
}
```

---

### 建议 3: 添加结构化日志

**当前问题**:
- 没有日志记录
- 调试困难

**优化方案**:
```go
import (
    "go.uber.org/zap"
)

var logger *zap.Logger

func init() {
    logger, _ = zap.NewProduction()
}

func (h *MCPHandler) toolPortScan(args map[string]interface{}) (string, error) {
    target, err := getStringArg(args, "target", true)
    if err != nil {
        logger.Error("端口扫描参数错误",
            zap.String("error", err.Error()),
            zap.Any("args", args),
        )
        return "", err
    }

    logger.Info("开始端口扫描",
        zap.String("target", target),
        zap.String("ports", getStringArg(args, "ports", false)),
    )

    result, err := h.callAPI("POST", "/info-gathering/port-scanner/scan", body)
    if err != nil {
        logger.Error("端口扫描失败",
            zap.String("target", target),
            zap.Error(err),
        )
        return "", fmt.Errorf("端口扫描失败: %v", err)
    }

    logger.Info("端口扫描完成",
        zap.String("target", target),
    )

    return formatResult("端口扫描结果", result), nil
}
```

---

## 📈 预期效果

实施这些优化后，预期可以达到：

1. **代码量减少 30-40%** (1957 行 → 1200 行)
2. **执行效率提升 50%** (并发执行)
3. **可维护性提升 80%** (减少重复代码)
4. **错误排查时间减少 60%** (结构化日志)
5. **智能化程度提升 100%** (数据流转和智能决策)

---

## 🚀 实施计划

### 第一阶段（已完成）
- ✅ 创建 `mcp_helpers.go` 辅助函数库

### 第二阶段（建议立即实施）
1. 重构所有工具函数使用辅助函数
2. 优化 `toolAutoPentestWorkflow` 增加并发和智能决策
3. 添加错误重试机制

### 第三阶段（近期实施）
4. 添加结构化日志
5. 实现 Worker Pool 并发控制
6. 编写单元测试

### 第四阶段（长期优化）
7. 添加缓存机制
8. 性能优化和压力测试
9. 完善文档和示例

---

## 💡 总结

你的 MCP 实现已经非常完整和功能强大，主要优化方向是：

1. **减少重复** - 提取通用函数（已完成）
2. **提升智能** - 增强工作流的自动化和智能决策
3. **改善体验** - 更好的错误处理和日志记录
4. **提高性能** - 并发执行和缓存优化

这些优化不会改变现有功能，只是让代码更优雅、更高效、更易维护！
