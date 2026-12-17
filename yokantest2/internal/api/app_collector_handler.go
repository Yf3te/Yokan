package api

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/crawler"
	"yokantest2/internal/utils"
	"yokantest2/pkg/icp"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

// AppCollectorHandler 小程序&APP收集处理器
type AppCollectorHandler struct {
	tasks      map[string]*AppCollectTask
	tasksMutex sync.RWMutex
}

func newAppCollectorHTTPClient() (*http.Client, error) {
	return utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
}

// AppCollectTask 收集任务
type AppCollectTask struct {
	ID           string      `json:"id"`
	Status       string      `json:"status"` // pending, running, completed, stopped, failed
	Progress     float64     `json:"progress"`
	Results      []AppInfo   `json:"results"`
	WxAppResults []WxAppInfo `json:"wx_app_results"`
	ProductTypes []string    `json:"product_types"`
	StartTime    time.Time   `json:"start_time"`
	EndTime      *time.Time  `json:"end_time,omitempty"`
	Error        string      `json:"error,omitempty"`
	Keyword      string      `json:"keyword"`
	Sources      []string    `json:"sources"`
	mutex        sync.RWMutex
	cancel       context.CancelFunc
}

// AppInfo APP信息
type AppInfo struct {
	Name        string `json:"name"`         // APP名称
	Developer   string `json:"developer"`    // 开发者
	Category    string `json:"category"`     // 分类
	Version     string `json:"version"`      // 版本
	UpdateTime  string `json:"update_time"`  // 更新时间
	Description string `json:"description"`  // 简介
	Logo        string `json:"logo"`         // Logo URL
	BundleID    string `json:"bundle_id"`    // Bundle ID / 包名
	Platform    string `json:"platform"`     // 平台: android/ios
	Source      string `json:"source"`       // 数据来源
	DownloadURL string `json:"download_url"` // 下载链接
}

// WxAppInfo 微信小程序信息
type WxAppInfo struct {
	Name        string `json:"name"`        // 小程序名称
	AppID       string `json:"app_id"`      // 小程序AppID
	Developer   string `json:"developer"`   // 开发者
	Category    string `json:"category"`    // 分类
	Description string `json:"description"` // 简介
	Logo        string `json:"logo"`        // Logo URL
	Source      string `json:"source"`      // 数据来源
}

// CollectedProduct 统一产品输出结构
type CollectedProduct struct {
	Name        string `json:"name"`
	Company     string `json:"company"`
	Developer   string `json:"developer"`
	Type        string `json:"type"`       // app | miniapp | quickapp | ios | android
	TypeLabel   string `json:"type_label"` // APP | 微信小程序 | 快应用 | iOS APP | Android APP
	Platform    string `json:"platform,omitempty"`
	Source      string `json:"source"`
	Category    string `json:"category,omitempty"`
	Version     string `json:"version,omitempty"`
	UpdateTime  string `json:"update_time,omitempty"`
	Description string `json:"description,omitempty"`
	Logo        string `json:"logo,omitempty"`
	BundleID    string `json:"bundle_id,omitempty"`
	AppID       string `json:"app_id,omitempty"`
}

// AppCollectRequest 收集请求
type AppCollectRequest struct {
	Keyword      string   `json:"keyword"`       // 搜索关键词（公司名/开发者名）
	Sources      []string `json:"sources"`       // 数据源: coolapk, qimai, miit, aldzs
	ProductTypes []string `json:"product_types"` // 产品类型: app, miniapp, quickapp
}

const (
	appCollectorTypeApp      = "app"
	appCollectorTypeMiniApp  = "miniapp"
	appCollectorTypeQuickApp = "quickapp"
	appCollectorTypeIOS      = "ios"
	appCollectorTypeAndroid  = "android"
)

// NewAppCollectorHandler 创建处理器
func NewAppCollectorHandler() *AppCollectorHandler {
	return &AppCollectorHandler{
		tasks: make(map[string]*AppCollectTask),
	}
}

// StartCollect 开始收集
func (h *AppCollectorHandler) StartCollect(c *gin.Context) {
	var req AppCollectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}

	if req.Keyword == "" {
		c.JSON(400, gin.H{"success": false, "message": "请提供搜索关键词"})
		return
	}

	// 默认数据源
	if len(req.Sources) == 0 {
		req.Sources = []string{"xiaolanben"}
	}
	req.ProductTypes = normalizeAppCollectorProductTypes(req.ProductTypes)

	// 创建任务
	taskID := uuid.New().String()
	ctx, cancel := context.WithCancel(context.Background())
	task := &AppCollectTask{
		ID:           taskID,
		Status:       "running",
		Progress:     0,
		Results:      []AppInfo{},
		WxAppResults: []WxAppInfo{},
		StartTime:    time.Now(),
		Keyword:      req.Keyword,
		Sources:      req.Sources,
		ProductTypes: req.ProductTypes,
		cancel:       cancel,
	}

	h.tasksMutex.Lock()
	h.tasks[taskID] = task
	h.tasksMutex.Unlock()

	// 异步执行收集
	go h.runCollect(ctx, task, req)

	c.JSON(200, gin.H{
		"success": true,
		"message": "收集任务已启动",
		"task_id": taskID,
	})
}

// runCollect 执行收集
func (h *AppCollectorHandler) runCollect(ctx context.Context, task *AppCollectTask, req AppCollectRequest) {
	defer func() {
		if r := recover(); r != nil {
			task.mutex.Lock()
			task.Status = "failed"
			task.Error = fmt.Sprintf("收集异常: %v", r)
			task.mutex.Unlock()
		}
	}()

	totalSources := len(req.Sources)
	completedSources := 0
	successfulSources := 0
	var errs []string

	for _, source := range req.Sources {
		if ctx.Err() != nil {
			h.markAppCollectStopped(task)
			return
		}

		appResults, wxResults, err := h.collectFromSource(ctx, source, req.Keyword, req.ProductTypes)
		if ctx.Err() != nil {
			h.markAppCollectStopped(task)
			return
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", source, err))
			fmt.Printf("❌ [APP收集] %s 查询失败: %v\n", source, err)
		} else {
			successfulSources++
			task.mutex.Lock()
			task.Results = dedupeAppInfos(append(task.Results, appResults...))
			task.WxAppResults = dedupeWxAppInfos(append(task.WxAppResults, wxResults...))
			task.mutex.Unlock()

			switch source {
			case "miit", "xiaolanben":
				fmt.Printf("✅ [APP收集] 工信部ICP备案查询到 %d 条APP/快应用, %d 条小程序\n", len(appResults), len(wxResults))
			case "coolapk":
				fmt.Printf("✅ [APP收集] 酷安查询到 %d 条结果\n", len(appResults))
			case "qimai":
				fmt.Printf("✅ [APP收集] 七麦查询到 %d 条结果\n", len(appResults))
			case "aldzs":
				fmt.Printf("✅ [APP收集] 阿拉丁查询到 %d 条小程序\n", len(wxResults))
			}
		}

		completedSources++
		task.mutex.Lock()
		task.Progress = float64(completedSources) / float64(totalSources) * 100
		task.mutex.Unlock()
	}

	// 完成
	task.mutex.Lock()
	if task.Status == "stopped" {
		task.mutex.Unlock()
		return
	}
	if successfulSources == 0 && len(errs) > 0 {
		task.Status = "failed"
		task.Error = strings.Join(errs, "; ")
	} else {
		task.Status = "completed"
		if len(errs) > 0 {
			task.Error = strings.Join(errs, "; ")
		}
	}
	endTime := time.Now()
	task.EndTime = &endTime
	task.Progress = 100
	task.mutex.Unlock()
}

// collectFromCoolapk 从酷安收集APP
func (h *AppCollectorHandler) collectFromCoolapk(keyword string) []AppInfo {
	var results []AppInfo

	// 生成酷安API Token
	deviceId := "34de7eef-8400-3300-8922-a1a34e7b9b4f"
	ctime := time.Now().Unix()
	md5Timestamp := h.md5Hash(strconv.FormatInt(ctime, 10))
	arg1 := "token://com.coolapk.market/c67ef5943784d09750dcfbb31020f0ab?" + md5Timestamp + "$" + deviceId + "&com.coolapk.market"
	md5Str := h.md5Hash(base64.StdEncoding.EncodeToString([]byte(arg1)))
	token := md5Str + deviceId + "0x" + strconv.FormatInt(ctime, 16)

	apiURL := "https://api.coolapk.com/v6/apk/search?searchType=developer&developer=" +
		url.QueryEscape(keyword) +
		"&page=1&firstLaunch=0&installTime=" +
		strconv.FormatInt(ctime, 10) +
		"&lastItem=13988"

	client, err := newAppCollectorHTTPClient()
	if err != nil {
		fmt.Printf("❌ [酷安] 代理配置无效: %v\n", err)
		return results
	}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		fmt.Printf("❌ [酷安] 创建请求失败: %v\n", err)
		return results
	}

	req.Header.Set("X-App-Token", token)
	req.Header.Set("X-App-Version", "10.5.3")
	req.Header.Set("User-Agent", "Dalvik/2.1.0 (Linux; U; Android 6.0.1; Nexus 6P Build/MMB29M) (#Build; google; Nexus 6P; MMB29M; 6.0.1) +CoolMarket/10.5.3-2009271")
	req.Header.Set("X-Api-Version", "10")
	req.Header.Set("X-App-Device", "QZDIzVHel5EI7UGbn92bnByOpV2dhVHSgszQyoTMzoDM2oTQCpDMwoDNyAyOsxWduByO2ADO4kjNxIDM2gjN3YDOgsDZiBTYykzYkZDNlBzY0ITZ")
	req.Header.Set("X-Dark-Mode", "0")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("X-App-Code", "2009271")
	req.Header.Set("X-App-Id", "com.coolapk.market")

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("❌ [酷安] 请求失败: %v\n", err)
		return results
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Printf("❌ [酷安] 读取响应失败: %v\n", err)
		return results
	}

	appList := gjson.Get(string(body), "data").Array()
	for _, app := range appList {
		// 转换时间戳
		updateTime := ""
		if ts := app.Get("lastupdate").Int(); ts > 0 {
			updateTime = time.Unix(ts, 0).Format("2006-01-02 15:04:05")
		}

		results = append(results, AppInfo{
			Name:        app.Get("title").String(),
			Developer:   keyword,
			Category:    app.Get("catName").String(),
			Version:     app.Get("apkversionname").String(),
			UpdateTime:  updateTime,
			Description: app.Get("shorttitle").String(),
			Logo:        app.Get("logo").String(),
			BundleID:    app.Get("apkname").String(),
			Platform:    "android",
			Source:      "酷安",
		})
	}

	return results
}

// collectFromQimai 从七麦收集APP（需要Cookie）
func (h *AppCollectorHandler) collectFromQimai(keyword string) []AppInfo {
	var results []AppInfo

	// 读取配置获取Cookie
	config := loadGlobalConfig()
	cookie := ""
	if config != nil {
		if appConfig, ok := config["app_collector"].(map[string]interface{}); ok {
			if qimaiConfig, ok := appConfig["qimai"].(map[string]interface{}); ok {
				cookie, _ = qimaiConfig["cookie"].(string)
			}
		}
	}

	if cookie == "" {
		fmt.Println("⚠️ [七麦] 未配置Cookie，跳过")
		return results
	}

	// 处理Cookie - 添加必要的同步参数
	if !strings.Contains(cookie, "synct=") {
		cookie = cookie + ";synct=1690024926.196;syncd=-1652"
	}

	// 先搜索获取公司ID
	companyID := h.searchQimaiCompany(keyword, cookie)
	if companyID == 0 {
		fmt.Println("⚠️ [七麦] 未找到相关公司")
		return results
	}

	// 获取iOS应用
	iosResults := h.getQimaiAppList(companyID, "2", cookie) // apptype=2 iOS
	results = append(results, iosResults...)

	// 获取Android应用
	androidResults := h.getQimaiAppList(companyID, "3", cookie) // apptype=3 Android
	results = append(results, androidResults...)

	return results
}

// qimaiSign 生成七麦API签名
func (h *AppCollectorHandler) qimaiSign(params string, apiPath string) string {
	key := "xyz517cda96efgh"
	timestamp := time.Now().UnixMilli() - 1515125653845
	r := base64.StdEncoding.EncodeToString([]byte(params))
	r = fmt.Sprintf("%s@#%s@#%d@#1", r, apiPath, timestamp)

	e := len(r)
	n := len(key)
	ne := ""
	for t := 0; t < e; t++ {
		ne += string(rune(int(r[t]) ^ int(key[(t+10)%n])))
	}
	return base64.StdEncoding.EncodeToString([]byte(ne))
}

// searchQimaiCompany 搜索七麦获取公司ID
func (h *AppCollectorHandler) searchQimaiCompany(keyword, cookie string) int64 {
	apiPath := "/search/android"
	params := fmt.Sprintf("%s%s%s", "1", "1", keyword) // page + market + search 排序后拼接
	analysis := h.qimaiSign(params, apiPath)

	apiURL := fmt.Sprintf("https://api.qimai.cn/search/android?page=1&search=%s&market=1&analysis=%s",
		url.QueryEscape(keyword), url.QueryEscape(analysis))

	client, err := newAppCollectorHTTPClient()
	if err != nil {
		fmt.Printf("❌ [七麦] 代理配置无效: %v\n", err)
		return 0
	}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return 0
	}

	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.80 Safari/537.36")
	req.Header.Set("Referer", "https://www.qimai.cn/")
	req.Header.Set("Accept", "application/json, text/plain, */*")

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("❌ [七麦] 搜索请求失败: %v\n", err)
		return 0
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0
	}

	data := gjson.Parse(string(body))
	if data.Get("code").String() != "10000" {
		fmt.Printf("⚠️ [七麦] 搜索API返回错误: %s\n", data.Get("msg").String())
		return 0
	}

	appList := data.Get("appList").Array()
	if len(appList) > 0 {
		companyID := appList[0].Get("company.id").Int()
		companyName := appList[0].Get("company.name").String()
		fmt.Printf("✅ [七麦] 找到公司: %s (ID: %d)\n", companyName, companyID)
		return companyID
	}
	return 0
}

// getQimaiAppList 获取七麦公司APP列表
func (h *AppCollectorHandler) getQimaiAppList(companyID int64, appType, cookie string) []AppInfo {
	var results []AppInfo

	apiPath := "/company/getCompanyApplist"
	idStr := strconv.FormatInt(companyID, 10)
	params := fmt.Sprintf("%s%s%s", appType, idStr, "1") // apptype + id + page 排序后拼接
	analysis := h.qimaiSign(params, apiPath)

	apiURL := fmt.Sprintf("https://api.qimai.cn/company/getCompanyApplist?id=%d&page=1&apptype=%s&analysis=%s",
		companyID, appType, url.QueryEscape(analysis))

	client, err := newAppCollectorHTTPClient()
	if err != nil {
		fmt.Printf("❌ [七麦] 代理配置无效: %v\n", err)
		return results
	}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return results
	}

	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.80 Safari/537.36")
	req.Header.Set("Referer", "https://www.qimai.cn/")
	req.Header.Set("Accept", "application/json, text/plain, */*")

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("❌ [七麦] 获取APP列表失败: %v\n", err)
		return results
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return results
	}

	data := gjson.Parse(string(body))
	if data.Get("code").String() != "10000" {
		fmt.Printf("⚠️ [七麦] APP列表API返回错误: %s\n", data.Get("msg").String())
		return results
	}

	platform := "ios"
	listPath := "data.iosAppInfo"
	if appType == "3" {
		platform = "android"
		listPath = "data.androidAppInfo"
	}

	appList := data.Get(listPath).Array()

	// 打印第一条数据用于调试
	if len(appList) > 0 {
		fmt.Printf("🔍 [七麦] 第一条APP数据样例: %s\n", appList[0].Raw[:min(500, len(appList[0].Raw))])
	}

	for _, app := range appList {
		appInfo := app.Get("appInfo")

		// 打印原始数据用于调试
		// fmt.Printf("DEBUG [七麦] app数据: %s\n", app.Raw)

		// 尝试多个字段获取APP名称（七麦对非VIP隐藏部分数据）
		appName := ""

		// 优先尝试从appInfo获取
		appName = appInfo.Get("appName").String()
		if appName == "" || appName == "升级为vip可查看" {
			appName = appInfo.Get("name").String()
		}
		if appName == "" || appName == "升级为vip可查看" {
			appName = appInfo.Get("trackName").String()
		}

		// 从app根级别获取
		if appName == "" || appName == "升级为vip可查看" {
			appName = app.Get("appName").String()
		}
		if appName == "" || appName == "升级为vip可查看" {
			appName = app.Get("name").String()
		}
		if appName == "" || appName == "升级为vip可查看" {
			appName = app.Get("trackName").String()
		}
		if appName == "" || appName == "升级为vip可查看" {
			appName = app.Get("title").String()
		}

		// 获取包名/BundleID - 如果名称还是空，用包名代替
		bundleID := appInfo.Get("appId").String()
		if bundleID == "" {
			bundleID = app.Get("appId").String()
		}
		if bundleID == "" {
			bundleID = appInfo.Get("bundleId").String()
		}
		if bundleID == "" {
			bundleID = app.Get("bundleId").String()
		}
		if bundleID == "" {
			bundleID = appInfo.Get("trackId").String()
		}
		if bundleID == "" {
			bundleID = app.Get("trackId").String()
		}

		// 如果名称还是空或被隐藏，使用bundleID作为名称
		if appName == "" || appName == "升级为vip可查看" {
			if bundleID != "" {
				appName = bundleID
			}
		}

		// 获取开发者
		developer := appInfo.Get("publisher").String()
		if developer == "" || developer == "升级为vip可查看" {
			developer = app.Get("publisher").String()
		}
		if developer == "" || developer == "升级为vip可查看" {
			developer = app.Get("company.name").String()
		}
		if developer == "" || developer == "升级为vip可查看" {
			developer = appInfo.Get("artistName").String()
		}
		if developer == "" || developer == "升级为vip可查看" {
			developer = app.Get("artistName").String()
		}

		// 获取图标
		logo := appInfo.Get("icon").String()
		if logo == "" {
			logo = app.Get("icon").String()
		}

		// 跳过完全没有有效信息的记录
		if appName == "" && bundleID == "" {
			continue
		}

		results = append(results, AppInfo{
			Name:        appName,
			Developer:   developer,
			Category:    app.Get("app_category").String(),
			Version:     appInfo.Get("version").String(),
			UpdateTime:  app.Get("time").String(),
			Description: appInfo.Get("description").String(),
			Logo:        logo,
			BundleID:    bundleID,
			Platform:    platform,
			Source:      "七麦数据",
		})
	}

	return results
}

// collectFromAldzs 从阿拉丁收集小程序（需要Cookie）
func (h *AppCollectorHandler) collectFromAldzs(keyword string) []WxAppInfo {
	var results []WxAppInfo

	// 读取配置获取Cookie
	config := loadGlobalConfig()
	cookie := ""
	if config != nil {
		if appConfig, ok := config["app_collector"].(map[string]interface{}); ok {
			if aldzsConfig, ok := appConfig["aldzs"].(map[string]interface{}); ok {
				cookie, _ = aldzsConfig["cookie"].(string)
			}
		}
	}

	if cookie == "" {
		fmt.Println("⚠️ [阿拉丁] 未配置Cookie，跳过")
		return results
	}

	apiURL := fmt.Sprintf("https://www.aldzs.com/api/miniprogram/search?keyword=%s&page=1&size=50",
		url.QueryEscape(keyword))

	client, err := newAppCollectorHTTPClient()
	if err != nil {
		fmt.Printf("❌ [阿拉丁] 代理配置无效: %v\n", err)
		return results
	}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return results
	}

	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("❌ [阿拉丁] 请求失败: %v\n", err)
		return results
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return results
	}

	data := gjson.Parse(string(body))
	appList := data.Get("data.list").Array()
	for _, app := range appList {
		results = append(results, WxAppInfo{
			Name:        app.Get("name").String(),
			AppID:       app.Get("appid").String(),
			Developer:   app.Get("company").String(),
			Category:    app.Get("category").String(),
			Description: app.Get("desc").String(),
			Logo:        app.Get("logo").String(),
			Source:      "阿拉丁",
		})
	}

	return results
}

// GetTaskResults 获取任务结果
func (h *AppCollectorHandler) GetTaskResults(c *gin.Context) {
	taskID := c.Param("task_id")

	h.tasksMutex.RLock()
	task, exists := h.tasks[taskID]
	h.tasksMutex.RUnlock()

	if !exists {
		c.JSON(404, gin.H{"success": false, "message": "任务不存在"})
		return
	}

	task.mutex.RLock()
	defer task.mutex.RUnlock()

	items := buildCollectedProducts(task.Keyword, task.Results, task.WxAppResults)

	c.JSON(200, gin.H{
		"success":          true,
		"task_id":          task.ID,
		"status":           task.Status,
		"progress":         task.Progress,
		"results":          task.Results,
		"wx_app_results":   task.WxAppResults,
		"items":            items,
		"totals":           buildAppCollectorTotals(task.Results, task.WxAppResults),
		"total_apps":       len(task.Results),
		"total_wx_apps":    len(task.WxAppResults),
		"total_quick_apps": countQuickApps(task.Results),
		"keyword":          task.Keyword,
		"sources":          task.Sources,
		"product_types":    task.ProductTypes,
		"error":            task.Error,
	})
}

// StopTask 停止任务
func (h *AppCollectorHandler) StopTask(c *gin.Context) {
	taskID := c.Param("task_id")

	h.tasksMutex.RLock()
	task, exists := h.tasks[taskID]
	h.tasksMutex.RUnlock()

	if !exists {
		c.JSON(404, gin.H{"success": false, "message": "任务不存在"})
		return
	}

	if task.cancel != nil {
		task.cancel()
	}
	h.markAppCollectStopped(task)

	c.JSON(200, gin.H{"success": true, "message": "任务已停止"})
}

func (h *AppCollectorHandler) markAppCollectStopped(task *AppCollectTask) {
	if task == nil {
		return
	}

	task.mutex.Lock()
	defer task.mutex.Unlock()
	if task.Status == "completed" || task.Status == "failed" || task.Status == "stopped" {
		return
	}
	task.Status = "stopped"
	endTime := time.Now()
	task.EndTime = &endTime
}

// GetSources 获取支持的数据源
func (h *AppCollectorHandler) GetSources(c *gin.Context) {
	sources := []map[string]interface{}{
		{
			"key":         "xiaolanben",
			"name":        "工信部ICP备案",
			"description": "基于工信部备案信息查询企业 APP、小程序、快应用",
			"need_config": false,
			"platform":    "all",
		},
	}

	c.JSON(200, gin.H{
		"success": true,
		"sources": sources,
		"product_types": []map[string]interface{}{
			{
				"key":         appCollectorTypeApp,
				"name":        "APP",
				"description": "查询工信部备案 APP 及第三方应用市场 APP",
			},
			{
				"key":         appCollectorTypeMiniApp,
				"name":        "小程序",
				"description": "查询工信部备案小程序及阿拉丁小程序数据",
			},
			{
				"key":         appCollectorTypeQuickApp,
				"name":        "快应用",
				"description": "查询工信部备案快应用",
			},
		},
	})
}

// md5Hash 计算MD5
func (h *AppCollectorHandler) md5Hash(text string) string {
	hash := md5.Sum([]byte(text))
	return hex.EncodeToString(hash[:])
}

// QuickSearch 快速搜索（同步模式）
func (h *AppCollectorHandler) QuickSearch(c *gin.Context) {
	var req AppCollectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"success": false, "message": "参数错误: " + err.Error()})
		return
	}

	if req.Keyword == "" {
		c.JSON(400, gin.H{"success": false, "message": "请提供搜索关键词"})
		return
	}

	// 默认使用工信部备案查询
	if len(req.Sources) == 0 {
		req.Sources = []string{"xiaolanben"}
	}
	req.ProductTypes = normalizeAppCollectorProductTypes(req.ProductTypes)

	var allResults []AppInfo
	var wxResults []WxAppInfo
	var errs []string
	successfulSources := 0

	for _, source := range req.Sources {
		appResults, sourceWxResults, err := h.collectFromSource(c.Request.Context(), source, req.Keyword, req.ProductTypes)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", source, err))
			continue
		}
		successfulSources++
		allResults = dedupeAppInfos(append(allResults, appResults...))
		wxResults = dedupeWxAppInfos(append(wxResults, sourceWxResults...))
	}

	if successfulSources == 0 && len(errs) > 0 {
		c.JSON(500, gin.H{
			"success": false,
			"message": "APP/小程序/快应用收集失败",
			"error":   strings.Join(errs, "; "),
		})
		return
	}

	items := buildCollectedProducts(req.Keyword, allResults, wxResults)

	c.JSON(200, gin.H{
		"success":          true,
		"results":          allResults,
		"wx_app_results":   wxResults,
		"items":            items,
		"totals":           buildAppCollectorTotals(allResults, wxResults),
		"total_apps":       len(allResults),
		"total_wx_apps":    len(wxResults),
		"total_quick_apps": countQuickApps(allResults),
		"keyword":          req.Keyword,
		"product_types":    req.ProductTypes,
		"warnings":         errs,
	})
}

// loadGlobalConfig 加载全局配置
func loadGlobalConfig() map[string]interface{} {
	configPath := filepath.Join("data", "global-config.json")

	data, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Printf("⚠️ [APP收集] 读取配置文件失败: %v\n", err)
		return nil
	}

	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("⚠️ [APP收集] 解析配置文件失败: %v\n", err)
		return nil
	}

	return config
}

// collectFromXiaolanben 保留旧的小蓝本抓取逻辑
func (h *AppCollectorHandler) collectFromXiaolanben(keyword string) ([]AppInfo, []WxAppInfo) {
	var appResults []AppInfo
	var wxResults []WxAppInfo

	// 读取配置获取Cookie
	config := loadGlobalConfig()
	cookie := ""
	if config != nil {
		if appConfig, ok := config["app_collector"].(map[string]interface{}); ok {
			if xlbConfig, ok := appConfig["xiaolanben"].(map[string]interface{}); ok {
				cookie, _ = xlbConfig["cookie"].(string)
			}
		}
	}

	if cookie == "" {
		fmt.Println("⚠️ [小蓝本] 未配置Cookie，跳过")
		return appResults, wxResults
	}

	// 使用chromedp爬虫
	xlbCrawler := crawler.NewXiaolanbenCrawler(cookie)
	result, err := xlbCrawler.CrawlCompany(keyword)
	if err != nil {
		fmt.Printf("❌ [小蓝本] 爬取失败: %v\n", err)
		return appResults, wxResults
	}

	// 转换APP结果
	for _, app := range result.Apps {
		appResults = append(appResults, AppInfo{
			Name:      app.Name,
			Developer: result.CompanyName,
			Platform:  app.Platform,
			Source:    "小蓝本",
		})
	}

	// 转换小程序结果
	for _, media := range result.Medias {
		if media.Type == "xcx" {
			wxResults = append(wxResults, WxAppInfo{
				Name:      media.Name,
				Developer: result.CompanyName,
				Source:    "小蓝本",
			})
		}
	}

	fmt.Printf("✅ [小蓝本] 最终获取到 %d 个APP, %d 个小程序\n", len(appResults), len(wxResults))

	return appResults, wxResults
}

// SearchByCompany 按公司名搜索
func (h *AppCollectorHandler) SearchByCompany(c *gin.Context) {
	keyword := c.Query("keyword")
	if keyword == "" {
		c.JSON(400, gin.H{"success": false, "message": "请提供公司名称"})
		return
	}

	productTypes := normalizeAppCollectorProductTypes(splitCollectorValues(c.Query("product_types")))
	appResults, wxResults, err := h.collectFromMIIT(c.Request.Context(), keyword, productTypes)
	if err != nil {
		c.JSON(500, gin.H{"success": false, "message": "工信部ICP备案查询失败", "error": err.Error()})
		return
	}

	c.JSON(200, gin.H{
		"success":          true,
		"results":          appResults,
		"wx_app_results":   wxResults,
		"items":            buildCollectedProducts(keyword, appResults, wxResults),
		"totals":           buildAppCollectorTotals(appResults, wxResults),
		"total_apps":       len(appResults),
		"total_wx_apps":    len(wxResults),
		"total_quick_apps": countQuickApps(appResults),
		"keyword":          keyword,
		"source":           "miit",
		"product_types":    productTypes,
	})
}

func (h *AppCollectorHandler) collectFromMIIT(ctx context.Context, keyword string, productTypes []string) ([]AppInfo, []WxAppInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	client := icp.NewICPCaptchaClient("")
	result, err := client.QueryProductsByUnitName(ctx, strings.TrimSpace(keyword), productTypes)
	if err != nil {
		fmt.Printf("❌ [工信部ICP备案] 查询失败: %v\n", err)
		return nil, nil, err
	}

	developer := strings.TrimSpace(result.UnitName)
	if developer == "" {
		developer = strings.TrimSpace(keyword)
	}

	var appResults []AppInfo
	var wxResults []WxAppInfo
	seenApps := make(map[string]struct{})
	seenWx := make(map[string]struct{})

	for _, name := range result.Apps {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, exists := seenApps["app:"+name]; exists {
			continue
		}
		seenApps["app:"+name] = struct{}{}
		appResults = append(appResults, AppInfo{
			Name:      name,
			Developer: developer,
			Platform:  "app",
			Source:    "工信部ICP备案",
		})
	}

	for _, name := range result.QuickApps {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, exists := seenApps["quickapp:"+name]; exists {
			continue
		}
		seenApps["quickapp:"+name] = struct{}{}
		appResults = append(appResults, AppInfo{
			Name:      name,
			Developer: developer,
			Platform:  "quickapp",
			Source:    "工信部ICP备案",
		})
	}

	for _, name := range result.MiniApps {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, exists := seenWx[name]; exists {
			continue
		}
		seenWx[name] = struct{}{}
		wxResults = append(wxResults, WxAppInfo{
			Name:      name,
			Developer: developer,
			Source:    "工信部ICP备案",
		})
	}

	return appResults, wxResults, nil
}

func (h *AppCollectorHandler) collectFromSource(ctx context.Context, source, keyword string, productTypes []string) ([]AppInfo, []WxAppInfo, error) {
	normalizedTypes := normalizeAppCollectorProductTypes(productTypes)
	typeSet := make(map[string]struct{}, len(normalizedTypes))
	for _, productType := range normalizedTypes {
		typeSet[productType] = struct{}{}
	}

	switch source {
	case "miit", "xiaolanben":
		return h.collectFromMIIT(ctx, keyword, normalizedTypes)
	case "coolapk":
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if _, ok := typeSet[appCollectorTypeApp]; !ok {
			return nil, nil, nil
		}
		return h.collectFromCoolapk(keyword), nil, nil
	case "qimai":
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if _, ok := typeSet[appCollectorTypeApp]; !ok {
			return nil, nil, nil
		}
		return h.collectFromQimai(keyword), nil, nil
	case "aldzs":
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if _, ok := typeSet[appCollectorTypeMiniApp]; !ok {
			return nil, nil, nil
		}
		return nil, h.collectFromAldzs(keyword), nil
	default:
		return nil, nil, fmt.Errorf("不支持的数据源: %s", source)
	}
}

func normalizeAppCollectorProductTypes(productTypes []string) []string {
	seen := make(map[string]struct{})
	var normalized []string

	appendType := func(productType string) {
		if _, exists := seen[productType]; exists {
			return
		}
		seen[productType] = struct{}{}
		normalized = append(normalized, productType)
	}

	for _, productType := range productTypes {
		switch strings.ToLower(strings.TrimSpace(productType)) {
		case "", "all":
			// ignore
		case appCollectorTypeApp, "apps", appCollectorTypeIOS, appCollectorTypeAndroid:
			appendType(appCollectorTypeApp)
		case appCollectorTypeMiniApp, "mini_app", "miniprogram", "mini-program", "wxapp", "wechat", "小程序":
			appendType(appCollectorTypeMiniApp)
		case appCollectorTypeQuickApp, "quick_app", "quick-app", "快应用":
			appendType(appCollectorTypeQuickApp)
		}
	}

	if len(normalized) == 0 {
		return []string{appCollectorTypeApp, appCollectorTypeMiniApp, appCollectorTypeQuickApp}
	}

	sort.SliceStable(normalized, func(i, j int) bool {
		return appCollectorTypeOrder(normalized[i]) < appCollectorTypeOrder(normalized[j])
	})
	return normalized
}

func splitCollectorValues(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' '
	})
}

func buildCollectedProducts(company string, appResults []AppInfo, wxResults []WxAppInfo) []CollectedProduct {
	items := make([]CollectedProduct, 0, len(appResults)+len(wxResults))

	for _, app := range dedupeAppInfos(appResults) {
		productType := appCollectorTypeApp
		switch strings.ToLower(strings.TrimSpace(app.Platform)) {
		case appCollectorTypeQuickApp:
			productType = appCollectorTypeQuickApp
		case appCollectorTypeIOS:
			productType = appCollectorTypeIOS
		case appCollectorTypeAndroid:
			productType = appCollectorTypeAndroid
		}

		items = append(items, CollectedProduct{
			Name:        app.Name,
			Company:     company,
			Developer:   app.Developer,
			Type:        productType,
			TypeLabel:   appCollectorTypeLabel(productType),
			Platform:    app.Platform,
			Source:      app.Source,
			Category:    app.Category,
			Version:     app.Version,
			UpdateTime:  app.UpdateTime,
			Description: app.Description,
			Logo:        app.Logo,
			BundleID:    app.BundleID,
		})
	}

	for _, wx := range dedupeWxAppInfos(wxResults) {
		items = append(items, CollectedProduct{
			Name:        wx.Name,
			Company:     company,
			Developer:   wx.Developer,
			Type:        appCollectorTypeMiniApp,
			TypeLabel:   appCollectorTypeLabel(appCollectorTypeMiniApp),
			Source:      wx.Source,
			Category:    wx.Category,
			Description: wx.Description,
			Logo:        wx.Logo,
			AppID:       wx.AppID,
		})
	}

	sort.SliceStable(items, func(i, j int) bool {
		if appCollectorTypeOrder(items[i].Type) != appCollectorTypeOrder(items[j].Type) {
			return appCollectorTypeOrder(items[i].Type) < appCollectorTypeOrder(items[j].Type)
		}
		if items[i].Source != items[j].Source {
			return items[i].Source < items[j].Source
		}
		return items[i].Name < items[j].Name
	})

	return dedupeCollectedProducts(items)
}

func buildAppCollectorTotals(appResults []AppInfo, wxResults []WxAppInfo) map[string]int {
	totals := map[string]int{
		appCollectorTypeApp:      0,
		appCollectorTypeMiniApp:  0,
		appCollectorTypeQuickApp: 0,
		appCollectorTypeIOS:      0,
		appCollectorTypeAndroid:  0,
		"all":                    0,
	}

	for _, item := range dedupeAppInfos(appResults) {
		switch strings.ToLower(strings.TrimSpace(item.Platform)) {
		case appCollectorTypeQuickApp:
			totals[appCollectorTypeQuickApp]++
		case appCollectorTypeIOS:
			totals[appCollectorTypeApp]++
			totals[appCollectorTypeIOS]++
		case appCollectorTypeAndroid:
			totals[appCollectorTypeApp]++
			totals[appCollectorTypeAndroid]++
		default:
			totals[appCollectorTypeApp]++
		}
	}

	totals[appCollectorTypeMiniApp] = len(dedupeWxAppInfos(wxResults))
	totals["all"] = len(dedupeAppInfos(appResults)) + totals[appCollectorTypeMiniApp]
	return totals
}

func dedupeAppInfos(results []AppInfo) []AppInfo {
	seen := make(map[string]struct{}, len(results))
	deduped := make([]AppInfo, 0, len(results))

	for _, item := range results {
		key := strings.ToLower(strings.TrimSpace(item.Platform)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Source)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Name)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Developer)) + "|" +
			strings.ToLower(strings.TrimSpace(item.BundleID))
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, item)
	}

	return deduped
}

func dedupeWxAppInfos(results []WxAppInfo) []WxAppInfo {
	seen := make(map[string]struct{}, len(results))
	deduped := make([]WxAppInfo, 0, len(results))

	for _, item := range results {
		key := strings.ToLower(strings.TrimSpace(item.Source)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Name)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Developer)) + "|" +
			strings.ToLower(strings.TrimSpace(item.AppID))
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, item)
	}

	return deduped
}

func dedupeCollectedProducts(items []CollectedProduct) []CollectedProduct {
	seen := make(map[string]struct{}, len(items))
	deduped := make([]CollectedProduct, 0, len(items))

	for _, item := range items {
		key := strings.ToLower(strings.TrimSpace(item.Type)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Source)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Name)) + "|" +
			strings.ToLower(strings.TrimSpace(item.Developer)) + "|" +
			strings.ToLower(strings.TrimSpace(item.BundleID)) + "|" +
			strings.ToLower(strings.TrimSpace(item.AppID))
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, item)
	}

	return deduped
}

func appCollectorTypeLabel(productType string) string {
	switch productType {
	case appCollectorTypeIOS:
		return "iOS APP"
	case appCollectorTypeAndroid:
		return "Android APP"
	case appCollectorTypeMiniApp:
		return "微信小程序"
	case appCollectorTypeQuickApp:
		return "快应用"
	default:
		return "APP"
	}
}

func appCollectorTypeOrder(productType string) int {
	switch productType {
	case appCollectorTypeIOS:
		return 1
	case appCollectorTypeAndroid:
		return 2
	case appCollectorTypeApp:
		return 3
	case appCollectorTypeMiniApp:
		return 4
	case appCollectorTypeQuickApp:
		return 5
	default:
		return 99
	}
}

func countQuickApps(results []AppInfo) int {
	total := 0
	for _, item := range results {
		if item.Platform == "quickapp" {
			total++
		}
	}
	return total
}
