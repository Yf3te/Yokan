package crawler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"yokantest2/internal/utils"
)

// XiaolanbenCrawler 小蓝本爬虫
type XiaolanbenCrawler struct {
	Cookie   string
	Headless bool
}

// AppResult APP结果
type AppResult struct {
	Name     string `json:"name"`
	Link     string `json:"link"`
	Platform string `json:"platform"`
}

// MediaResult 媒体结果（小程序、公众号）
type MediaResult struct {
	Name string `json:"name"`
	Link string `json:"link"`
	Type string `json:"type"` // xcx=小程序, wechat=公众号
}

// CrawlResult 爬取结果
type CrawlResult struct {
	CompanyName string        `json:"company_name"`
	CompanyID   string        `json:"company_id"`
	Apps        []AppResult   `json:"apps"`
	Medias      []MediaResult `json:"medias"`
	Error       string        `json:"error,omitempty"`
}

// NewXiaolanbenCrawler 创建爬虫
func NewXiaolanbenCrawler(cookie string) *XiaolanbenCrawler {
	return &XiaolanbenCrawler{
		Cookie:   cookie,
		Headless: true,
	}
}

// CrawlCompany 爬取公司的APP和小程序数据
func (c *XiaolanbenCrawler) CrawlCompany(keyword string) (*CrawlResult, error) {
	result := &CrawlResult{}

	if c.Cookie == "" {
		return nil, fmt.Errorf("未配置Cookie")
	}

	proxyServer, err := resolveXiaolanbenBrowserProxyServer(nil)
	if err != nil {
		return nil, fmt.Errorf("小蓝本浏览器代理配置无效，已阻止直连: %w", err)
	}

	// 创建chromedp上下文
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", c.Headless),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		chromedp.UserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
	)
	if proxyServer != "" {
		opts = append(opts, chromedp.Flag("proxy-server", proxyServer))
	}

	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancel()

	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()

	// 设置超时
	ctx, cancel = context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	// 解析Cookie字符串为network.Cookie格式
	cookies := c.parseNetworkCookies()
	fmt.Printf("🔍 [小蓝本] 解析到 %d 个Cookie\n", len(cookies))

	// 第一步：设置Cookie并访问搜索页面
	searchURL := fmt.Sprintf("https://sou.xiaolanben.com/search?keyword=%s", keyword)
	fmt.Printf("🔍 [小蓝本] 访问搜索页面: %s\n", searchURL)

	err = chromedp.Run(ctx,
		// 使用network.SetCookies设置Cookie（更可靠的方式）
		chromedp.ActionFunc(func(ctx context.Context) error {
			return network.SetCookies(cookies).Do(ctx)
		}),
		// 访问搜索页面
		chromedp.Navigate(searchURL),
		chromedp.WaitVisible(`body`, chromedp.ByQuery),
		chromedp.Sleep(3*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("访问搜索页面失败: %v", err)
	}

	// 检查是否需要登录
	var currentURL string
	chromedp.Run(ctx, chromedp.Location(&currentURL))
	fmt.Printf("🔍 [小蓝本] 当前URL: %s\n", currentURL)
	if strings.Contains(currentURL, "/login") {
		return nil, fmt.Errorf("Cookie已过期，需要重新登录")
	}

	// 等待页面完全加载
	chromedp.Run(ctx, chromedp.Sleep(2*time.Second))

	// 第二步：使用JavaScript获取第一个公司链接
	var companyHref string
	var companyName string
	err = chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				// 查找公司链接
				var links = document.querySelectorAll('a[href*="/company/"]');
				if (links.length > 0) {
					return links[0].href;
				}
				return '';
			})()
		`, &companyHref),
	)
	if err != nil || companyHref == "" {
		// 尝试等待更长时间
		fmt.Println("⚠️ [小蓝本] 首次未找到公司链接，等待页面加载...")
		chromedp.Run(ctx, chromedp.Sleep(3*time.Second))
		err = chromedp.Run(ctx,
			chromedp.Evaluate(`
				(function() {
					var links = document.querySelectorAll('a[href*="/company/"]');
					if (links.length > 0) {
						return links[0].href;
					}
					return '';
				})()
			`, &companyHref),
		)
		if err != nil || companyHref == "" {
			// 打印页面内容用于调试
			var pageHTML string
			chromedp.Run(ctx, chromedp.OuterHTML("body", &pageHTML, chromedp.ByQuery))
			fmt.Printf("⚠️ [小蓝本] 页面内容片段: %s\n", pageHTML[:min(500, len(pageHTML))])
			return nil, fmt.Errorf("未找到相关公司")
		}
	}

	// 提取公司ID
	parts := strings.Split(companyHref, "/company/")
	if len(parts) < 2 {
		return nil, fmt.Errorf("无法解析公司ID: %s", companyHref)
	}
	companyID := strings.Split(parts[1], "/")[0]
	companyID = strings.Split(companyID, "?")[0]
	result.CompanyID = companyID

	// 获取公司名称
	chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var links = document.querySelectorAll('a[href*="/company/"]');
				if (links.length > 0) {
					return links[0].textContent.trim();
				}
				return '';
			})()
		`, &companyName),
	)
	result.CompanyName = strings.TrimSpace(companyName)
	if result.CompanyName == "" {
		result.CompanyName = keyword
	}

	fmt.Printf("✅ [小蓝本] 找到公司: %s (ID: %s)\n", result.CompanyName, result.CompanyID)

	// 第三步：访问公司页面
	companyURL := fmt.Sprintf("https://sou.xiaolanben.com/company/%s", companyID)
	fmt.Printf("🔍 [小蓝本] 访问公司页面: %s\n", companyURL)
	err = chromedp.Run(ctx,
		chromedp.Navigate(companyURL),
		chromedp.WaitVisible(`body`, chromedp.ByQuery),
		chromedp.Sleep(3*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("访问公司页面失败: %v", err)
	}

	// 第四步：提取APP数据
	result.Apps = c.extractAppsJS(ctx)
	fmt.Printf("✅ [小蓝本] 提取到 %d 个APP\n", len(result.Apps))

	// 第五步：提取Media数据（小程序、公众号）
	result.Medias = c.extractMediasJS(ctx)
	fmt.Printf("✅ [小蓝本] 提取到 %d 个媒体项\n", len(result.Medias))

	return result, nil
}

func resolveXiaolanbenBrowserProxyServer(cfg *utils.ProxyConfig) (string, error) {
	server, _, err := utils.ResolveManagedBrowserProxyServer(cfg, utils.ProxyClassThirdPartyAPI)
	return server, err
}

// extractAppsJS 使用JavaScript提取APP数据
func (c *XiaolanbenCrawler) extractAppsJS(ctx context.Context) []AppResult {
	var apps []AppResult

	// 尝试点击APP标签页
	fmt.Println("🔍 [小蓝本] 尝试点击APP标签页...")
	chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var tab = document.querySelector('div#tab-app[role="tab"]');
				if (tab && !tab.classList.contains('is-disabled')) {
					tab.click();
					return true;
				}
				return false;
			})()
		`, nil),
		chromedp.Sleep(2*time.Second),
	)

	// 使用JavaScript提取APP数据
	var appData []map[string]string
	err := chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var results = [];
				// 查找APP元素
				var items = document.querySelectorAll('a.component-app-item');
				console.log('找到APP元素数量:', items.length);
				
				items.forEach(function(item) {
					var link = item.getAttribute('href') || '';
					var name = '';
					
					// 尝试多种选择器获取名称
					var nameEl = item.querySelector('p.name span.text');
					if (nameEl) {
						name = nameEl.textContent.trim();
					}
					if (!name) {
						nameEl = item.querySelector('p.name');
						if (nameEl) {
							name = nameEl.textContent.trim();
						}
					}
					if (!name) {
						nameEl = item.querySelector('span.text');
						if (nameEl) {
							name = nameEl.textContent.trim();
						}
					}
					
					if (name) {
						results.push({
							name: name,
							link: link
						});
					}
				});
				
				return results;
			})()
		`, &appData),
	)

	if err != nil {
		fmt.Printf("⚠️ [小蓝本] 提取APP数据失败: %v\n", err)
		return apps
	}

	fmt.Printf("🔍 [小蓝本] JavaScript返回 %d 个APP\n", len(appData))

	for _, item := range appData {
		link := item["link"]
		platform := "android"
		if strings.Contains(link, "ios") || strings.Contains(link, "apple") {
			platform = "ios"
		}
		apps = append(apps, AppResult{
			Name:     item["name"],
			Link:     link,
			Platform: platform,
		})
	}

	return apps
}

// extractMediasJS 使用JavaScript提取媒体数据
func (c *XiaolanbenCrawler) extractMediasJS(ctx context.Context) []MediaResult {
	var medias []MediaResult

	// 尝试点击Media标签页
	fmt.Println("🔍 [小蓝本] 尝试点击Media标签页...")
	chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var tab = document.querySelector('div#tab-media[role="tab"]');
				if (tab && !tab.classList.contains('is-disabled')) {
					tab.click();
					return true;
				}
				return false;
			})()
		`, nil),
		chromedp.Sleep(2*time.Second),
	)

	// 使用JavaScript提取Media数据
	var mediaData []map[string]string
	err := chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var results = [];
				// 查找Media元素
				var items = document.querySelectorAll('a.component-media-item');
				console.log('找到Media元素数量:', items.length);
				
				items.forEach(function(item) {
					var link = item.getAttribute('href') || '';
					var name = '';
					
					// 尝试多种选择器获取名称
					var nameEl = item.querySelector('div.media-item-name p');
					if (nameEl) {
						name = nameEl.textContent.trim();
					}
					if (!name) {
						nameEl = item.querySelector('div.content p');
						if (nameEl) {
							name = nameEl.textContent.trim();
						}
					}
					if (!name) {
						nameEl = item.querySelector('p');
						if (nameEl) {
							name = nameEl.textContent.trim();
						}
					}
					
					if (name) {
						results.push({
							name: name,
							link: link
						});
					}
				});
				
				return results;
			})()
		`, &mediaData),
	)

	if err != nil {
		fmt.Printf("⚠️ [小蓝本] 提取Media数据失败: %v\n", err)
		return medias
	}

	fmt.Printf("🔍 [小蓝本] JavaScript返回 %d 个Media\n", len(mediaData))

	for _, item := range mediaData {
		link := item["link"]
		mediaType := "other"
		if strings.Contains(link, "/media/xcx/") {
			mediaType = "xcx"
		} else if strings.Contains(link, "/media/wechat/") {
			mediaType = "wechat"
		}

		medias = append(medias, MediaResult{
			Name: item["name"],
			Link: link,
			Type: mediaType,
		})
	}

	return medias
}

// parseNetworkCookies 解析Cookie字符串为network.CookieParam格式
func (c *XiaolanbenCrawler) parseNetworkCookies() []*network.CookieParam {
	var cookies []*network.CookieParam

	parts := strings.Split(c.Cookie, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 {
			name := strings.TrimSpace(kv[0])
			value := strings.TrimSpace(kv[1])
			cookies = append(cookies, &network.CookieParam{
				Name:   name,
				Value:  value,
				Domain: ".xiaolanben.com",
				Path:   "/",
			})
		}
	}

	return cookies
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
