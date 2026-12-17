package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// HeadlessCrawler 使用 Headless Chrome 的爬虫
type HeadlessCrawler struct {
	timeout        time.Duration
	maxDepth       int
	visitedURLs    map[string]bool
	discoveredURLs map[string]bool
	networkURLs    map[string]bool
	mu             sync.Mutex
	proxyURL       string
}

var headlessRoutePatterns = []*regexp.Regexp{
	regexp.MustCompile(`href=["']([^"']+)["']`),
	regexp.MustCompile(`to=["']([^"']+)["']`),
	regexp.MustCompile(`path=["']([^"']+)["']`),
	regexp.MustCompile(`route=["']([^"']+)["']`),
	regexp.MustCompile(`data-(?:url|href|path|route)=["']([^"']+)["']`),
	regexp.MustCompile(`"(?:path|url|href|route|to)"\s*:\s*"([^"]+)"`),
	regexp.MustCompile(`["'](/[a-zA-Z0-9\-_/]+)["']`),
}

// NewHeadlessCrawler 创建 Headless 爬虫
func NewHeadlessCrawler(timeout time.Duration, maxDepth int) *HeadlessCrawler {
	return NewHeadlessCrawlerWithProxy(timeout, maxDepth, "")
}

// NewHeadlessCrawlerWithProxy 创建使用指定代理的 Headless 爬虫。
func NewHeadlessCrawlerWithProxy(timeout time.Duration, maxDepth int, proxyURL string) *HeadlessCrawler {
	return &HeadlessCrawler{
		timeout:        timeout,
		maxDepth:       maxDepth,
		visitedURLs:    make(map[string]bool),
		discoveredURLs: make(map[string]bool),
		networkURLs:    make(map[string]bool),
		proxyURL:       strings.TrimSpace(proxyURL),
	}
}

func redactHeadlessProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if username := u.User.Username(); username != "" {
		u.User = url.UserPassword(username, "***")
	} else {
		u.User = url.User("***")
	}
	return u.String()
}

// CrawlResult Headless爬虫结果
type CrawlResult struct {
	FinalURL     string   // 最终URL（重定向后）
	Routes       []string // 发现的路由
	NetworkURLs  []string // 网络请求中的URL
	JSFiles      []string // JS文件列表
	APIEndpoints []string // API端点
	Error        error
}

// Crawl 使用 Headless Chrome 爬取页面 - 完全模拟真实浏览器行为
func (hc *HeadlessCrawler) Crawl(ctx context.Context, targetURL string) (*CrawlResult, error) {
	result := &CrawlResult{
		Routes:       make([]string, 0),
		NetworkURLs:  make([]string, 0),
		JSFiles:      make([]string, 0),
		APIEndpoints: make([]string, 0),
	}

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("无效的URL: %w", err)
	}
	targetHost := parsedURL.Host

	// 🔥 创建真实浏览器配置
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-web-security", false), // 保持安全策略
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("disable-popup-blocking", true),
		chromedp.Flag("window-size", "1920,1080"),
		chromedp.Flag("start-maximized", true),
		chromedp.UserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
	)
	if hc.proxyURL != "" {
		opts = append(opts, chromedp.Flag("proxy-server", hc.proxyURL))
		fmt.Printf("    🌐 [Headless] 使用全局代理: %s\n", redactHeadlessProxyURL(hc.proxyURL))
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	defer allocCancel()

	browserCtx, browserCancel := chromedp.NewContext(allocCtx)
	defer browserCancel()

	timeoutCtx, timeoutCancel := context.WithTimeout(browserCtx, hc.timeout)
	defer timeoutCancel()

	// 🔥 监听所有网络请求
	networkURLs := make(map[string]bool)
	var networkMu sync.Mutex

	chromedp.ListenTarget(timeoutCtx, func(ev interface{}) {
		switch e := ev.(type) {
		case *network.EventRequestWillBeSent:
			networkMu.Lock()
			networkURLs[e.Request.URL] = true
			networkMu.Unlock()
		case *network.EventResponseReceived:
			networkMu.Lock()
			networkURLs[e.Response.URL] = true
			networkMu.Unlock()
		}
	})

	fmt.Printf("    🌐 [Headless] 启动真实浏览器访问: %s\n", targetURL)

	var finalURL string
	var htmlContent string

	// 🔥 第一步：导航并等待页面完全加载
	err = chromedp.Run(timeoutCtx,
		network.Enable(),
		page.Enable(),
		runtime.Enable(),
		chromedp.Navigate(targetURL),
		chromedp.WaitReady("body", chromedp.ByQuery),
	)
	if err != nil {
		return nil, fmt.Errorf("页面导航失败: %w", err)
	}

	// 🔥 第二步：等待SPA框架初始化（Vue/React/Angular）
	fmt.Printf("    ⏳ [Headless] 等待SPA框架初始化...\n")
	err = chromedp.Run(timeoutCtx,
		chromedp.Sleep(3*time.Second),
		// 等待常见SPA框架的根元素
		chromedp.ActionFunc(func(ctx context.Context) error {
			// 尝试等待Vue/React/Angular的根元素
			selectors := []string{
				"#app",         // Vue
				"#root",        // React
				"app-root",     // Angular
				"[data-v-app]", // Vue 3
				"[ng-version]", // Angular
			}
			for _, sel := range selectors {
				var exists bool
				chromedp.Evaluate(fmt.Sprintf(`document.querySelector('%s') !== null`, sel), &exists).Do(ctx)
				if exists {
					fmt.Printf("    ✅ [Headless] 检测到SPA框架元素: %s\n", sel)
					// 额外等待框架渲染
					time.Sleep(2 * time.Second)
					break
				}
			}
			return nil
		}),
	)

	// 🔥 第三步：获取最终URL和HTML
	err = chromedp.Run(timeoutCtx,
		chromedp.Location(&finalURL),
		chromedp.OuterHTML("html", &htmlContent, chromedp.ByQuery),
	)
	if err != nil {
		return nil, fmt.Errorf("获取页面内容失败: %w", err)
	}

	result.FinalURL = finalURL
	fmt.Printf("    🔄 [Headless] 最终URL: %s\n", finalURL)

	// 🔥 第四步：执行JavaScript提取路由配置
	routes := hc.extractAllRoutes(timeoutCtx, targetHost)
	result.Routes = append(result.Routes, routes...)

	// 🔥 第五步：从网络请求中提取URL
	networkMu.Lock()
	for reqURL := range networkURLs {
		if parsedReqURL, err := url.Parse(reqURL); err == nil {
			if parsedReqURL.Host == targetHost || parsedReqURL.Host == "" {
				path := parsedReqURL.Path
				if path != "" && path != "/" {
					result.NetworkURLs = append(result.NetworkURLs, path)
					if strings.HasSuffix(strings.ToLower(path), ".js") {
						result.JSFiles = append(result.JSFiles, reqURL)
					}
					if strings.Contains(path, "/api/") || strings.Contains(path, "/v1/") || strings.Contains(path, "/v2/") {
						result.APIEndpoints = append(result.APIEndpoints, path)
					}
				}
			}
		}
	}
	networkMu.Unlock()

	// 🔥 第六步：从HTML中提取路由
	htmlRoutes := hc.extractRoutesFromHTML(htmlContent)
	result.Routes = append(result.Routes, htmlRoutes...)

	// 🔥 第七步：模拟用户交互，触发更多路由
	interactionRoutes := hc.simulateUserInteraction(timeoutCtx, targetHost)
	result.Routes = append(result.Routes, interactionRoutes...)

	// 去重
	result.Routes = hc.dedup(result.Routes)
	result.NetworkURLs = hc.dedup(result.NetworkURLs)
	result.JSFiles = hc.dedup(result.JSFiles)
	result.APIEndpoints = hc.dedup(result.APIEndpoints)

	fmt.Printf("    ✅ [Headless] 完成! 路由: %d, 网络URL: %d, JS: %d, API: %d\n",
		len(result.Routes), len(result.NetworkURLs), len(result.JSFiles), len(result.APIEndpoints))

	return result, nil
}

// extractAllRoutes 从页面中提取所有路由（执行JavaScript）
func (hc *HeadlessCrawler) extractAllRoutes(ctx context.Context, targetHost string) []string {
	routes := make([]string, 0)

	// 🔥 执行JavaScript提取各种框架的路由配置
	var routesJSON string
	err := chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var routes = [];
				
				// 🔥 Vue Router 2/3
				try {
					if (window.$router && window.$router.options && window.$router.options.routes) {
						function extractVueRoutes(routeList, prefix) {
							routeList.forEach(function(r) {
								var fullPath = prefix + (r.path || '');
								if (fullPath && fullPath !== '/') routes.push(fullPath);
								if (r.children) extractVueRoutes(r.children, fullPath);
							});
						}
						extractVueRoutes(window.$router.options.routes, '');
					}
				} catch(e) {}
				
				// 🔥 Vue 3 App
				try {
					var vueApp = document.querySelector('[data-v-app]');
					if (vueApp && vueApp.__vue_app__) {
						var router = vueApp.__vue_app__.config.globalProperties.$router;
						if (router && router.options && router.options.routes) {
							router.options.routes.forEach(function(r) {
								if (r.path) routes.push(r.path);
							});
						}
					}
				} catch(e) {}
				
				// 🔥 React Router (检查history)
				try {
					if (window.__REACT_ROUTER_HISTORY__) {
						routes.push(window.__REACT_ROUTER_HISTORY__.location.pathname);
					}
				} catch(e) {}
				
				// 🔥 Next.js
				try {
					if (window.__NEXT_DATA__) {
						if (window.__NEXT_DATA__.page) routes.push(window.__NEXT_DATA__.page);
						if (window.__NEXT_DATA__.buildId) {
							// 尝试获取页面列表
							var pages = Object.keys(window.__NEXT_DATA__.props || {});
							pages.forEach(function(p) { if (p.startsWith('/')) routes.push(p); });
						}
					}
				} catch(e) {}
				
				// 🔥 Nuxt.js
				try {
					if (window.__NUXT__) {
						if (window.__NUXT__.routePath) routes.push(window.__NUXT__.routePath);
						if (window.__NUXT__.state && window.__NUXT__.state.route) {
							routes.push(window.__NUXT__.state.route.path);
						}
					}
				} catch(e) {}
				
				// 🔥 Angular Router
				try {
					var ngRoot = document.querySelector('[ng-version]');
					if (ngRoot) {
						// Angular路由通常在window.ng中
						if (window.ng && window.ng.getComponent) {
							var comp = window.ng.getComponent(ngRoot);
							if (comp && comp.router) {
								comp.router.config.forEach(function(r) {
									if (r.path) routes.push('/' + r.path);
								});
							}
						}
					}
				} catch(e) {}
				
				// 🔥 从DOM中提取所有链接
				document.querySelectorAll('a[href]').forEach(function(a) {
					var href = a.getAttribute('href');
					if (href && href.startsWith('/') && !href.startsWith('//')) {
						routes.push(href);
					}
				});
				
				// 🔥 Vue Router的router-link
				document.querySelectorAll('[to]').forEach(function(el) {
					var to = el.getAttribute('to');
					if (to && to.startsWith('/')) routes.push(to);
				});
				
				// 🔥 data-* 属性中的路径
				document.querySelectorAll('[data-href], [data-url], [data-path], [data-route]').forEach(function(el) {
					['data-href', 'data-url', 'data-path', 'data-route'].forEach(function(attr) {
						var val = el.getAttribute(attr);
						if (val && val.startsWith('/')) routes.push(val);
					});
				});
				
				// 🔥 从内联脚本中提取路由
				document.querySelectorAll('script:not([src])').forEach(function(script) {
					var content = script.textContent;
					// 匹配 path: "/xxx" 或 "path": "/xxx"
					var matches = content.match(/["']?path["']?\s*:\s*["'](\\/[^"']+)["']/g);
					if (matches) {
						matches.forEach(function(m) {
							var pathMatch = m.match(/["'](\\/[^"']+)["']/);
							if (pathMatch) routes.push(pathMatch[1]);
						});
					}
				});
				
				return JSON.stringify([...new Set(routes)]);
			})()
		`, &routesJSON),
	)

	if err == nil && routesJSON != "" && routesJSON != "[]" {
		var extractedRoutes []string
		if json.Unmarshal([]byte(routesJSON), &extractedRoutes) == nil {
			for _, r := range extractedRoutes {
				if hc.isValidRoute(r) {
					routes = append(routes, r)
				}
			}
			fmt.Printf("    📦 [Headless] JavaScript提取路由: %d 条\n", len(routes))
		}
	}

	return routes
}

// simulateUserInteraction 模拟用户交互，触发更多路由
func (hc *HeadlessCrawler) simulateUserInteraction(ctx context.Context, targetHost string) []string {
	routes := make([]string, 0)
	discoveredURLs := make(map[string]bool)

	// 🔥 监听导航事件
	chromedp.ListenTarget(ctx, func(ev interface{}) {
		if e, ok := ev.(*page.EventFrameNavigated); ok {
			if e.Frame.URL != "" {
				if parsedURL, err := url.Parse(e.Frame.URL); err == nil {
					if parsedURL.Host == targetHost && parsedURL.Path != "" {
						discoveredURLs[parsedURL.Path] = true
					}
				}
			}
		}
	})

	// 🔥 获取所有可点击元素
	var clickableElements []string
	chromedp.Run(ctx,
		chromedp.Evaluate(`
			(function() {
				var elements = [];
				// 导航菜单项
				document.querySelectorAll('nav a, .nav a, .menu a, .sidebar a, [role="navigation"] a').forEach(function(el) {
					var href = el.getAttribute('href');
					if (href && href.startsWith('/') && !href.startsWith('//')) {
						elements.push(href);
					}
				});
				// 按钮和链接
				document.querySelectorAll('button[data-href], a.btn, a.button').forEach(function(el) {
					var href = el.getAttribute('data-href') || el.getAttribute('href');
					if (href && href.startsWith('/')) {
						elements.push(href);
					}
				});
				return elements.slice(0, 20); // 限制数量
			})()
		`, &clickableElements),
	)

	if len(clickableElements) > 0 {
		fmt.Printf("    🖱️ [Headless] 发现可点击元素: %d 个\n", len(clickableElements))
		for _, href := range clickableElements {
			if hc.isValidRoute(href) {
				routes = append(routes, href)
			}
		}
	}

	// 添加导航发现的URL
	for path := range discoveredURLs {
		if hc.isValidRoute(path) {
			routes = append(routes, path)
		}
	}

	return routes
}

// extractRoutesFromHTML 从HTML中提取路由
func (hc *HeadlessCrawler) extractRoutesFromHTML(html string) []string {
	routes := make([]string, 0)
	seen := make(map[string]bool)

	for _, pattern := range headlessRoutePatterns {
		matches := pattern.FindAllStringSubmatch(html, -1)
		for _, match := range matches {
			if len(match) > 1 {
				path := match[1]
				if strings.HasPrefix(path, "/") && !seen[path] && hc.isValidRoute(path) {
					routes = append(routes, path)
					seen[path] = true
				}
			}
		}
	}

	return routes
}

// isValidRoute 判断是否为有效路由
func (hc *HeadlessCrawler) isValidRoute(path string) bool {
	if !strings.HasPrefix(path, "/") || len(path) < 2 || len(path) > 200 {
		return false
	}

	// 排除静态资源
	excludeExts := []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map"}
	pathLower := strings.ToLower(path)
	for _, ext := range excludeExts {
		if strings.HasSuffix(pathLower, ext) {
			return false
		}
	}

	// 排除无意义路径
	excludePatterns := []string{"/node_modules/", "/webpack/", "/__webpack", "/__vite", "/sockjs-node", "/.git/", "/hot-update"}
	for _, pattern := range excludePatterns {
		if strings.Contains(path, pattern) {
			return false
		}
	}

	return true
}

// dedup 去重
func (hc *HeadlessCrawler) dedup(items []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0)
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}
