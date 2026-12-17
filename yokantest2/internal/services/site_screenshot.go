package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/utils"

	"github.com/chromedp/chromedp"
)

const (
	defaultSiteScreenshotDir        = "uploads/site-screenshots"
	defaultSiteScreenshotPublicPath = "/uploads/site-screenshots"
	defaultUploadRootDir            = "uploads"
	defaultSiteScreenshotWidth      = 1365
	defaultSiteScreenshotHeight     = 768
)

// SiteScreenshotOptions configures best-effort page screenshot capture.
type SiteScreenshotOptions struct {
	Timeout        time.Duration
	Width          int
	Height         int
	OutputDir      string
	PublicBasePath string
	WaitAfterLoad  time.Duration
}

// SiteScreenshotMeta is the serialisable screenshot metadata attached to scan results.
type SiteScreenshotMeta struct {
	URL        string `json:"url,omitempty"`
	Path       string `json:"path,omitempty"`
	TargetURL  string `json:"target_url,omitempty"`
	FinalURL   string `json:"final_url,omitempty"`
	CapturedAt string `json:"captured_at,omitempty"`
	Error      string `json:"error,omitempty"`
}

type siteScreenshotCacheEntry struct {
	meta      SiteScreenshotMeta
	expiresAt time.Time
}

var (
	siteScreenshotSemaphore = make(chan struct{}, 2)
	siteScreenshotCacheMu   sync.Mutex
	siteScreenshotCache     = map[string]siteScreenshotCacheEntry{}
	siteScreenshotHostRe    = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
)

// ResolveUploadRoot returns the absolute directory that the API serves at /uploads.
// Keep screenshot writers and Gin static serving on the same path even when the
// worker/server are started from different working directories.
func ResolveUploadRoot() string {
	if envDir := strings.TrimSpace(os.Getenv("YOKAN_UPLOAD_DIR")); envDir != "" {
		return resolveBackendRelativePath(envDir)
	}
	return resolveBackendRelativePath(defaultUploadRootDir)
}

func resolveSiteScreenshotOutputDir(raw string) string {
	outputDir := strings.TrimSpace(raw)
	if outputDir == "" {
		outputDir = defaultSiteScreenshotDir
	}
	normalized := filepath.ToSlash(outputDir)
	if normalized == defaultUploadRootDir || strings.HasPrefix(normalized, defaultUploadRootDir+"/") {
		suffix := strings.TrimPrefix(normalized, defaultUploadRootDir)
		suffix = strings.TrimPrefix(suffix, "/")
		if suffix == "" {
			return ResolveUploadRoot()
		}
		return filepath.Join(ResolveUploadRoot(), filepath.FromSlash(suffix))
	}
	return resolveBackendRelativePath(outputDir)
}

func resolveBackendRelativePath(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		cleaned = "."
	}
	if filepath.IsAbs(cleaned) {
		return filepath.Clean(cleaned)
	}
	return filepath.Join(resolveBackendProjectRoot(), cleaned)
}

func resolveBackendProjectRoot() string {
	cwd, err := os.Getwd()
	if err != nil || strings.TrimSpace(cwd) == "" {
		return "."
	}

	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		if fileExists(filepath.Join(dir, "go.mod")) {
			return dir
		}
		if fileExists(filepath.Join(dir, "yokantest2", "go.mod")) {
			return filepath.Join(dir, "yokantest2")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return cwd
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func shouldBypassSiteScreenshotProxy(parsed *url.URL) bool {
	if parsed == nil {
		return false
	}
	host := strings.Trim(strings.TrimSpace(strings.ToLower(parsed.Hostname())), "[]")
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	switch host {
	case "localhost", "yokan-backend", "yokan-worker", "postgres", "redis", "host.docker.internal":
		return true
	default:
		return false
	}
}

// CaptureSiteScreenshot captures a viewport PNG for an HTTP(S) target and stores it
// under uploads/site-screenshots. Failures are reported in metadata instead of
// bubbling up so scanners can continue.
func CaptureSiteScreenshot(ctx context.Context, targetURL string, options SiteScreenshotOptions) SiteScreenshotMeta {
	normalizedURL, parsed, err := normalizeScreenshotTargetURL(targetURL)
	if err != nil {
		return SiteScreenshotMeta{TargetURL: strings.TrimSpace(targetURL), Error: err.Error()}
	}

	if cached, ok := getCachedSiteScreenshot(normalizedURL); ok {
		return cached
	}

	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	width := options.Width
	if width <= 0 {
		width = defaultSiteScreenshotWidth
	}
	height := options.Height
	if height <= 0 {
		height = defaultSiteScreenshotHeight
	}
	outputDir := strings.TrimSpace(options.OutputDir)
	if outputDir == "" {
		outputDir = defaultSiteScreenshotDir
	}
	absoluteOutputDir := resolveSiteScreenshotOutputDir(outputDir)
	publicBasePath := strings.TrimRight(strings.TrimSpace(options.PublicBasePath), "/")
	if publicBasePath == "" {
		publicBasePath = defaultSiteScreenshotPublicPath
	}
	waitAfterLoad := options.WaitAfterLoad
	if waitAfterLoad <= 0 {
		waitAfterLoad = 1200 * time.Millisecond
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case siteScreenshotSemaphore <- struct{}{}:
		defer func() { <-siteScreenshotSemaphore }()
	case <-runCtx.Done():
		return SiteScreenshotMeta{TargetURL: normalizedURL, Error: runCtx.Err().Error()}
	}

	dateDir := time.Now().Format("20060102")
	targetDir := filepath.Join(absoluteOutputDir, dateDir)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return SiteScreenshotMeta{TargetURL: normalizedURL, Error: fmt.Sprintf("创建截图目录失败: %v", err)}
	}

	filename := buildSiteScreenshotFilename(parsed, normalizedURL)
	relativePath := filepath.ToSlash(filepath.Join(outputDir, dateDir, filename))
	absolutePath := filepath.Join(targetDir, filename)
	publicURL := publicBasePath + "/" + dateDir + "/" + filename

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("disable-popup-blocking", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("window-size", fmt.Sprintf("%d,%d", width, height)),
		chromedp.UserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
	)
	if !shouldBypassSiteScreenshotProxy(parsed) {
		proxyServer, _, proxyErr := utils.ResolveManagedBrowserProxyServer(nil, utils.ProxyClassSiteScreenshot)
		if proxyErr != nil {
			return SiteScreenshotMeta{TargetURL: normalizedURL, Error: fmt.Sprintf("截图代理初始化失败: %v", proxyErr)}
		}
		if proxyServer != "" {
			opts = append(opts,
				chromedp.Flag("proxy-server", proxyServer),
				chromedp.Flag("proxy-bypass-list", "localhost;127.0.0.1;[::1];yokan-backend;yokan-worker;postgres;redis;host.docker.internal"),
			)
		}
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(runCtx, opts...)
	defer allocCancel()
	browserCtx, browserCancel := chromedp.NewContext(allocCtx)
	defer browserCancel()

	var imageBytes []byte
	finalURL := normalizedURL
	err = chromedp.Run(browserCtx,
		chromedp.EmulateViewport(int64(width), int64(height)),
		chromedp.Navigate(normalizedURL),
	)
	if err != nil {
		return SiteScreenshotMeta{TargetURL: normalizedURL, Error: fmt.Sprintf("截图失败: %v", err)}
	}

	_ = chromedp.Run(browserCtx,
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Sleep(waitAfterLoad),
		chromedp.Location(&finalURL),
	)

	err = chromedp.Run(browserCtx,
		chromedp.CaptureScreenshot(&imageBytes),
	)
	if err != nil {
		return SiteScreenshotMeta{TargetURL: normalizedURL, Error: fmt.Sprintf("截图失败: %v", err)}
	}
	if len(imageBytes) == 0 {
		return SiteScreenshotMeta{TargetURL: normalizedURL, Error: "截图失败: 浏览器返回空图片"}
	}
	if isLikelyBlankSiteScreenshot(imageBytes) {
		var bodyBytes []byte
		bodyErr := chromedp.Run(browserCtx, chromedp.Screenshot("body", &bodyBytes, chromedp.ByQuery))
		if bodyErr == nil && len(bodyBytes) > 0 && !isLikelyBlankSiteScreenshot(bodyBytes) {
			imageBytes = bodyBytes
		} else {
			return SiteScreenshotMeta{TargetURL: normalizedURL, FinalURL: finalURL, Error: "截图失败: 页面渲染为空白"}
		}
	}
	if err := os.WriteFile(absolutePath, imageBytes, 0644); err != nil {
		return SiteScreenshotMeta{TargetURL: normalizedURL, Error: fmt.Sprintf("写入截图失败: %v", err)}
	}

	meta := SiteScreenshotMeta{
		URL:        publicURL,
		Path:       relativePath,
		TargetURL:  normalizedURL,
		FinalURL:   finalURL,
		CapturedAt: time.Now().Format(time.RFC3339),
	}
	cacheSiteScreenshot(normalizedURL, meta)
	return meta
}

func isLikelyBlankSiteScreenshot(imageBytes []byte) bool {
	if len(imageBytes) == 0 {
		return true
	}
	img, _, err := image.Decode(bytes.NewReader(imageBytes))
	if err != nil {
		return true
	}
	bounds := img.Bounds()
	width := bounds.Dx()
	height := bounds.Dy()
	if width <= 1 || height <= 1 {
		return true
	}

	stepX := width / 32
	if stepX < 1 {
		stepX = 1
	}
	stepY := height / 32
	if stepY < 1 {
		stepY = 1
	}

	var baseR, baseG, baseB, baseA int
	total := 0
	diverse := 0
	for y := bounds.Min.Y; y < bounds.Max.Y; y += stepY {
		for x := bounds.Min.X; x < bounds.Max.X; x += stepX {
			r, g, b, a := img.At(x, y).RGBA()
			cr, cg, cb, ca := int(r>>8), int(g>>8), int(b>>8), int(a>>8)
			if total == 0 {
				baseR, baseG, baseB, baseA = cr, cg, cb, ca
			} else if absInt(cr-baseR)+absInt(cg-baseG)+absInt(cb-baseB)+absInt(ca-baseA) > 18 {
				diverse++
				if diverse > 3 {
					return false
				}
			}
			total++
		}
	}
	return total > 0
}

func absInt(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func normalizeScreenshotTargetURL(raw string) (string, *url.URL, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", nil, fmt.Errorf("目标 URL 为空")
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return "", nil, fmt.Errorf("URL 解析失败: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", nil, fmt.Errorf("仅支持 HTTP/HTTPS 截图: %s", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", nil, fmt.Errorf("URL 缺少主机")
	}
	return parsed.String(), parsed, nil
}

func buildSiteScreenshotFilename(parsed *url.URL, normalizedURL string) string {
	host := parsed.Hostname()
	if host == "" {
		host = "site"
	}
	host = strings.Trim(siteScreenshotHostRe.ReplaceAllString(host, "_"), "_")
	if host == "" {
		host = "site"
	}
	if len(host) > 80 {
		host = host[:80]
	}
	sum := sha256.Sum256([]byte(normalizedURL))
	hash := hex.EncodeToString(sum[:])[:16]
	return fmt.Sprintf("%s_%d_%s.png", host, time.Now().UnixMilli(), hash)
}

func getCachedSiteScreenshot(normalizedURL string) (SiteScreenshotMeta, bool) {
	siteScreenshotCacheMu.Lock()
	defer siteScreenshotCacheMu.Unlock()

	entry, ok := siteScreenshotCache[normalizedURL]
	if !ok || time.Now().After(entry.expiresAt) || entry.meta.URL == "" {
		if ok {
			delete(siteScreenshotCache, normalizedURL)
		}
		return SiteScreenshotMeta{}, false
	}
	if entry.meta.Path != "" {
		if _, err := os.Stat(filepath.FromSlash(entry.meta.Path)); err != nil {
			delete(siteScreenshotCache, normalizedURL)
			return SiteScreenshotMeta{}, false
		}
	}
	return entry.meta, true
}

func cacheSiteScreenshot(normalizedURL string, meta SiteScreenshotMeta) {
	if normalizedURL == "" || meta.URL == "" {
		return
	}
	siteScreenshotCacheMu.Lock()
	defer siteScreenshotCacheMu.Unlock()
	siteScreenshotCache[normalizedURL] = siteScreenshotCacheEntry{
		meta:      meta,
		expiresAt: time.Now().Add(5 * time.Minute),
	}
}
