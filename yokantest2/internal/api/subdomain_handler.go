package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"yokantest2/internal/scanner/subdomain"
)

// SubdomainScanRequest 子域名扫描请求
type SubdomainScanRequest struct {
	Domain          string `json:"domain"`
	UseFOFA         bool   `json:"use_fofa"`
	FOFAKey         string `json:"fofa_key"`
	FOFAEmail       string `json:"fofa_email"`
	FOFAMaxSize     int    `json:"fofa_max_size"`
	UseHunter       bool   `json:"use_hunter"`
	HunterKey       string `json:"hunter_key"`
	HunterMaxSize   int    `json:"hunter_max_size"`
	UseCertSearch   bool   `json:"use_cert_search"`
	UsePassiveDNS   bool   `json:"use_passive_dns"`
	UseBrute        bool   `json:"use_brute"`
	UseJSCrawl      bool   `json:"use_js_crawl"`
	UseZoneTransfer bool   `json:"use_zone_transfer"`
	UsePermutation  bool   `json:"use_permutation"`
	FilterWildcard  bool   `json:"filter_wildcard"`
	Concurrency     int    `json:"concurrency"`
	Timeout         int    `json:"timeout"`
	DNSResolve      bool   `json:"dns_resolve"`
}

// SubdomainScanResponse 子域名扫描响应
type SubdomainScanResponse struct {
	Success bool                      `json:"success"`
	Message string                    `json:"message"`
	Data    SubdomainScanResponseData `json:"data"`
}

// SubdomainScanResponseData 响应数据
type SubdomainScanResponseData struct {
	Total      int                         `json:"total"`
	Subdomains []subdomain.SubdomainResult `json:"subdomains"`
	Duration   string                      `json:"duration"`
	Sources    map[string]int              `json:"sources"` // 各数据源的贡献数量
}

// HandleSubdomainScan 处理子域名扫描请求
func (h *Handler) HandleSubdomainScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SubdomainScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondJSON(w, http.StatusBadRequest, SubdomainScanResponse{
			Success: false,
			Message: fmt.Sprintf("无效的请求参数: %v", err),
		})
		return
	}

	// 验证必填参数
	if req.Domain == "" {
		respondJSON(w, http.StatusBadRequest, SubdomainScanResponse{
			Success: false,
			Message: "域名不能为空",
		})
		return
	}

	// 检查至少启用一个数据源
	if !req.UseFOFA && !req.UseHunter && !req.UseCertSearch && !req.UsePassiveDNS && !req.UseBrute && !req.UseJSCrawl && !req.UseZoneTransfer {
		respondJSON(w, http.StatusBadRequest, SubdomainScanResponse{
			Success: false,
			Message: "请至少启用一个数据源",
		})
		return
	}

	// 创建扫描配置
	config := subdomain.EnhancedScanConfig{
		UseFOFA:         req.UseFOFA,
		FOFAKey:         req.FOFAKey,
		FOFAEmail:       req.FOFAEmail,
		FOFAMaxSize:     req.FOFAMaxSize,
		UseHunter:       req.UseHunter,
		HunterKey:       req.HunterKey,
		HunterMaxSize:   req.HunterMaxSize,
		UseCertSearch:   req.UseCertSearch,
		UsePassiveDNS:   req.UsePassiveDNS,
		UseBrute:        req.UseBrute,
		UseJSCrawl:      req.UseJSCrawl,
		UseZoneTransfer: req.UseZoneTransfer,
		UsePermutation:  req.UsePermutation,
		FilterWildcard:  req.FilterWildcard,
		Concurrency:     req.Concurrency,
		Timeout:         req.Timeout,
		DNSResolve:      req.DNSResolve,
	}

	// 创建扫描器
	scanner := subdomain.NewEnhancedScanner(config)

	// 执行扫描
	startTime := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	results, err := scanner.Scan(ctx, req.Domain)
	duration := time.Since(startTime)

	if err != nil {
		respondJSON(w, http.StatusInternalServerError, SubdomainScanResponse{
			Success: false,
			Message: fmt.Sprintf("扫描失败: %v", err),
		})
		return
	}

	// 统计各数据源的贡献
	sources := make(map[string]int)
	for _, result := range results {
		sources[result.Source]++
	}

	// 返回结果
	respondJSON(w, http.StatusOK, SubdomainScanResponse{
		Success: true,
		Message: fmt.Sprintf("扫描完成，共发现 %d 个子域名", len(results)),
		Data: SubdomainScanResponseData{
			Total:      len(results),
			Subdomains: results,
			Duration:   duration.String(),
			Sources:    sources,
		},
	})
}

// HandleSubdomainScanProgress 处理子域名扫描进度查询（SSE）
func (h *Handler) HandleSubdomainScanProgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SubdomainScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	// 设置SSE响应头
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	// 创建扫描配置
	config := subdomain.EnhancedScanConfig{
		UseFOFA:         req.UseFOFA,
		FOFAKey:         req.FOFAKey,
		FOFAEmail:       req.FOFAEmail,
		FOFAMaxSize:     req.FOFAMaxSize,
		UseHunter:       req.UseHunter,
		HunterKey:       req.HunterKey,
		HunterMaxSize:   req.HunterMaxSize,
		UseCertSearch:   req.UseCertSearch,
		UsePassiveDNS:   req.UsePassiveDNS,
		UseBrute:        req.UseBrute,
		UseJSCrawl:      req.UseJSCrawl,
		UseZoneTransfer: req.UseZoneTransfer,
		UsePermutation:  req.UsePermutation,
		FilterWildcard:  req.FilterWildcard,
		Concurrency:     req.Concurrency,
		Timeout:         req.Timeout,
		DNSResolve:      req.DNSResolve,
	}

	// 创建扫描器
	scanner := subdomain.NewEnhancedScanner(config)

	// 启动扫描（异步）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	go func() {
		_, _ = scanner.Scan(ctx, req.Domain)
	}()

	// 实时推送进度
	progressChan := scanner.GetProgressChan()
	for {
		select {
		case progress, ok := <-progressChan:
			if !ok {
				// 通道关闭，扫描完成
				fmt.Fprintf(w, "data: {\"type\":\"complete\"}\n\n")
				flusher.Flush()
				return
			}

			// 发送进度更新
			progressJSON, _ := json.Marshal(progress)
			fmt.Fprintf(w, "data: %s\n\n", progressJSON)
			flusher.Flush()

		case <-ctx.Done():
			fmt.Fprintf(w, "data: {\"type\":\"timeout\"}\n\n")
			flusher.Flush()
			return

		case <-r.Context().Done():
			// 客户端断开连接
			return
		}
	}
}

// respondJSON 返回JSON响应
func respondJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
