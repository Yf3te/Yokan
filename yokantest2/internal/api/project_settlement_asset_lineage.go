package api

import (
	"context"
	"encoding/json"
	"fmt"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"yokantest2/internal/models"
)

var settlementAssetLineageDataTypes = []string{
	"initial_input",
	"domain",
	"subdomain_result",
	"ip",
	"port_scan_result",
	"url",
	"alive_url",
}

type settlementAssetLineageStageCard struct {
	Key       string   `json:"key"`
	Label     string   `json:"label"`
	Count     int      `json:"count"`
	Samples   []string `json:"samples"`
	Accent    string   `json:"accent"`
	ImportKey string   `json:"importKey"`
}

type settlementAssetLineageCluster struct {
	Key            string   `json:"key"`
	Title          string   `json:"title"`
	ClusterType    string   `json:"clusterType"`
	DomainCount    int      `json:"domainCount"`
	SubdomainCount int      `json:"subdomainCount"`
	IPCount        int      `json:"ipCount"`
	PortCount      int      `json:"portCount"`
	URLCount       int      `json:"urlCount"`
	AliveCount     int      `json:"aliveCount"`
	Domains        []string `json:"domains"`
	Subdomains     []string `json:"subdomains"`
	IPs            []string `json:"ips"`
	Ports          []string `json:"ports"`
	URLs           []string `json:"urls"`
	Evidence       []string `json:"evidence"`
}

type settlementAssetLineageRow struct {
	Key         string `json:"key"`
	RootDomain  string `json:"root_domain"`
	AssetNode   string `json:"asset_node"`
	IP          string `json:"ip"`
	Port        string `json:"port"`
	URL         string `json:"url"`
	AliveStatus string `json:"alive_status"`
	Source      string `json:"source"`
}

type settlementAssetLineageViewData struct {
	StageCards []settlementAssetLineageStageCard `json:"stageCards"`
	Rows       []settlementAssetLineageRow       `json:"rows"`
	Clusters   []settlementAssetLineageCluster   `json:"clusters"`
}

type settlementAssetLineageURLItem struct {
	URL    string
	Host   string
	Port   string
	Source string
}

type settlementAssetLineageAliveItem struct {
	URL        string
	Host       string
	StatusCode string
	Title      string
}

type settlementAssetLineageDNSItem struct {
	Domain    string
	IP        string
	IsCDN     bool
	CDNVendor string
}

type settlementAssetLineageIncompleteDNSItem struct {
	Domain string
	Error  string
}

type settlementAssetLineagePortItem struct {
	IP      string
	Port    string
	Service string
}

type settlementAssetLineageClusterAccumulator struct {
	Key         string
	ClusterType string
	Title       string
	Domains     map[string]struct{}
	Subdomains  map[string]struct{}
	IPs         map[string]struct{}
	Ports       map[string]struct{}
	URLs        map[string]struct{}
	Alive       map[string]struct{}
	Evidence    map[string]struct{}
}

func (h *ProjectHandler) GetProjectSettlementAssetLineageSummary(c *gin.Context) {
	projectID, execution, executionUID, err := h.resolveProjectSettlementExecution(c)
	if err != nil {
		statusCode := 500
		if strings.Contains(err.Error(), "无效的项目ID") {
			statusCode = 400
		} else if strings.Contains(err.Error(), "执行不存在") || strings.Contains(err.Error(), "未找到") {
			statusCode = 404
		}
		c.JSON(statusCode, gin.H{"success": false, "message": err.Error()})
		return
	}

	lineageData, err := h.buildSettlementAssetLineageData(c.Request.Context(), execution)
	if err != nil {
		c.JSON(500, gin.H{"success": false, "message": fmt.Sprintf("构建资产链路失败: %v", err)})
		return
	}

	c.JSON(200, gin.H{
		"success": true,
		"data": gin.H{
			"project_id":    projectID,
			"execution_id":  executionUID,
			"stage_cards":   lineageData.StageCards,
			"clusters":      lineageData.Clusters,
			"row_total":     len(lineageData.Rows),
			"cluster_total": len(lineageData.Clusters),
		},
	})
}

func (h *ProjectHandler) GetProjectSettlementAssetLineageRows(c *gin.Context) {
	projectID, execution, executionUID, err := h.resolveProjectSettlementExecution(c)
	if err != nil {
		statusCode := 500
		if strings.Contains(err.Error(), "无效的项目ID") {
			statusCode = 400
		} else if strings.Contains(err.Error(), "执行不存在") || strings.Contains(err.Error(), "未找到") {
			statusCode = 404
		}
		c.JSON(statusCode, gin.H{"success": false, "message": err.Error()})
		return
	}

	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "30"))
	if pageSize <= 0 {
		pageSize = 30
	}
	if pageSize > 200 {
		pageSize = 200
	}

	lineageData, err := h.buildSettlementAssetLineageData(c.Request.Context(), execution)
	if err != nil {
		c.JSON(500, gin.H{"success": false, "message": fmt.Sprintf("构建资产链路失败: %v", err)})
		return
	}

	total := len(lineageData.Rows)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}

	items := []settlementAssetLineageRow{}
	if start < end {
		items = lineageData.Rows[start:end]
	}

	c.JSON(200, gin.H{
		"success": true,
		"data": gin.H{
			"project_id":   projectID,
			"execution_id": executionUID,
			"items":        items,
			"page":         page,
			"page_size":    pageSize,
			"total":        total,
			"has_more":     end < total,
		},
	})
}

func (h *ProjectHandler) resolveProjectSettlementExecution(c *gin.Context) (uint, *models.AttackExecution, string, error) {
	projectIDStr := c.Param("id")
	projectID64, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		return 0, nil, "", fmt.Errorf("无效的项目ID")
	}
	projectID := uint(projectID64)

	requestedExecutionID := strings.TrimSpace(c.Query("execution_id"))
	query := h.DB.WithContext(c.Request.Context()).Model(&models.AttackExecution{})

	if requestedExecutionID != "" {
		if id, convErr := strconv.ParseUint(requestedExecutionID, 10, 32); convErr == nil {
			query = query.Where("project_id = ? AND (id = ? OR exec_uid = ?)", projectID, uint(id), requestedExecutionID)
		} else {
			query = query.Where("project_id = ? AND exec_uid = ?", projectID, requestedExecutionID)
		}
	} else {
		query = query.Where("project_id = ?", projectID).
			Order("CASE WHEN status IN ('running','pending') THEN 0 ELSE 1 END").
			Order("created_at DESC")
	}

	var execution models.AttackExecution
	if err := query.First(&execution).Error; err != nil {
		return projectID, nil, "", fmt.Errorf("未找到项目执行记录")
	}

	executionUID := strings.TrimSpace(execution.ExecUID)
	if executionUID == "" {
		executionUID = fmt.Sprintf("%d", execution.ID)
	}

	return projectID, &execution, executionUID, nil
}

func (h *ProjectHandler) buildSettlementAssetLineageData(
	ctx context.Context,
	execution *models.AttackExecution,
) (settlementAssetLineageViewData, error) {
	if execution == nil {
		return settlementAssetLineageViewData{}, nil
	}

	dataPool, err := h.loadSettlementAssetLineageDataPool(ctx, execution)
	if err != nil {
		return settlementAssetLineageViewData{}, err
	}

	return buildSettlementAssetLineageViewData(dataPool), nil
}

func (h *ProjectHandler) loadSettlementAssetLineageDataPool(
	ctx context.Context,
	execution *models.AttackExecution,
) (map[string][]map[string]interface{}, error) {
	dataTypeSet := make(map[string]struct{}, len(settlementAssetLineageDataTypes))
	for _, dataType := range settlementAssetLineageDataTypes {
		dataTypeSet[dataType] = struct{}{}
	}

	convertRawPool := func(rawPool map[string]interface{}) map[string][]map[string]interface{} {
		converted := make(map[string][]map[string]interface{})
		for dataType, rawItems := range rawPool {
			if _, allowed := dataTypeSet[dataType]; !allowed {
				continue
			}
			items, ok := rawItems.([]interface{})
			if !ok {
				continue
			}
			for _, item := range items {
				if itemMap, ok := item.(map[string]interface{}); ok {
					converted[dataType] = append(converted[dataType], itemMap)
				}
			}
		}
		return converted
	}

	if execution.Status != "completed" && h.Executor != nil {
		if execCtx, ok := h.Executor.GetExecutionByDBID(execution.ID); ok && execCtx != nil {
			if snapshot := execCtx.SnapshotDataPool(); snapshot != nil {
				return convertRawPool(snapshot), nil
			}
			if rawPool, ok := execCtx.Results["data_pool"].(map[string]interface{}); ok {
				return convertRawPool(rawPool), nil
			}
		}
	}

	result := make(map[string][]map[string]interface{})
	var rows []models.AttackChainResult
	if err := h.DB.WithContext(ctx).
		Model(&models.AttackChainResult{}).
		Where("execution_db_id = ? AND data_type IN ?", execution.ID, settlementAssetLineageDataTypes).
		Order("id ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}

	for _, row := range rows {
		var payload map[string]interface{}
		if strings.TrimSpace(row.Payload) != "" {
			if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
				payload = map[string]interface{}{}
			}
		} else {
			payload = map[string]interface{}{}
		}

		if payload == nil {
			payload = map[string]interface{}{}
		}
		if payload["type"] == nil {
			payload["type"] = row.DataType
		}
		if payload["value"] == nil && row.ResultValue != "" {
			payload["value"] = row.ResultValue
		}
		result[row.DataType] = append(result[row.DataType], payload)
	}

	return result, nil
}

func buildSettlementAssetLineageViewData(allDataPools map[string][]map[string]interface{}) settlementAssetLineageViewData {
	parseURL := func(value interface{}) *settlementAssetLineageURLItem {
		text := strings.TrimSpace(fmt.Sprintf("%v", value))
		if text == "" || text == "<nil>" {
			return nil
		}
		parsed, err := neturl.Parse(text)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil
		}

		port := parsed.Port()
		if port == "" {
			switch parsed.Scheme {
			case "https":
				port = "443"
			case "http":
				port = "80"
			}
		}

		pathname := parsed.EscapedPath()
		if pathname == "" {
			pathname = "/"
		}
		query := ""
		if parsed.RawQuery != "" {
			query = "?" + parsed.RawQuery
		}

		return &settlementAssetLineageURLItem{
			URL:  fmt.Sprintf("%s://%s%s%s", parsed.Scheme, parsed.Host, pathname, query),
			Host: strings.ToLower(parsed.Hostname()),
			Port: port,
		}
	}

	normalizeHostValue := func(value interface{}) string {
		text := strings.TrimSpace(fmt.Sprintf("%v", value))
		if text == "" || text == "<nil>" {
			return ""
		}
		if parsed := parseURL(text); parsed != nil {
			return parsed.Host
		}
		text = strings.ToLower(text)
		text = strings.TrimPrefix(text, "*.")
		text = strings.TrimSuffix(text, "/")
		return text
	}

	normalizeURLValue := func(value interface{}) string {
		text := strings.TrimSpace(fmt.Sprintf("%v", value))
		if text == "" || text == "<nil>" {
			return ""
		}
		if parsed := parseURL(text); parsed != nil {
			return parsed.URL
		}
		return text
	}

	uniqueStrings := func(values []string) []string {
		seen := make(map[string]struct{}, len(values))
		result := make([]string, 0, len(values))
		for _, value := range values {
			normalized := strings.TrimSpace(value)
			if normalized == "" {
				continue
			}
			if _, exists := seen[normalized]; exists {
				continue
			}
			seen[normalized] = struct{}{}
			result = append(result, normalized)
		}
		return result
	}

	domains := uniqueStrings(mapSettlementPoolItems(allDataPools["domain"], func(item map[string]interface{}) string {
		return normalizeHostValue(firstSettlementValue(item, "domain", "value", "subdomain"))
	}))
	subdomains := uniqueStrings(mapSettlementPoolItems(allDataPools["subdomain_result"], func(item map[string]interface{}) string {
		return normalizeHostValue(firstSettlementValue(item, "subdomain", "domain", "value"))
	}))

	dnsMappings := buildSettlementAssetLineageDNSMappings(allDataPools)
	incompleteDNSMappings := buildSettlementAssetLineageIncompleteDNSMappings(allDataPools)

	portItems := buildSettlementAssetLineagePortItems(allDataPools)
	urlItems := buildSettlementAssetLineageURLItems(allDataPools, normalizeURLValue, parseURL)
	aliveItems := buildSettlementAssetLineageAliveItems(allDataPools, normalizeURLValue, parseURL)

	dnsByHost := make(map[string][]settlementAssetLineageDNSItem)
	portsByIP := make(map[string][]string)
	ipToRoots := make(map[string]map[string]struct{})
	aliveByURL := make(map[string]settlementAssetLineageAliveItem)
	portCountByIP := make(map[string]int)

	findRootDomain := func(host string) string {
		host = strings.TrimSpace(host)
		if host == "" {
			return ""
		}
		best := ""
		for _, domain := range domains {
			if host == domain || strings.HasSuffix(host, "."+domain) {
				if len(domain) > len(best) {
					best = domain
				}
			}
		}
		return best
	}

	for _, item := range dnsMappings {
		dnsByHost[item.Domain] = append(dnsByHost[item.Domain], item)
		root := findRootDomain(item.Domain)
		if root == "" {
			root = item.Domain
		}
		if root == "" {
			root = "ip:" + item.IP
		}
		if _, exists := ipToRoots[item.IP]; !exists {
			ipToRoots[item.IP] = make(map[string]struct{})
		}
		ipToRoots[item.IP][root] = struct{}{}
	}

	for _, item := range portItems {
		portsByIP[item.IP] = uniqueStrings(append(portsByIP[item.IP], item.Port))
		portCountByIP[item.IP] = len(portsByIP[item.IP])
	}

	for _, item := range aliveItems {
		aliveByURL[item.URL] = item
	}

	clusters := make(map[string]*settlementAssetLineageClusterAccumulator)
	ensureCluster := func(rawKey, clusterType string) *settlementAssetLineageClusterAccumulator {
		key := rawKey
		if key == "" {
			key = "unassigned"
		}
		if existing, ok := clusters[key]; ok {
			return existing
		}
		title := key
		if strings.HasPrefix(title, "ip:") {
			title = strings.TrimPrefix(title, "ip:")
		}
		cluster := &settlementAssetLineageClusterAccumulator{
			Key:         key,
			ClusterType: clusterType,
			Title:       title,
			Domains:     map[string]struct{}{},
			Subdomains:  map[string]struct{}{},
			IPs:         map[string]struct{}{},
			Ports:       map[string]struct{}{},
			URLs:        map[string]struct{}{},
			Alive:       map[string]struct{}{},
			Evidence:    map[string]struct{}{},
		}
		clusters[key] = cluster
		return cluster
	}

	addSetValue := func(target map[string]struct{}, value string) {
		value = strings.TrimSpace(value)
		if value != "" {
			target[value] = struct{}{}
		}
	}

	for _, domain := range domains {
		addSetValue(ensureCluster(domain, "domain").Domains, domain)
	}

	for _, host := range subdomains {
		root := findRootDomain(host)
		if root == "" {
			root = host
		}
		clusterType := "domain"
		if root == host {
			clusterType = "host"
		}
		cluster := ensureCluster(root, clusterType)
		if host == root {
			addSetValue(cluster.Domains, host)
		} else {
			addSetValue(cluster.Subdomains, host)
		}
	}

	for _, item := range dnsMappings {
		root := findRootDomain(item.Domain)
		if root == "" {
			root = item.Domain
		}
		if root == "" {
			root = "ip:" + item.IP
		}
		clusterType := "domain"
		if strings.HasPrefix(root, "ip:") {
			clusterType = "ip"
		}
		cluster := ensureCluster(root, clusterType)
		if item.Domain == root {
			addSetValue(cluster.Domains, item.Domain)
		} else {
			addSetValue(cluster.Subdomains, item.Domain)
		}
		addSetValue(cluster.IPs, item.IP)
		if item.IsCDN {
			addSetValue(cluster.Evidence, "CDN:"+defaultSettlementString(item.CDNVendor, "unknown"))
		} else {
			addSetValue(cluster.Evidence, "DNS直连")
		}
	}

	for _, item := range incompleteDNSMappings {
		root := findRootDomain(item.Domain)
		if root == "" {
			root = item.Domain
		}
		clusterType := "domain"
		if root == item.Domain {
			clusterType = "host"
		}
		cluster := ensureCluster(root, clusterType)
		if item.Domain == root {
			addSetValue(cluster.Domains, item.Domain)
		} else {
			addSetValue(cluster.Subdomains, item.Domain)
		}
		addSetValue(cluster.Evidence, "DNS失败:"+item.Error)
	}

	for _, item := range portItems {
		roots := settlementRootsFromIP(ipToRoots[item.IP], item.IP)
		for _, root := range roots {
			clusterType := "domain"
			if strings.HasPrefix(root, "ip:") {
				clusterType = "ip"
			}
			cluster := ensureCluster(root, clusterType)
			addSetValue(cluster.IPs, item.IP)
			addSetValue(cluster.Ports, item.IP+":"+item.Port)
			addSetValue(cluster.Evidence, item.Service)
		}
	}

	for _, item := range urlItems {
		root := findRootDomain(item.Host)
		if root == "" {
			root = item.Host
		}
		if root == "" {
			root = item.URL
		}
		clusterType := "domain"
		if strings.HasPrefix(root, "ip:") {
			clusterType = "ip"
		}
		cluster := ensureCluster(root, clusterType)
		if item.Host == root {
			addSetValue(cluster.Domains, item.Host)
		} else {
			addSetValue(cluster.Subdomains, item.Host)
		}
		for _, match := range dnsByHost[item.Host] {
			addSetValue(cluster.IPs, match.IP)
		}
		if item.Port != "" {
			dnsMatches := dnsByHost[item.Host]
			if len(dnsMatches) > 0 {
				for _, match := range dnsMatches {
					addSetValue(cluster.Ports, match.IP+":"+item.Port)
				}
			} else {
				addSetValue(cluster.Ports, item.Host+":"+item.Port)
			}
		}
		addSetValue(cluster.URLs, item.URL)
		addSetValue(cluster.Evidence, defaultSettlementString(item.Source, "URL构造"))
		if _, alive := aliveByURL[item.URL]; alive {
			addSetValue(cluster.Alive, item.URL)
		}
	}

	for _, item := range aliveItems {
		root := findRootDomain(item.Host)
		if root == "" {
			root = item.Host
		}
		if root == "" {
			root = item.URL
		}
		clusterType := "domain"
		if strings.HasPrefix(root, "ip:") {
			clusterType = "ip"
		}
		cluster := ensureCluster(root, clusterType)
		if item.Host == root {
			addSetValue(cluster.Domains, item.Host)
		} else {
			addSetValue(cluster.Subdomains, item.Host)
		}
		addSetValue(cluster.URLs, item.URL)
		addSetValue(cluster.Alive, item.URL)
		if item.StatusCode != "" {
			addSetValue(cluster.Evidence, "HTTP "+item.StatusCode)
		}
	}

	rowMap := make(map[string]settlementAssetLineageRow)
	registerRow := func(row settlementAssetLineageRow) {
		key := strings.Join([]string{row.RootDomain, row.AssetNode, row.IP, row.Port, row.URL}, "|")
		if _, exists := rowMap[key]; !exists {
			rowMap[key] = row
		}
	}

	getPortSummaryForIP := func(ip string) string {
		portCount := portCountByIP[ip]
		if portCount == 0 {
			return "-"
		}
		if portCount == 1 {
			if ports := portsByIP[ip]; len(ports) > 0 {
				return ports[0]
			}
			return "-"
		}
		return fmt.Sprintf("%d个开放端口", portCount)
	}

	for _, item := range urlItems {
		alive, hasAlive := aliveByURL[item.URL]
		root := findRootDomain(item.Host)
		if root == "" {
			root = item.Host
		}
		if root == "" {
			root = "-"
		}
		dnsMatches := dnsByHost[item.Host]
		if len(dnsMatches) > 0 {
			for _, match := range dnsMatches {
				port := item.Port
				if port == "" {
					if ports := portsByIP[match.IP]; len(ports) > 0 {
						port = ports[0]
					} else {
						port = "-"
					}
				}
				sourceParts := []string{}
				if match.IsCDN {
					sourceParts = append(sourceParts, "CDN:"+defaultSettlementString(match.CDNVendor, "unknown"))
				} else {
					sourceParts = append(sourceParts, "DNS")
				}
				sourceParts = append(sourceParts, defaultSettlementString(item.Source, "URL构造"))
				registerRow(settlementAssetLineageRow{
					Key:         fmt.Sprintf("%s|%s|%s|%s|%s", root, defaultSettlementString(item.Host, "-"), match.IP, port, item.URL),
					RootDomain:  strings.TrimPrefix(root, "ip:"),
					AssetNode:   defaultSettlementString(item.Host, "-"),
					IP:          match.IP,
					Port:        defaultSettlementString(port, "-"),
					URL:         item.URL,
					AliveStatus: settlementAliveStatusText(alive, hasAlive),
					Source:      strings.Join(sourceParts, " · "),
				})
			}
			continue
		}

		registerRow(settlementAssetLineageRow{
			Key:         fmt.Sprintf("%s|%s|-|%s|%s", root, defaultSettlementString(item.Host, "-"), defaultSettlementString(item.Port, "-"), item.URL),
			RootDomain:  strings.TrimPrefix(root, "ip:"),
			AssetNode:   defaultSettlementString(item.Host, "-"),
			IP:          "-",
			Port:        defaultSettlementString(item.Port, "-"),
			URL:         item.URL,
			AliveStatus: settlementAliveStatusText(alive, hasAlive),
			Source:      defaultSettlementString(item.Source, "URL构造"),
		})
	}

	for _, item := range dnsMappings {
		root := findRootDomain(item.Domain)
		if root == "" {
			root = item.Domain
		}
		relatedURLs := 0
		for _, urlItem := range urlItems {
			if urlItem.Host == item.Domain {
				relatedURLs++
				break
			}
		}
		if relatedURLs > 0 {
			continue
		}

		firstPort := "-"
		if ports := portsByIP[item.IP]; len(ports) > 0 {
			firstPort = ports[0]
		}
		source := "DNS直连"
		if item.IsCDN {
			source = "CDN:" + defaultSettlementString(item.CDNVendor, "unknown")
		}

		registerRow(settlementAssetLineageRow{
			Key:         fmt.Sprintf("%s|%s|%s|%s|-", root, item.Domain, item.IP, firstPort),
			RootDomain:  strings.TrimPrefix(root, "ip:"),
			AssetNode:   item.Domain,
			IP:          item.IP,
			Port:        getPortSummaryForIP(item.IP),
			URL:         "-",
			AliveStatus: "-",
			Source:      source,
		})
	}

	for ip := range portCountByIP {
		roots := settlementRootsFromIP(ipToRoots[ip], ip)
		for _, root := range roots {
			alreadyCovered := false
			expectedRoot := strings.TrimPrefix(root, "ip:")
			for _, row := range rowMap {
				if row.RootDomain == expectedRoot && row.IP == ip {
					alreadyCovered = true
					break
				}
			}
			if alreadyCovered {
				continue
			}
			assetNode := expectedRoot
			if strings.HasPrefix(root, "ip:") {
				assetNode = ip
			}
			registerRow(settlementAssetLineageRow{
				Key:         fmt.Sprintf("%s|%s|%s|port-summary|-", root, assetNode, ip),
				RootDomain:  expectedRoot,
				AssetNode:   assetNode,
				IP:          ip,
				Port:        getPortSummaryForIP(ip),
				URL:         "-",
				AliveStatus: "-",
				Source:      "开放端口统计",
			})
		}
	}

	hasCoverageForAsset := func(rootDomain, assetNode string) bool {
		for _, row := range rowMap {
			if row.RootDomain == rootDomain && row.AssetNode == assetNode {
				return true
			}
		}
		return false
	}

	for _, domain := range domains {
		if hasCoverageForAsset(domain, domain) {
			continue
		}
		registerRow(settlementAssetLineageRow{
			Key:         fmt.Sprintf("%s|%s|-|-|-", domain, domain),
			RootDomain:  domain,
			AssetNode:   domain,
			IP:          "-",
			Port:        "-",
			URL:         "-",
			AliveStatus: "-",
			Source:      "主域名种子 · 后端补全",
		})
	}

	for _, host := range subdomains {
		root := findRootDomain(host)
		if root == "" {
			root = host
		}
		if hasCoverageForAsset(strings.TrimPrefix(root, "ip:"), host) {
			continue
		}
		source := "子域名结果 · 后端补全"
		if host == root {
			source = "主域名种子 · 后端补全"
		}
		registerRow(settlementAssetLineageRow{
			Key:         fmt.Sprintf("%s|%s|-|-|-", root, host),
			RootDomain:  strings.TrimPrefix(root, "ip:"),
			AssetNode:   host,
			IP:          "-",
			Port:        "-",
			URL:         "-",
			AliveStatus: "-",
			Source:      source,
		})
	}

	rows := make([]settlementAssetLineageRow, 0, len(rowMap))
	for _, row := range rowMap {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		left := rows[i]
		right := rows[j]
		if left.RootDomain != right.RootDomain {
			return left.RootDomain < right.RootDomain
		}
		if left.AssetNode != right.AssetNode {
			return left.AssetNode < right.AssetNode
		}
		if left.IP != right.IP {
			return left.IP < right.IP
		}
		return left.URL < right.URL
	})

	clusterItems := make([]settlementAssetLineageCluster, 0, len(clusters))
	for _, cluster := range clusters {
		clusterItems = append(clusterItems, settlementAssetLineageCluster{
			Key:            cluster.Key,
			Title:          cluster.Title,
			ClusterType:    cluster.ClusterType,
			DomainCount:    len(cluster.Domains),
			SubdomainCount: len(cluster.Subdomains),
			IPCount:        len(cluster.IPs),
			PortCount:      len(cluster.Ports),
			URLCount:       len(cluster.URLs),
			AliveCount:     len(cluster.Alive),
			Domains:        settlementSortedLimitedSet(cluster.Domains, 3),
			Subdomains:     settlementSortedLimitedSet(cluster.Subdomains, 4),
			IPs:            settlementSortedLimitedSet(cluster.IPs, 4),
			Ports:          settlementSortedLimitedSet(cluster.Ports, 4),
			URLs:           settlementSortedLimitedSet(cluster.URLs, 3),
			Evidence:       settlementSortedLimitedSet(cluster.Evidence, 3),
		})
	}
	sort.Slice(clusterItems, func(i, j int) bool {
		leftScore := clusterItems[i].URLCount + clusterItems[i].PortCount + clusterItems[i].IPCount + clusterItems[i].SubdomainCount
		rightScore := clusterItems[j].URLCount + clusterItems[j].PortCount + clusterItems[j].IPCount + clusterItems[j].SubdomainCount
		if leftScore != rightScore {
			return leftScore > rightScore
		}
		return clusterItems[i].Title < clusterItems[j].Title
	})

	stageCards := []settlementAssetLineageStageCard{
		{
			Key:       "domain",
			Label:     "主域名",
			Count:     len(domains),
			Samples:   settlementLimitStrings(domains, 4),
			Accent:    "#38bdf8",
			ImportKey: "domain",
		},
		{
			Key:       "subdomain_result",
			Label:     "子域名",
			Count:     len(subdomains),
			Samples:   settlementLimitStrings(subdomains, 4),
			Accent:    "#6366f1",
			ImportKey: "subdomain_result",
		},
		{
			Key:       "ip",
			Label:     "IP / DNS",
			Count:     len(uniqueStrings(mapSettlementDNSIPs(dnsMappings))),
			Samples:   settlementLimitStrings(mapSettlementDNSSamples(dnsMappings), 4),
			Accent:    "#f59e0b",
			ImportKey: "ip",
		},
		{
			Key:       "port_scan_result",
			Label:     "端口",
			Count:     len(portItems),
			Samples:   settlementLimitStrings(mapSettlementPortSamples(portItems), 4),
			Accent:    "#fb7185",
			ImportKey: "port_scan_result",
		},
		{
			Key:       "url",
			Label:     "URL",
			Count:     len(urlItems),
			Samples:   settlementLimitStrings(mapSettlementURLSamples(urlItems), 4),
			Accent:    "#22c55e",
			ImportKey: "url",
		},
		{
			Key:       "alive_url",
			Label:     "测活",
			Count:     len(aliveItems),
			Samples:   settlementLimitStrings(mapSettlementAliveSamples(aliveItems), 4),
			Accent:    "#14b8a6",
			ImportKey: "alive_url",
		},
	}

	return settlementAssetLineageViewData{
		StageCards: stageCards,
		Rows:       rows,
		Clusters:   clusterItems,
	}
}

func firstSettlementValue(item map[string]interface{}, keys ...string) interface{} {
	for _, key := range keys {
		if value, exists := item[key]; exists && value != nil {
			switch typed := value.(type) {
			case string:
				if strings.TrimSpace(typed) != "" {
					return typed
				}
			default:
				return value
			}
		}
	}
	return nil
}

func mapSettlementPoolItems(items []map[string]interface{}, mapper func(map[string]interface{}) string) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		if mapped := mapper(item); mapped != "" {
			result = append(result, mapped)
		}
	}
	return result
}

func buildSettlementAssetLineageDNSMappings(allDataPools map[string][]map[string]interface{}) []settlementAssetLineageDNSItem {
	result := make([]settlementAssetLineageDNSItem, 0)
	seen := make(map[string]struct{})

	for _, item := range allDataPools["ip"] {
		domains := settlementUniqueStringsFromAny([]interface{}{
			item["domain"],
			item["subdomain"],
			item["value"],
			item["domains"],
		})
		ips := settlementUniqueStringsFromAny([]interface{}{
			item["ip"],
			item["display_ip"],
			item["main_ip"],
			item["all_ips"],
		})

		if len(domains) == 0 || len(ips) == 0 {
			continue
		}

		for _, domain := range domains {
			for _, ip := range ips {
				key := domain + "|" + ip
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				result = append(result, settlementAssetLineageDNSItem{
					Domain:    domain,
					IP:        ip,
					IsCDN:     settlementBoolValue(item["is_cdn"]),
					CDNVendor: strings.TrimSpace(fmt.Sprintf("%v", item["cdn_vendor"])),
				})
			}
		}
	}

	return result
}

func buildSettlementAssetLineageIncompleteDNSMappings(allDataPools map[string][]map[string]interface{}) []settlementAssetLineageIncompleteDNSItem {
	result := make([]settlementAssetLineageIncompleteDNSItem, 0)
	for _, item := range allDataPools["ip"] {
		domains := settlementUniqueStringsFromAny([]interface{}{
			item["domain"],
			item["subdomain"],
			item["value"],
			item["domains"],
		})
		ips := settlementUniqueStringsFromAny([]interface{}{
			item["ip"],
			item["display_ip"],
			item["main_ip"],
			item["all_ips"],
		})
		if len(domains) == 0 || len(ips) > 0 {
			continue
		}
		errorText := strings.TrimSpace(fmt.Sprintf("%v", item["error"]))
		if errorText == "" {
			continue
		}
		for _, domain := range domains {
			result = append(result, settlementAssetLineageIncompleteDNSItem{
				Domain: domain,
				Error:  errorText,
			})
		}
	}
	return result
}

func buildSettlementAssetLineagePortItems(allDataPools map[string][]map[string]interface{}) []settlementAssetLineagePortItem {
	seen := make(map[string]settlementAssetLineagePortItem)
	for _, item := range allDataPools["port_scan_result"] {
		ip := strings.TrimSpace(fmt.Sprintf("%v", item["ip"]))
		port := strings.TrimSpace(fmt.Sprintf("%v", item["port"]))
		if ip == "" || port == "" || ip == "<nil>" || port == "<nil>" {
			continue
		}
		key := ip + ":" + port
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = settlementAssetLineagePortItem{
			IP:      ip,
			Port:    port,
			Service: defaultSettlementString(item["service"], defaultSettlementString(item["protocol"], defaultSettlementString(item["banner"], ""))),
		}
	}

	result := make([]settlementAssetLineagePortItem, 0, len(seen))
	for _, item := range seen {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].IP != result[j].IP {
			return result[i].IP < result[j].IP
		}
		return result[i].Port < result[j].Port
	})
	return result
}

func buildSettlementAssetLineageURLItems(
	allDataPools map[string][]map[string]interface{},
	normalizeURLValue func(interface{}) string,
	parseURL func(interface{}) *settlementAssetLineageURLItem,
) []settlementAssetLineageURLItem {
	seen := make(map[string]settlementAssetLineageURLItem)
	for _, item := range allDataPools["url"] {
		normalizedURL := normalizeURLValue(firstSettlementValue(item, "url", "value"))
		if normalizedURL == "" {
			continue
		}
		if _, exists := seen[normalizedURL]; exists {
			continue
		}
		parsed := parseURL(normalizedURL)
		urlItem := settlementAssetLineageURLItem{
			URL:    normalizedURL,
			Host:   "",
			Port:   "",
			Source: defaultSettlementString(item["source"], defaultSettlementString(item["tool"], "URL构造")),
		}
		if parsed != nil {
			urlItem.Host = parsed.Host
			urlItem.Port = parsed.Port
		}
		seen[normalizedURL] = urlItem
	}

	result := make([]settlementAssetLineageURLItem, 0, len(seen))
	for _, item := range seen {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].URL < result[j].URL })
	return result
}

func buildSettlementAssetLineageAliveItems(
	allDataPools map[string][]map[string]interface{},
	normalizeURLValue func(interface{}) string,
	parseURL func(interface{}) *settlementAssetLineageURLItem,
) []settlementAssetLineageAliveItem {
	seen := make(map[string]settlementAssetLineageAliveItem)
	for _, item := range allDataPools["alive_url"] {
		normalizedURL := normalizeURLValue(firstSettlementValue(item, "url", "value"))
		if normalizedURL == "" {
			continue
		}
		if _, exists := seen[normalizedURL]; exists {
			continue
		}
		host := ""
		if parsed := parseURL(normalizedURL); parsed != nil {
			host = parsed.Host
		}
		seen[normalizedURL] = settlementAssetLineageAliveItem{
			URL:        normalizedURL,
			Host:       host,
			StatusCode: strings.TrimSpace(fmt.Sprintf("%v", firstSettlementValue(item, "status_code", "statusCode"))),
			Title:      strings.TrimSpace(fmt.Sprintf("%v", item["title"])),
		}
	}

	result := make([]settlementAssetLineageAliveItem, 0, len(seen))
	for _, item := range seen {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].URL < result[j].URL })
	return result
}

func settlementUniqueStringsFromAny(values []interface{}) []string {
	flatten := make([]string, 0)
	var collect func(value interface{})
	collect = func(value interface{}) {
		switch typed := value.(type) {
		case nil:
			return
		case string:
			cleaned := strings.TrimSpace(typed)
			if cleaned != "" && cleaned != "<nil>" {
				flatten = append(flatten, cleaned)
			}
		case []string:
			for _, item := range typed {
				collect(item)
			}
		case []interface{}:
			for _, item := range typed {
				collect(item)
			}
		default:
			text := strings.TrimSpace(fmt.Sprintf("%v", typed))
			if text != "" && text != "<nil>" {
				flatten = append(flatten, text)
			}
		}
	}

	for _, value := range values {
		collect(value)
	}

	seen := make(map[string]struct{}, len(flatten))
	result := make([]string, 0, len(flatten))
	for _, item := range flatten {
		if _, exists := seen[item]; exists {
			continue
		}
		seen[item] = struct{}{}
		result = append(result, item)
	}
	return result
}

func settlementBoolValue(value interface{}) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(strings.TrimSpace(typed), "true")
	default:
		return false
	}
}

func defaultSettlementString(value interface{}, fallback string) string {
	text := strings.TrimSpace(fmt.Sprintf("%v", value))
	if text == "" || text == "<nil>" {
		return fallback
	}
	return text
}

func settlementRootsFromIP(rootSet map[string]struct{}, ip string) []string {
	if len(rootSet) == 0 {
		return []string{"ip:" + ip}
	}
	result := make([]string, 0, len(rootSet))
	for root := range rootSet {
		result = append(result, root)
	}
	sort.Strings(result)
	return result
}

func settlementSortedLimitedSet(values map[string]struct{}, limit int) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	if limit > 0 && len(result) > limit {
		return result[:limit]
	}
	return result
}

func settlementLimitStrings(values []string, limit int) []string {
	if limit > 0 && len(values) > limit {
		return values[:limit]
	}
	return values
}

func mapSettlementDNSIPs(items []settlementAssetLineageDNSItem) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, item.IP)
	}
	return result
}

func mapSettlementDNSSamples(items []settlementAssetLineageDNSItem) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, fmt.Sprintf("%s -> %s", item.Domain, item.IP))
	}
	return result
}

func mapSettlementPortSamples(items []settlementAssetLineagePortItem) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, fmt.Sprintf("%s:%s", item.IP, item.Port))
	}
	return result
}

func mapSettlementURLSamples(items []settlementAssetLineageURLItem) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, item.URL)
	}
	return result
}

func mapSettlementAliveSamples(items []settlementAssetLineageAliveItem) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		statusCode := item.StatusCode
		if statusCode == "" {
			statusCode = "在线"
		}
		result = append(result, fmt.Sprintf("%s · %s", statusCode, item.URL))
	}
	return result
}

func settlementAliveStatusText(item settlementAssetLineageAliveItem, exists bool) string {
	if !exists {
		return "-"
	}
	statusCode := item.StatusCode
	if statusCode == "" {
		statusCode = "在线"
	}
	if item.Title != "" {
		return fmt.Sprintf("%s · %s", statusCode, item.Title)
	}
	return statusCode
}
