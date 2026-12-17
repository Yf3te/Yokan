package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
)

// DictConfig 字典配置
type DictConfig struct {
	DictPath    string            `json:"dict_path"`    // 字典根目录
	ServiceDict map[string]string `json:"service_dict"` // 服务对应的字典文件
}

// GetDictConfig 获取字典配置
func GetDictConfig(c *gin.Context) {
	// 从配置文件加载
	config, err := loadDictConfig()
	if err != nil {
		c.JSON(500, gin.H{
			"success": false,
			"message": "加载字典配置失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(200, gin.H{
		"success": true,
		"data":    config,
	})
}

// UpdateDictConfig 更新字典配置
func UpdateDictConfig(c *gin.Context) {
	var config DictConfig
	if err := c.ShouldBindJSON(&config); err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 验证字典目录是否存在
	if _, err := os.Stat(config.DictPath); os.IsNotExist(err) {
		c.JSON(400, gin.H{
			"success": false,
			"message": "字典目录不存在",
			"error":   err.Error(),
		})
		return
	}

	// 验证字典文件是否存在
	for service, dictFile := range config.ServiceDict {
		dictPath := filepath.Join(config.DictPath, dictFile)
		if _, err := os.Stat(dictPath); os.IsNotExist(err) {
			c.JSON(400, gin.H{
				"success": false,
				"message": fmt.Sprintf("%s服务的字典文件不存在: %s", service, dictFile),
				"error":   err.Error(),
			})
			return
		}
	}

	// 保存配置
	if err := saveDictConfig(config); err != nil {
		c.JSON(500, gin.H{
			"success": false,
			"message": "保存字典配置失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(200, gin.H{
		"success": true,
		"message": "更新字典配置成功",
	})
}

// loadDictConfig 从文件加载字典配置
func loadDictConfig() (*DictConfig, error) {
	configFile := "data/dict_config.json"

	// 如果配置文件不存在，返回默认配置
	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		defaultConfig := &DictConfig{
			DictPath: "data/dicts",
			ServiceDict: map[string]string{
				"ssh":      "ssh_dict.txt",
				"ftp":      "ftp_dict.txt",
				"mysql":    "mysql_dict.txt",
				"mssql":    "mssql_dict.txt",
				"oracle":   "oracle_dict.txt",
				"postgres": "postgres_dict.txt",
				"redis":    "redis_dict.txt",
				"mongodb":  "mongodb_dict.txt",
			},
		}
		return defaultConfig, nil
	}

	// 读取配置文件
	data, err := os.ReadFile(configFile)
	if err != nil {
		return nil, err
	}

	// 解析配置
	var config DictConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	return &config, nil
}

// saveDictConfig 保存字典配置到文件
func saveDictConfig(config DictConfig) error {
	configFile := "data/dict_config.json"

	// 创建配置目录
	if err := os.MkdirAll(filepath.Dir(configFile), 0755); err != nil {
		return err
	}

	// 序列化配置
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	// 写入文件
	return os.WriteFile(configFile, data, 0644)
}

// GetDictContent 获取字典内容
func GetDictContent(c *gin.Context) {
	service := strings.ToLower(c.Query("service"))
	if service == "" {
		c.JSON(400, gin.H{
			"success": false,
			"message": "缺少service参数",
		})
		return
	}

	// 加载字典配置
	config, err := loadDictConfig()
	if err != nil {
		c.JSON(500, gin.H{
			"success": false,
			"message": "加载字典配置失败",
			"error":   err.Error(),
		})
		return
	}

	// 获取字典文件路径
	dictFile, ok := config.ServiceDict[service]
	if !ok {
		c.JSON(404, gin.H{
			"success": false,
			"message": fmt.Sprintf("未找到%s服务的字典配置", service),
		})
		return
	}

	dictPath := filepath.Join(config.DictPath, dictFile)

	// 读取字典文件
	data, err := os.ReadFile(dictPath)
	if err != nil {
		c.JSON(500, gin.H{
			"success": false,
			"message": "读取字典文件失败",
			"error":   err.Error(),
		})
		return
	}

	// 解析字典内容
	lines := strings.Split(string(data), "\n")
	var entries []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			entries = append(entries, line)
		}
	}

	c.JSON(200, gin.H{
		"success": true,
		"data": gin.H{
			"service":  service,
			"file":     dictFile,
			"entries":  entries,
			"total":    len(entries),
		},
	})
}
