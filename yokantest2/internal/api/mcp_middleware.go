package api

import (
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

// MCPAPIKeyMiddleware MCP API Key 认证中间件
// 从环境变量或配置读取 API Key，验证请求头中的 Authorization
func MCPAPIKeyMiddleware() gin.HandlerFunc {
	// 从环境变量读取 API Key，如果没有设置则使用默认值（开发环境）
	apiKey := os.Getenv("MCP_API_KEY")
	if apiKey == "" {
		apiKey = "yokan-mcp-default-key-change-in-production" // 默认 Key（仅用于开发）
	}

	return func(c *gin.Context) {
		// 获取 Authorization 头
		auth := c.GetHeader("Authorization")
		
		// 支持两种格式：
		// 1. Bearer <api_key>
		// 2. <api_key>
		var providedKey string
		if strings.HasPrefix(auth, "Bearer ") {
			providedKey = strings.TrimPrefix(auth, "Bearer ")
		} else {
			providedKey = auth
		}

		// 验证 API Key
		if providedKey != apiKey {
			c.JSON(http.StatusUnauthorized, gin.H{
				"jsonrpc": "2.0",
				"error": map[string]interface{}{
					"code":    -32001,
					"message": "Invalid API Key",
				},
			})
			c.Abort()
			return
		}

		c.Next()
	}
}
