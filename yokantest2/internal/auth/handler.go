package auth

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// Handler 认证相关的HTTP处理器
type Handler struct {
	service *Service
}

// NewHandler 创建新的认证处理器
func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

// Register 处理用户注册
func (h *Handler) Register(c *gin.Context) {
	var register UserRegister
	if err := c.ShouldBindJSON(&register); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    http.StatusBadRequest,
			"message": "无效的请求参数",
			"error":   err.Error(),
		})
		return
	}

	if err := h.service.RegisterUser(register); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    http.StatusBadRequest,
			"message": "注册失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    http.StatusOK,
		"message": "用户注册成功",
	})
}

// Login 处理用户登录
func (h *Handler) Login(c *gin.Context) {
	var login UserLogin
	if err := c.ShouldBindJSON(&login); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的请求参数",
			"error":   err.Error(),
		})
		return
	}

	token, user, err := h.service.Login(login)
	if err != nil {
		statusCode := http.StatusUnauthorized
		if errors.Is(err, ErrDBUnavailable) {
			statusCode = http.StatusServiceUnavailable
		}
		c.JSON(statusCode, gin.H{
			"success": false,
			"message": "登录失败",
			"error":   err.Error(),
		})
		return
	}

	// 设置Cookie，用于前端中间件校验
	c.SetCookie(
		"token", // 名称
		token,   // 值
		86400,   // 过期时间（秒）- 24小时
		"/",     // 路径
		"",      // 域名
		false,   // 是否仅HTTPS
		true,    // 是否HTTP-only
	)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "登录成功",
		"data": gin.H{
			"token": token,
		},
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
			"role":     "admin", // 默认角色
		},
	})
}

// GetUserInfo 获取当前用户信息
func (h *Handler) GetUserInfo(c *gin.Context) {
	// 从上下文中获取用户ID（需要中间件支持）
	userID, exists := c.Get("userID")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"code":    http.StatusUnauthorized,
			"message": "未授权访问",
		})
		return
	}

	user, err := h.service.GetUserByID(userID.(uint))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    http.StatusInternalServerError,
			"message": "获取用户信息失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    http.StatusOK,
		"message": "获取成功",
		"data":    user,
	})
}

// GetProfile 获取用户资料
func (h *Handler) GetProfile(c *gin.Context) {
	userID, exists := c.Get("userID")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"message": "未授权访问",
		})
		return
	}

	user, err := h.service.GetUserByID(userID.(uint))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取用户信息失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "获取成功",
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
			"role":     "admin",
		},
	})
}

// UpdateProfile 更新用户资料
func (h *Handler) UpdateProfile(c *gin.Context) {
	_, exists := c.Get("userID")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"message": "未授权访问",
		})
		return
	}

	var updateData map[string]interface{}
	if err := c.ShouldBindJSON(&updateData); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的请求参数",
			"error":   err.Error(),
		})
		return
	}

	// 这里可以添加更新逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "更新成功",
	})
}

// Logout 登出
func (h *Handler) Logout(c *gin.Context) {
	// 清除Cookie
	c.SetCookie(
		"token",
		"",
		-1,
		"/",
		"",
		false,
		true,
	)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "登出成功",
	})
}

// RefreshToken 刷新令牌
func (h *Handler) RefreshToken(c *gin.Context) {
	// 从Cookie或Header获取旧token
	oldToken, err := c.Cookie("token")
	if err != nil {
		oldToken = c.GetHeader("Authorization")
		if len(oldToken) > 7 && oldToken[:7] == "Bearer " {
			oldToken = oldToken[7:]
		}
	}

	if oldToken == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"message": "未提供令牌",
		})
		return
	}

	// 解析旧token
	claims, err := ParseToken(oldToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"message": "无效的令牌",
			"error":   err.Error(),
		})
		return
	}

	// 生成新token
	newToken, err := GenerateToken(claims.UserID, claims.Username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "生成令牌失败",
			"error":   err.Error(),
		})
		return
	}

	// 设置新Cookie
	c.SetCookie(
		"token",
		newToken,
		86400,
		"/",
		"",
		false,
		true,
	)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "令牌刷新成功",
		"data": gin.H{
			"token": newToken,
		},
	})
}

// AuthMiddleware 认证中间件
func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// 🔥 检查是否为 MCP 内部调用（绕过 JWT 认证）
		if c.GetHeader("X-Internal-Call") == "mcp-server" {
			// 设置一个虚拟用户上下文，避免后续代码出错
			c.Set("user_id", uint(1))
			c.Set("username", "mcp-internal")
			c.Next()
			return
		}

		// 从请求头中获取token
		tokenString := c.GetHeader("Authorization")
		if tokenString == "" {
			tokenString = c.Query("token")
		}

		// 如果请求头中没有token，尝试从Cookie中获取
		if tokenString == "" {
			tokenCookie, err := c.Cookie("token")
			if err == nil && tokenCookie != "" {
				tokenString = tokenCookie
			}
		}

		// 如果从请求头和Cookie都没有获取到token
		if tokenString == "" {
			// 🔥 设置CORS头，确保浏览器能看到错误响应
			c.Header("Access-Control-Allow-Origin", "*")
			c.Header("Access-Control-Allow-Credentials", "true")
			c.JSON(http.StatusUnauthorized, gin.H{
				"code":    http.StatusUnauthorized,
				"message": "未提供认证令牌",
			})
			c.Abort()
			return
		}

		// 如果token以Bearer开头，去掉前缀
		if len(tokenString) > 7 && tokenString[:7] == "Bearer " {
			tokenString = tokenString[7:]
		}

		// 🔥 解析JWT token（统一处理用户token和内部服务token）
		claims, err := ParseToken(tokenString)
		if err != nil {
			// 🔥 设置CORS头，确保浏览器能看到错误响应
			c.Header("Access-Control-Allow-Origin", "*")
			c.Header("Access-Control-Allow-Credentials", "true")
			c.JSON(http.StatusUnauthorized, gin.H{
				"code":    http.StatusUnauthorized,
				"message": "无效的认证令牌",
				"error":   err.Error(),
			})
			c.Abort()
			return
		}

		// 将用户信息存入上下文
		c.Set("userID", claims.UserID)
		c.Set("username", claims.Username)

		// 🔥 如果是内部服务令牌（UserID=0, Username="internal-service"）
		if claims.UserID == 0 && claims.Username == "internal-service" {
			c.Set("isInternalService", true)
		}

		c.Next()
	}
}
