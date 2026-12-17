package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// APIResponse 统一API响应结构
type APIResponse struct {
	Success   bool        `json:"success"`
	Message   string      `json:"message"`
	Data      interface{} `json:"data,omitempty"`
	Error     string      `json:"error,omitempty"`
	Timestamp int64       `json:"timestamp"`
}

// PaginatedResponse 分页响应结构
type PaginatedResponse struct {
	Items    interface{} `json:"items"`
	Total    int64       `json:"total"`
	Page     int         `json:"page"`
	PageSize int         `json:"page_size"`
}

// SuccessResponse 成功响应
func SuccessResponse(data interface{}, message string) APIResponse {
	return APIResponse{
		Success:   true,
		Message:   message,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}
}

// ErrorResponse 错误响应
func ErrorResponse(err string, message string) APIResponse {
	return APIResponse{
		Success:   false,
		Message:   message,
		Error:     err,
		Timestamp: time.Now().Unix(),
	}
}

// PaginatedSuccessResponse 分页成功响应
func PaginatedSuccessResponse(items interface{}, total int64, page, pageSize int, message string) APIResponse {
	return APIResponse{
		Success: true,
		Message: message,
		Data: PaginatedResponse{
			Items:    items,
			Total:    total,
			Page:     page,
			PageSize: pageSize,
		},
		Timestamp: time.Now().Unix(),
	}
}

// SendSuccess 发送成功响应
func SendSuccess(c *gin.Context, data interface{}, message string) {
	c.JSON(http.StatusOK, SuccessResponse(data, message))
}

// SendError 发送错误响应
func SendError(c *gin.Context, statusCode int, err string, message string) {
	c.JSON(statusCode, ErrorResponse(err, message))
}

// SendPaginatedSuccess 发送分页成功响应
func SendPaginatedSuccess(c *gin.Context, items interface{}, total int64, page, pageSize int, message string) {
	c.JSON(http.StatusOK, PaginatedSuccessResponse(items, total, page, pageSize, message))
}

