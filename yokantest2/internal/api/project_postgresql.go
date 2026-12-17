package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// DeleteProjectPostgreSQL PostgreSQL优化版本的删除项目方法
// 这个版本专门针对PostgreSQL进行了优化
func (h *ProjectHandler) DeleteProjectPostgreSQL(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 获取项目ID
	projectID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		fmt.Printf("无效的项目ID: %s, 错误: %v\n", c.Param("id"), err)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	fmt.Printf("PostgreSQL优化版删除项目请求，ID: %d\n", projectID)

	// 检查数据库连接
	if h.DB == nil {
		fmt.Println("警告: 数据库连接为nil")
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "数据库连接失败",
		})
		return
	}

	// 开始事务
	tx := h.DB.Begin()
	if tx.Error != nil {
		fmt.Printf("开始事务失败: %v\n", tx.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目失败",
			"error":   tx.Error.Error(),
		})
		return
	}

	// 先检查项目是否存在
	var projectExists bool
	err = tx.Raw("SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1)", projectID).Scan(&projectExists).Error
	if err != nil {
		tx.Rollback()
		fmt.Printf("检查项目存在性失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目失败",
			"error":   err.Error(),
		})
		return
	}

	if !projectExists {
		tx.Rollback()
		fmt.Printf("项目不存在，ID: %d\n", projectID)
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在",
		})
		return
	}

	fmt.Printf("找到项目ID: %d，开始删除相关数据\n", projectID)

	// PostgreSQL优化版：使用一个批量删除语句
	// 这样可以利用PostgreSQL的性能优势

	deletionSteps := []struct {
		name     string
		query    string
		critical bool // 是否是关键操作，失败时需要回滚
	}{
		{"资产数据", "DELETE FROM assets WHERE project_id = $1", true},
		{"漏洞数据", "DELETE FROM vulnerabilities WHERE project_id = $1", false},
		{"指纹数据", "DELETE FROM fingerprints WHERE project_id = $1", false},
		{"任务数据", "DELETE FROM tasks WHERE project_id = $1", true},
		{"项目数据", "DELETE FROM projects WHERE id = $1", true},
	}

	var totalDeleted int64 = 0

	for _, step := range deletionSteps {
		fmt.Printf("正在删除%s (项目ID: %d)...\n", step.name, projectID)

		result := tx.Exec(step.query, projectID)

		if result.Error != nil {
			if step.critical {
				tx.Rollback()
				fmt.Printf("删除%s失败: %v\n", step.name, result.Error)
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": fmt.Sprintf("删除项目%s失败", step.name),
					"error":   result.Error.Error(),
				})
				return
			} else {
				// 非关键操作失败只记录警告
				fmt.Printf("删除%s警告 (可能表不存在): %v\n", step.name, result.Error)
			}
		} else {
			fmt.Printf("成功删除%s: %d 条记录\n", step.name, result.RowsAffected)
			totalDeleted += result.RowsAffected
		}
	}

	// 提交事务
	if err := tx.Commit().Error; err != nil {
		fmt.Printf("提交事务失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("项目及其所有关联数据删除成功，总共删除 %d 条记录\n", totalDeleted)

	// 返回成功响应
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("项目删除成功，共清理 %d 条相关记录", totalDeleted),
		"data": gin.H{
			"project_id":      projectID,
			"records_deleted": totalDeleted,
		},
	})
}

// DeleteProjectCascade 使用CASCADE删除的版本（需要数据库设置了CASCADE外键）
func (h *ProjectHandler) DeleteProjectCascade(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 获取项目ID
	projectID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	fmt.Printf("CASCADE删除项目请求，ID: %d\n", projectID)

	// 检查数据库连接
	if h.DB == nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "数据库连接失败",
		})
		return
	}

	// 使用CASCADE删除 - 如果数据库设置了ON DELETE CASCADE，这一条语句就够了
	result := h.DB.Exec("DELETE FROM projects WHERE id = $1", projectID)

	if result.Error != nil {
		fmt.Printf("CASCADE删除项目失败: %v\n", result.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目失败",
			"error":   result.Error.Error(),
		})
		return
	}

	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在",
		})
		return
	}

	fmt.Printf("CASCADE删除成功，项目ID: %d\n", projectID)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "项目删除成功（CASCADE模式）",
		"data": gin.H{
			"project_id": projectID,
		},
	})
}

