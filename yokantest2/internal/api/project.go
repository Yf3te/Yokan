package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/assets"
	"yokantest2/internal/models"
	"yokantest2/internal/services"
)

// ProjectRequest 项目请求
type ProjectRequest struct {
	Name        string `json:"name" binding:"required"`    // 项目名称
	Description string `json:"description"`                // 项目描述
	Status      string `json:"status" binding:"omitempty"` // 项目状态
}

// ProjectResponse 项目响应
type ProjectResponse struct {
	ID                uint   `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	CreatorID         uint   `json:"creator_id"`
	Status            string `json:"status"`
	Progress          int    `json:"progress,omitempty"`     // 项目进度百分比
	CurrentStep       string `json:"current_step,omitempty"` // 当前执行步骤
	HasTargets        bool   `json:"has_targets"`            // 是否已配置目标
	TargetCount       int    `json:"target_count"`           // 目标数量
	LatestExecutionID string `json:"latest_execution_id"`    // 最新执行ID（exec_xxx）
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at"`
}

// ProjectHandler 项目API处理器
type ProjectHandler struct {
	DB       *gorm.DB
	Executor *services.AttackChainExecutor
}

type projectListStatsRow struct {
	ID                     uint
	Name                   string
	Description            string
	CreatorID              uint
	Status                 string
	LatestExecutionID      string
	CreatedAt              time.Time
	UpdatedAt              time.Time
	InfoGatheringTaskCount int64
	RunningTaskCount       int64
	AvgProgress            sql.NullFloat64
}

// NewProjectHandler 创建项目API处理器
func NewProjectHandler(db *gorm.DB) *ProjectHandler {
	return &ProjectHandler{DB: db}
}

func (h *ProjectHandler) listProjectsWithTaskStats(page, pageSize int) ([]projectListStatsRow, int64, error) {
	rows := make([]projectListStatsRow, 0)
	var total int64

	if err := h.DB.Model(&assets.Project{}).Count(&total).Error; err != nil {
		return nil, 0, err
	}

	query := `
		SELECT
			p.id,
			p.name,
			p.description,
			p.creator_id,
			p.status,
			p.latest_execution_id,
			p.created_at,
			p.updated_at,
			COALESCE(task_stats.info_gathering_task_count, 0) AS info_gathering_task_count,
			COALESCE(task_stats.running_task_count, 0) AS running_task_count,
			task_stats.avg_progress
		FROM projects AS p
		LEFT JOIN (
			SELECT
				project_id,
				SUM(CASE WHEN type = 'info_gathering' THEN 1 ELSE 0 END) AS info_gathering_task_count,
				SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running_task_count,
				AVG(CASE WHEN type = 'info_gathering' THEN progress END) AS avg_progress
			FROM tasks
			WHERE deleted_at IS NULL
			GROUP BY project_id
		) AS task_stats
			ON task_stats.project_id = p.id
		WHERE p.deleted_at IS NULL
		ORDER BY p.id ASC
		LIMIT ? OFFSET ?
	`

	offset := (page - 1) * pageSize
	if err := h.DB.Raw(query, pageSize, offset).Scan(&rows).Error; err != nil {
		return nil, 0, err
	}

	return rows, total, nil
}

func shouldCollectSettlementDataPool(summaryOnly bool) bool {
	return !summaryOnly
}

// CreateProject 创建项目
func (h *ProjectHandler) CreateProject(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	var req ProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的请求参数",
			"error":   err.Error(),
		})
		return
	}

	// 临时禁用认证，使用默认用户ID = 1
	// 获取当前用户
	// userID, exists := c.Get("userID")
	// if !exists {
	// 	c.JSON(http.StatusUnauthorized, gin.H{
	// 		"code":    http.StatusUnauthorized,
	// 		"message": "未授权访问",
	// 	})
	// 	return
	// }

	// 使用默认用户ID
	var userID uint = 1
	fmt.Println("使用默认用户ID:", userID)

	// 开始事务
	tx := h.DB.Begin()
	if tx.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建项目失败",
			"error":   tx.Error.Error(),
		})
		return
	}

	// 创建项目时使用GORM自动生成ID
	status := req.Status
	if status == "" {
		status = "pending" // 新项目默认为待开始状态，需要手动配置目标后再开始
	}

	// 创建项目实例
	project := assets.Project{
		Name:        req.Name,
		Description: req.Description,
		CreatorID:   userID,
		Status:      status,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	// 使用GORM创建项目，自动处理ID
	if err := tx.Create(&project).Error; err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建项目失败",
			"error":   err.Error(),
		})
		return
	}

	// 提交事务
	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建项目失败",
			"error":   err.Error(),
		})
		return
	}

	// 构建响应数据
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "创建项目成功",
		"data": ProjectResponse{
			ID:                project.ID,
			Name:              project.Name,
			Description:       project.Description,
			CreatorID:         project.CreatorID,
			Status:            project.Status,
			LatestExecutionID: project.LatestExecutionID,
			CreatedAt:         project.CreatedAt.Format("2006-01-02 15:04:05"),
			UpdatedAt:         project.UpdatedAt.Format("2006-01-02 15:04:05"),
		},
	})
}

// GetProjects 获取项目列表
func (h *ProjectHandler) GetProjects(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 临时禁用认证检查
	// 获取当前用户
	// userID, exists := c.Get("userID")
	// if !exists {
	// 	c.JSON(http.StatusUnauthorized, gin.H{
	// 		"code":    http.StatusUnauthorized,
	// 		"message": "未授权访问",
	// 	})
	// 	return
	// }

	page, pageSize := parsePagination(c, 20, 100)

	rows, total, err := h.listProjectsWithTaskStats(page, pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取项目列表失败",
			"error":   err.Error(),
		})
		return
	}

	// 构造响应
	response := make([]ProjectResponse, 0, len(rows))
	for _, project := range rows {
		taskCount := project.InfoGatheringTaskCount
		runningTaskCount := project.RunningTaskCount
		avgProgress := 0.0
		if project.AvgProgress.Valid {
			avgProgress = project.AvgProgress.Float64
		}

		// 根据任务状态动态设置项目状态
		actualStatus := project.Status
		if runningTaskCount > 0 {
			actualStatus = "scanning"
		} else if taskCount > 0 && project.Status == "pending" {
			actualStatus = "pending" // 有目标但未开始
		}

		projectResp := ProjectResponse{
			ID:                project.ID,
			Name:              project.Name,
			Description:       project.Description,
			CreatorID:         project.CreatorID,
			Status:            actualStatus,
			Progress:          int(avgProgress), // 设置真实的项目进度
			HasTargets:        taskCount > 0,    // 有任务说明已配置过目标
			TargetCount:       int(taskCount),   // 使用任务数量作为目标数量
			LatestExecutionID: project.LatestExecutionID,
			CreatedAt:         project.CreatedAt.Format("2006-01-02 15:04:05"),
			UpdatedAt:         project.UpdatedAt.Format("2006-01-02 15:04:05"),
		}

		// 为进行中和暂停的项目添加模拟进度数据
		if project.Status == "active" || project.Status == "paused" {
			// 根据项目ID生成不同的模拟进度
			progress := int((project.ID * 17) % 100) // 简单的伪随机进度
			if progress < 10 {
				progress += 30 // 确保至少有30%的进度
			}
			projectResp.Progress = progress

			// 根据进度确定当前步骤
			steps := []string{"ICP备案查询", "子域名收集", "域名解析", "端口扫描", "URL测活", "指纹识别"}
			stepIndex := (progress * len(steps)) / 100
			if stepIndex >= len(steps) {
				stepIndex = len(steps) - 1
			}
			projectResp.CurrentStep = steps[stepIndex]
		}

		response = append(response, projectResp)
	}

	SendPaginatedSuccess(c, response, total, page, pageSize, "获取项目列表成功")
}

// GetProject 获取单个项目
func (h *ProjectHandler) GetProject(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 解析项目ID
	projectID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 临时禁用认证，使用默认用户ID = 1
	// 获取当前用户
	// userID, exists := c.Get("userID")
	// if !exists {
	// 	c.JSON(http.StatusUnauthorized, gin.H{
	// 		"success": false,
	// 		"message": "未授权访问",
	// 	})
	// 	return
	// }

	// 使用默认用户ID
	var userID uint = 1
	fmt.Println("GetProject: 使用默认用户ID:", userID)

	// 查询项目（使用预编译SQL）
	var project struct {
		ID                uint      `json:"id"`
		Name              string    `json:"name"`
		Description       string    `json:"description"`
		CreatorID         uint      `json:"creator_id"`
		Status            string    `json:"status"`
		LatestExecutionID string    `json:"latest_execution_id"`
		CreatedAt         time.Time `json:"created_at"`
		UpdatedAt         time.Time `json:"updated_at"`
	}

	err = h.DB.Raw("SELECT id, name, description, creator_id, status, latest_execution_id, created_at, updated_at FROM projects WHERE id = ? LIMIT 1", projectID).Scan(&project).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "项目不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取项目失败",
			"error":   err.Error(),
		})
		return
	}

	// 临时禁用权限检查
	// 检查权限（项目创建者或管理员可以查看）
	// if project.CreatorID != userID.(uint) && userID.(uint) != 1 { // 1 是管理员ID
	// 	c.JSON(http.StatusForbidden, gin.H{
	// 		"success": false,
	// 		"message": "无权查看此项目",
	// 	})
	// 	return
	// }

	// 同时获取项目关联的资产数量
	var assetCount int64
	if err := h.DB.Table("assets").Where("project_id = ?", projectID).Count(&assetCount).Error; err != nil {
		// 仅记录错误，不影响返回
		fmt.Printf("获取资产数量失败: %v\n", err)
	}

	// 获取项目关联的任务数量
	var taskCount int64
	if err := h.DB.Table("tasks").Where("project_id = ?", projectID).Count(&taskCount).Error; err != nil {
		// 仅记录错误，不影响返回
		fmt.Printf("获取任务数量失败: %v\n", err)
	}

	// 获取项目关联的漏洞数量
	var vulnCount int64
	if err := h.DB.Table("vulnerabilities").Where("project_id = ?", projectID).Count(&vulnCount).Error; err != nil {
		// 仅记录错误，不影响返回
		fmt.Printf("获取漏洞数量失败: %v\n", err)
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "获取项目成功",
		"data": gin.H{
			"id":                  project.ID,
			"name":                project.Name,
			"description":         project.Description,
			"creator_id":          project.CreatorID,
			"status":              project.Status,
			"asset_count":         assetCount,
			"task_count":          taskCount,
			"vuln_count":          vulnCount,
			"latest_execution_id": project.LatestExecutionID,
			"created_at":          project.CreatedAt.Format("2006-01-02 15:04:05"),
			"updated_at":          project.UpdatedAt.Format("2006-01-02 15:04:05"),
		},
	})
}

// UpdateProject 更新项目
func (h *ProjectHandler) UpdateProject(c *gin.Context) {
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

	// 解析请求
	var req ProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的请求参数",
			"error":   err.Error(),
		})
		return
	}

	// 查询项目
	var project assets.Project
	if err := h.DB.First(&project, projectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在",
		})
		return
	}

	// 临时禁用权限检查
	// 检查权限（只能更新自己的项目）
	// userID, _ := c.Get("userID")
	// if project.CreatorID != userID.(uint) {
	// 	c.JSON(http.StatusForbidden, gin.H{
	// 		"code":    http.StatusForbidden,
	// 		"message": "没有权限更新该项目",
	// 	})
	// 	return
	// }

	// 更新项目
	project.Name = req.Name
	project.Description = req.Description
	if req.Status != "" {
		project.Status = req.Status
	}

	if err := h.DB.Save(&project).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "更新项目失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "更新项目成功",
		"data": ProjectResponse{
			ID:                project.ID,
			Name:              project.Name,
			Description:       project.Description,
			CreatorID:         project.CreatorID,
			Status:            project.Status,
			LatestExecutionID: project.LatestExecutionID,
			CreatedAt:         project.CreatedAt.Format("2006-01-02 15:04:05"),
			UpdatedAt:         project.UpdatedAt.Format("2006-01-02 15:04:05"),
		},
	})
}

// DeleteProject 删除项目
func (h *ProjectHandler) DeleteProject(c *gin.Context) {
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

	fmt.Printf("删除项目请求，ID: %d, 方法: %s, 路径: %s\n", projectID, c.Request.Method, c.Request.URL.Path)

	// 检查数据库连接
	if h.DB == nil {
		fmt.Println("警告: 数据库连接为nil，返回模拟成功响应")
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "删除项目成功(模拟)",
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
	var project struct {
		ID uint
	}
	if err := tx.Raw("SELECT id FROM projects WHERE id = ? LIMIT 1", projectID).Scan(&project).Error; err != nil {
		tx.Rollback()
		fmt.Printf("项目不存在，ID: %d, 错误: %v\n", projectID, err)
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在",
		})
		return
	}

	fmt.Printf("找到项目ID: %d\n", project.ID)

	// PostgreSQL优化：只删除确定存在的表，避免事务失败

	// 1. 删除关联的资产数据
	fmt.Printf("删除项目关联的资产 (项目ID: %d)...\n", projectID)
	result := tx.Exec("DELETE FROM assets WHERE project_id = ?", projectID)
	if result.Error != nil {
		tx.Rollback()
		fmt.Printf("删除资产失败: %v\n", result.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目关联资产失败",
			"error":   result.Error.Error(),
		})
		return
	}
	fmt.Printf("已删除 %d 个资产记录\n", result.RowsAffected)

	// 2. 跳过可能有问题的表（漏洞和指纹）
	fmt.Printf("跳过漏洞和指纹表删除（避免表结构问题）\n")

	// 3. 删除关联的任务
	fmt.Printf("删除项目关联的任务 (项目ID: %d)...\n", projectID)
	taskResult := tx.Exec("DELETE FROM tasks WHERE project_id = ?", projectID)
	if taskResult.Error != nil {
		tx.Rollback()
		fmt.Printf("删除任务失败: %v\n", taskResult.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目关联任务失败",
			"error":   taskResult.Error.Error(),
		})
		return
	}
	fmt.Printf("已删除 %d 个任务记录\n", taskResult.RowsAffected)

	// 4. 删除项目本身
	fmt.Printf("删除项目本身 (项目ID: %d)...\n", projectID)
	projectResult := tx.Exec("DELETE FROM projects WHERE id = ?", projectID)
	if projectResult.Error != nil {
		tx.Rollback()
		fmt.Printf("删除项目失败: %v\n", projectResult.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目失败",
			"error":   projectResult.Error.Error(),
		})
		return
	}

	// 检查是否真的删除了项目
	if projectResult.RowsAffected == 0 {
		tx.Rollback()
		fmt.Printf("项目删除失败: 没有找到项目ID %d\n", projectID)
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在或已被删除",
		})
		return
	}
	fmt.Printf("成功删除项目ID: %d\n", projectID)

	// 5. 获取所有大于被删除ID的项目
	type ProjectID struct {
		ID uint
	}
	var projectsToUpdate []ProjectID
	if err := tx.Raw("SELECT id FROM projects WHERE id > ? ORDER BY id ASC", projectID).Scan(&projectsToUpdate).Error; err != nil {
		tx.Rollback()
		fmt.Printf("查询待更新项目失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除项目失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("找到需要更新ID的项目数量: %d\n", len(projectsToUpdate))

	// 为了避免复杂的外键约束问题，跳过ID重排
	fmt.Printf("跳过ID重排，保持项目ID间隔（避免外键约束问题）\n")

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

	fmt.Printf("项目删除成功，项目ID: %d\n", projectID)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "删除项目成功",
		"data": gin.H{
			"deleted_project_id": projectID,
		},
	})

	// 下面是被跳过的ID重排逻辑（注释掉）
	/*
		// 4. 依次更新项目ID，将每个项目的ID减1
		for _, p := range projectsToUpdate {
			oldID := p.ID
			newID := oldID - 1

			// 先创建临时表，复制项目记录
			if err := tx.Exec("CREATE TEMPORARY TABLE temp_project AS SELECT * FROM projects WHERE id = ?", oldID).Error; err != nil {
				tx.Rollback()
				fmt.Printf("创建临时表失败: %v\n", err)
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": "删除项目失败",
					"error":   err.Error(),
				})
				return
			}

			// 删除旧记录
			if err := tx.Exec(fmt.Sprintf("DELETE FROM projects WHERE id = %d", oldID)).Error; err != nil {
				tx.Rollback()
				fmt.Printf("删除旧记录失败: %v\n", err)
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": "删除项目失败",
					"error":   err.Error(),
				})
				return
			}

			// 插入新记录（使用新ID）
			if err := tx.Exec("INSERT INTO projects (id, name, description, creator_id, status, created_at, updated_at) SELECT ?, name, description, creator_id, status, created_at, updated_at FROM temp_project", newID).Error; err != nil {
				tx.Rollback()
				fmt.Printf("插入新记录失败: %v\n", err)
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": "删除项目失败",
					"error":   err.Error(),
				})
				return
			}

			// 删除临时表
			if err := tx.Exec("DROP TABLE IF EXISTS temp_project").Error; err != nil {
				tx.Rollback()
				fmt.Printf("删除临时表失败: %v\n", err)
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": "删除项目失败",
					"error":   err.Error(),
				})
				return
			}

			// 更新关联的任务
			if err := tx.Exec(fmt.Sprintf("UPDATE tasks SET project_id = %d WHERE project_id = %d", newID, oldID)).Error; err != nil {
				tx.Rollback()
				fmt.Printf("更新任务关联失败: %v\n", err)
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": "删除项目失败",
					"error":   err.Error(),
				})
				return
			}

			fmt.Printf("项目ID从 %d 更新为 %d\n", oldID, newID)
		}

		// 5. 重置自增ID序列（针对PostgreSQL）
		var maxID int
		if err := tx.Raw("SELECT COALESCE(MAX(id), 0) FROM projects").Scan(&maxID).Error; err != nil {
			tx.Rollback()
			fmt.Printf("查询最大ID失败: %v\n", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "删除项目失败",
				"error":   err.Error(),
			})
			return
		}

		// 设置下一个ID为当前最大ID+1
		nextID := maxID + 1
		if err := tx.Exec(fmt.Sprintf("ALTER SEQUENCE projects_id_seq RESTART WITH %d", nextID)).Error; err != nil {
			fmt.Printf("重置序列失败: %v\n", err)
			// 不回滚事务，因为这不是致命错误
		}

		// 提交事务
		if err := tx.Commit().Error; err != nil {
			tx.Rollback()
			fmt.Printf("提交事务失败: %v\n", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "删除项目失败",
				"error":   err.Error(),
			})
			return
		}

			// 注释结束
	*/
}

// updateForeignKey 更新表中的外键引用
func updateForeignKey(tx *gorm.DB, tableName, columnName string, newValue, oldValue uint) (int64, error) {
	result := tx.Exec(fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", tableName, columnName, columnName), newValue, oldValue)
	return result.RowsAffected, result.Error
}

// ValidateAssets 验证资产
func (h *ProjectHandler) ValidateAssets(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "POST, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	var request struct {
		Assets []string `json:"assets" binding:"required"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	validAssets := []string{}
	invalidAssets := []string{}

	// 简单验证逻辑（可以根据需要扩展）
	for _, asset := range request.Assets {
		if asset != "" && len(asset) > 0 {
			validAssets = append(validAssets, asset)
		} else {
			invalidAssets = append(invalidAssets, asset)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success":        true,
		"message":        "资产验证完成",
		"valid_assets":   validAssets,
		"invalid_assets": invalidAssets,
		"total":          len(request.Assets),
		"valid_count":    len(validAssets),
		"invalid_count":  len(invalidAssets),
	})
}

// ImportAssets 导入资产
func (h *ProjectHandler) ImportAssets(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "POST, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	var request struct {
		ProjectID uint     `json:"project_id" binding:"required"`
		Assets    []string `json:"assets" binding:"required"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		log.Printf("❌ 解析导入请求失败: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	log.Printf("📥 收到资产导入请求: ProjectID=%d, Assets数量=%d", request.ProjectID, len(request.Assets))
	if len(request.Assets) > 0 {
		log.Printf("📋 前3个资产示例: %v", request.Assets[:min(3, len(request.Assets))])
	}

	// 验证项目是否存在
	var project assets.Project
	if h.DB != nil {
		if err := h.DB.First(&project, request.ProjectID).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				c.JSON(http.StatusNotFound, gin.H{
					"success": false,
					"message": "项目不存在",
				})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "查询项目失败",
				"error":   err.Error(),
			})
			return
		}
	}

	importedCount := 0
	importedToAssetManagement := 0
	errors := []string{}

	// 使用目标智能分类器分类所有资产
	classifier := assets.NewTargetClassifier()
	classifiedResults := classifier.BatchClassifyTargets(request.Assets)

	log.Printf("🔍 分类结果数量: %d", len(classifiedResults))
	for i, result := range classifiedResults {
		if i < 3 {
			log.Printf("  [%d] Original=%s, Type=%s, Value=%s", i, result.Original, result.Type, result.Value)
		}
	}

	projectAssetsToCreate := make([]assets.Asset, 0, len(classifiedResults))
	managementAssetsToCreate := make([]models.Asset, 0, len(classifiedResults))
	projectIDPtr := request.ProjectID

	projectValueBuckets := make(map[assets.AssetType][]string)
	managementValueBuckets := make(map[string][]string)
	seenProjectKeys := make(map[string]struct{})
	seenManagementKeys := make(map[string]struct{})

	for idx, result := range classifiedResults {
		if result.Original == "" || strings.TrimSpace(result.Value) == "" {
			log.Printf("⚠️ [%d] 跳过空资产", idx)
			continue
		}

		log.Printf("🔄 [%d] 处理资产: %s (类型: %s, 值: %s)", idx, result.Original, result.Type, result.Value)

		var assetType assets.AssetType
		var managementAssetType string
		switch result.Type {
		case assets.TargetTypeDomain:
			assetType = assets.AssetTypeDomain
			managementAssetType = "domain"
		case assets.TargetTypeIP:
			assetType = assets.AssetTypeIP
			managementAssetType = "ip"
		case assets.TargetTypeURL:
			assetType = assets.AssetTypeURL
			managementAssetType = "url"
		case assets.TargetTypeCompany:
			assetType = assets.AssetTypeCompany
			managementAssetType = "company"
		default:
			assetType = assets.AssetTypeDomain
			managementAssetType = "domain"
		}

		projectKey := fmt.Sprintf("%d|%s|%s", request.ProjectID, assetType, result.Value)
		if _, exists := seenProjectKeys[projectKey]; !exists {
			seenProjectKeys[projectKey] = struct{}{}
			projectAssetsToCreate = append(projectAssetsToCreate, assets.Asset{
				ProjectID: request.ProjectID,
				Type:      assetType,
				Value:     result.Value,
				Source:    "manual_import",
				Status:    "active",
			})
			projectValueBuckets[assetType] = append(projectValueBuckets[assetType], result.Value)
		}

		managementKey := fmt.Sprintf("%s|%s|%s", managementAssetType, result.Value, project.Name)
		if _, exists := seenManagementKeys[managementKey]; !exists {
			seenManagementKeys[managementKey] = struct{}{}
			managementAssetsToCreate = append(managementAssetsToCreate, models.Asset{
				Type:       managementAssetType,
				Value:      result.Value,
				Title:      result.Original,
				Source:     fmt.Sprintf("项目导入: %s", project.Name),
				Group:      project.Name,
				ProjectID:  &projectIDPtr,
				TestStatus: "untested",
			})
			managementValueBuckets[managementAssetType] = append(managementValueBuckets[managementAssetType], result.Value)
		}
	}

	filteredProjectAssets := make([]assets.Asset, 0, len(projectAssetsToCreate))
	for assetType, values := range projectValueBuckets {
		var existing []assets.Asset
		if err := h.DB.Select("value").
			Where("project_id = ? AND type = ? AND value IN ?", request.ProjectID, assetType, values).
			Find(&existing).Error; err != nil {
			errors = append(errors, fmt.Sprintf("查询项目资产去重失败(type=%s): %v", assetType, err))
			continue
		}
		existingValues := make(map[string]struct{}, len(existing))
		for _, item := range existing {
			existingValues[item.Value] = struct{}{}
		}
		for _, asset := range projectAssetsToCreate {
			if asset.Type != assetType {
				continue
			}
			if _, exists := existingValues[asset.Value]; exists {
				continue
			}
			filteredProjectAssets = append(filteredProjectAssets, asset)
		}
	}

	filteredManagementAssets := make([]models.Asset, 0, len(managementAssetsToCreate))
	for assetType, values := range managementValueBuckets {
		var existing []models.Asset
		if err := h.DB.Select("value").
			Where("type = ? AND value IN ? AND \"group\" = ?", assetType, values, project.Name).
			Find(&existing).Error; err != nil {
			errors = append(errors, fmt.Sprintf("查询资产管理去重失败(type=%s): %v", assetType, err))
			continue
		}
		existingValues := make(map[string]struct{}, len(existing))
		for _, item := range existing {
			existingValues[item.Value] = struct{}{}
		}
		for _, asset := range managementAssetsToCreate {
			if asset.Type != assetType {
				continue
			}
			if _, exists := existingValues[asset.Value]; exists {
				continue
			}
			filteredManagementAssets = append(filteredManagementAssets, asset)
		}
	}

	if len(filteredProjectAssets) > 0 {
		if err := h.DB.CreateInBatches(&filteredProjectAssets, 200).Error; err != nil {
			errors = append(errors, fmt.Sprintf("批量导入项目资产失败: %v", err))
		} else {
			importedCount = len(filteredProjectAssets)
		}
	}

	if len(filteredManagementAssets) > 0 {
		if err := h.DB.CreateInBatches(&filteredManagementAssets, 200).Error; err != nil {
			errors = append(errors, fmt.Sprintf("批量导入资产管理失败: %v", err))
		} else {
			importedToAssetManagement = len(filteredManagementAssets)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success":                      true,
		"message":                      "资产导入完成",
		"imported_count":               importedCount,
		"imported_to_asset_management": importedToAssetManagement,
		"total_count":                  len(request.Assets),
		"errors":                       errors,
		"classification":               classifiedResults,
		"asset_group":                  project.Name, // 返回资产列表名称
	})
}

// ProjectSummaryResponse 项目汇总响应
type ProjectSummaryResponse struct {
	ID              uint   `json:"id"`
	Name            string `json:"name"`
	Status          string `json:"status"`
	StartTime       string `json:"start_time"`
	EndTime         string `json:"end_time"`
	Duration        string `json:"duration"`
	TotalAssets     int    `json:"total_assets"`
	Vulnerabilities struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
		Total    int `json:"total"`
	} `json:"vulnerabilities"`
	Assets struct {
		Domains    int `json:"domains"`
		Subdomains int `json:"subdomains"`
		IPs        int `json:"ips"`
		URLs       int `json:"urls"`
		Ports      int `json:"ports"`
	} `json:"assets"`
	Tools []struct {
		Name     string `json:"name"`
		Status   string `json:"status"`
		Duration string `json:"duration"`
		Results  int    `json:"results"`
		Errors   int    `json:"errors,omitempty"`
	} `json:"tools"`
}

// AssetSummary 资产汇总
type AssetSummary struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	Value           string `json:"value"`
	Status          string `json:"status"`
	Source          string `json:"source"`
	DiscoveredAt    string `json:"discovered_at"`
	Vulnerabilities int    `json:"vulnerabilities,omitempty"`
}

// VulnerabilitySummary 漏洞汇总
type VulnerabilitySummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Severity     string `json:"severity"`
	Target       string `json:"target"`
	Description  string `json:"description"`
	Solution     string `json:"solution"`
	DiscoveredAt string `json:"discovered_at"`
}

// GetProjectSummary 获取项目汇总
func (h *ProjectHandler) GetProjectSummary(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 模拟项目汇总数据
	summary := ProjectSummaryResponse{
		ID:          uint(projectID),
		Name:        "智能分类测试项目",
		Status:      "completed",
		StartTime:   "2025-08-07 15:20:30",
		EndTime:     "2025-08-07 16:45:20",
		Duration:    "1小时24分50秒",
		TotalAssets: 156,
	}

	summary.Vulnerabilities.Critical = 3
	summary.Vulnerabilities.High = 8
	summary.Vulnerabilities.Medium = 15
	summary.Vulnerabilities.Low = 12
	summary.Vulnerabilities.Total = 38

	summary.Assets.Domains = 2
	summary.Assets.Subdomains = 45
	summary.Assets.IPs = 28
	summary.Assets.URLs = 67
	summary.Assets.Ports = 14

	summary.Tools = []struct {
		Name     string `json:"name"`
		Status   string `json:"status"`
		Duration string `json:"duration"`
		Results  int    `json:"results"`
		Errors   int    `json:"errors,omitempty"`
	}{
		{Name: "ICP备案查询", Status: "completed", Duration: "1分15秒", Results: 2},
		{Name: "子域名收集", Status: "completed", Duration: "8分30秒", Results: 45},
		{Name: "域名解析", Status: "completed", Duration: "3分20秒", Results: 28},
		{Name: "端口扫描", Status: "completed", Duration: "25分45秒", Results: 14},
		{Name: "URL测活", Status: "completed", Duration: "12分10秒", Results: 67},
		{Name: "Web指纹识别", Status: "completed", Duration: "18分30秒", Results: 52},
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    summary,
	})
}

// GetProjectAssets 获取项目资产列表
func (h *ProjectHandler) GetProjectAssets(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	projectIDStr := c.Param("id")
	page, pageSize := parsePagination(c, 20, 100)
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 从数据库获取项目的已完成扫描任务结果
	var tasks []struct {
		ID        uint      `json:"id"`
		Name      string    `json:"name"`
		Status    string    `json:"status"`
		Result    string    `json:"result"`
		CreatedAt time.Time `json:"created_at"`
	}

	// 查询该项目的已完成信息收集任务
	err = h.DB.Table("tasks").
		Select("id, name, status, result, created_at").
		Where("project_id = ? AND type = 'info_gathering' AND status = 'completed'", projectID).
		Order("created_at DESC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&tasks).Error

	if err != nil {
		fmt.Printf("查询任务失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取资产数据失败",
			"error":   err.Error(),
		})
		return
	}

	// 解析扫描结果，提取资产数据
	var assets []AssetSummary
	assetID := 1

	for _, task := range tasks {
		if task.Result == "" {
			continue
		}

		// 解析JSON结果
		var scanResult map[string]interface{}
		if err := json.Unmarshal([]byte(task.Result), &scanResult); err != nil {
			fmt.Printf("解析任务 %d 结果失败: %v\n", task.ID, err)
			continue
		}

		// 提取域名
		if domains, ok := scanResult["domains"].([]interface{}); ok {
			for _, domain := range domains {
				if domainStr, ok := domain.(string); ok && domainStr != "" {
					assets = append(assets, AssetSummary{
						ID:           fmt.Sprintf("%d", assetID),
						Type:         "domain",
						Value:        domainStr,
						Status:       "active",
						Source:       "信息收集",
						DiscoveredAt: task.CreatedAt.Format("2006-01-02 15:04:05"),
					})
					assetID++
				}
			}
		}

		// 提取子域名
		if subdomains, ok := scanResult["subdomains"].([]interface{}); ok {
			for _, subdomain := range subdomains {
				if subdomainStr, ok := subdomain.(string); ok && subdomainStr != "" {
					assets = append(assets, AssetSummary{
						ID:           fmt.Sprintf("%d", assetID),
						Type:         "subdomain",
						Value:        subdomainStr,
						Status:       "active",
						Source:       "子域名枚举",
						DiscoveredAt: task.CreatedAt.Format("2006-01-02 15:04:05"),
					})
					assetID++
				}
			}
		}

		// 提取IP地址
		if ips, ok := scanResult["ips"].([]interface{}); ok {
			for _, ip := range ips {
				if ipStr, ok := ip.(string); ok && ipStr != "" {
					assets = append(assets, AssetSummary{
						ID:           fmt.Sprintf("%d", assetID),
						Type:         "ip",
						Value:        ipStr,
						Status:       "active",
						Source:       "域名解析",
						DiscoveredAt: task.CreatedAt.Format("2006-01-02 15:04:05"),
					})
					assetID++
				}
			}
		}

		// 提取URL
		if urls, ok := scanResult["urls"].([]interface{}); ok {
			for _, url := range urls {
				if urlStr, ok := url.(string); ok && urlStr != "" {
					assets = append(assets, AssetSummary{
						ID:           fmt.Sprintf("%d", assetID),
						Type:         "url",
						Value:        urlStr,
						Status:       "active",
						Source:       "URL收集",
						DiscoveredAt: task.CreatedAt.Format("2006-01-02 15:04:05"),
					})
					assetID++
				}
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"items":      assets,
			"page":       page,
			"page_size":  pageSize,
			"task_count": len(tasks),
		},
		"total":      len(assets),
		"project_id": uint(projectID),
	})
}

// GetProjectTargets 获取项目目标数据
func (h *ProjectHandler) GetProjectTargets(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 从数据库获取项目的最新信息收集任务的目标数据
	var task struct {
		ID        uint      `json:"id"`
		Name      string    `json:"name"`
		Targets   string    `json:"targets"`
		CreatedAt time.Time `json:"created_at"`
	}

	// 查询该项目的最新信息收集任务
	err = h.DB.Table("tasks").
		Select("id, name, targets, created_at").
		Where("project_id = ? AND type = 'info_gathering' AND targets IS NOT NULL AND targets != ''", projectID).
		Order("created_at DESC").
		First(&task).Error

	if err != nil {
		if err == gorm.ErrRecordNotFound {
			// 没有找到任务，返回空的目标数据
			c.JSON(http.StatusOK, gin.H{
				"success": true,
				"data": gin.H{
					"targets":   []string{},
					"input":     "",
					"companies": []string{},
					"domains":   []string{},
					"ips":       []string{},
				},
				"project_id": uint(projectID),
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取项目目标失败",
			"error":   err.Error(),
		})
		return
	}

	// 解析目标数据
	var targets []string
	if task.Targets != "" {
		if err := json.Unmarshal([]byte(task.Targets), &targets); err != nil {
			fmt.Printf("解析目标数据失败: %v\n", err)
			targets = []string{}
		}
	}

	// 分类目标数据
	companies := []string{}
	domains := []string{}
	ips := []string{}

	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}

		// 检查是否为URL
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			// 提取域名
			urlStr := target
			if strings.HasPrefix(urlStr, "http://") {
				urlStr = strings.TrimPrefix(urlStr, "http://")
			} else if strings.HasPrefix(urlStr, "https://") {
				urlStr = strings.TrimPrefix(urlStr, "https://")
			}
			if pathIndex := strings.Index(urlStr, "/"); pathIndex != -1 {
				urlStr = urlStr[:pathIndex]
			}
			if portIndex := strings.Index(urlStr, ":"); portIndex != -1 {
				urlStr = urlStr[:portIndex]
			}

			// 判断提取出的部分是域名还是IP
			if net.ParseIP(urlStr) != nil {
				ips = append(ips, urlStr)
			} else {
				domains = append(domains, urlStr)
			}
		} else if net.ParseIP(target) != nil || strings.Contains(target, ":") {
			// IP地址或IP:端口
			if portIndex := strings.Index(target, ":"); portIndex != -1 {
				ipPart := target[:portIndex]
				if net.ParseIP(ipPart) != nil {
					ips = append(ips, ipPart)
				}
			} else {
				ips = append(ips, target)
			}
		} else if strings.Contains(target, ".") && len(target) < 254 && !strings.HasPrefix(target, ".") && !strings.HasSuffix(target, ".") {
			// 域名
			domains = append(domains, target)
		} else {
			// 公司名
			companies = append(companies, target)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"targets":    targets,
			"input":      strings.Join(targets, "\n"),
			"companies":  companies,
			"domains":    domains,
			"ips":        ips,
			"task_id":    task.ID,
			"task_name":  task.Name,
			"created_at": task.CreatedAt.Format("2006-01-02 15:04:05"),
		},
		"project_id": uint(projectID),
	})
}

// GetProjectVulnerabilities 获取项目漏洞列表
func (h *ProjectHandler) GetProjectVulnerabilities(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 模拟漏洞数据
	vulnerabilities := []VulnerabilitySummary{
		{
			ID:           "1",
			Name:         "SQL注入漏洞",
			Severity:     "critical",
			Target:       "admin.example.com",
			Description:  "登录页面存在SQL注入漏洞，可能导致数据库信息泄露",
			Solution:     "对用户输入进行严格过滤和参数化查询",
			DiscoveredAt: "2025-08-07 16:12:30",
		},
		{
			ID:           "2",
			Name:         "XSS跨站脚本",
			Severity:     "high",
			Target:       "api.example.com",
			Description:  "反射型XSS漏洞，可能被恶意利用执行脚本",
			Solution:     "对输出内容进行HTML编码处理",
			DiscoveredAt: "2025-08-07 16:15:45",
		},
	}

	c.JSON(http.StatusOK, gin.H{
		"success":    true,
		"data":       vulnerabilities,
		"total":      len(vulnerabilities),
		"project_id": uint(projectID),
	})
}

// ProjectSettlementResponse 项目结算响应
type ProjectSettlementResponse struct {
	ID        uint   `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
	Duration  string `json:"duration"`

	// 结算相关信息
	TotalCost  float64 `json:"total_cost"`  // 总成本
	ToolsCost  float64 `json:"tools_cost"`  // 工具成本
	ManualCost float64 `json:"manual_cost"` // 人工成本
	Currency   string  `json:"currency"`    // 货币单位

	// 工作量统计
	TotalHours  float64 `json:"total_hours"`  // 总工时
	ToolHours   float64 `json:"tool_hours"`   // 工具执行时间
	ManualHours float64 `json:"manual_hours"` // 人工时间

	// 成果统计
	AssetsFound   int `json:"assets_found"`   // 发现资产数
	VulnsFound    int `json:"vulns_found"`    // 发现漏洞数
	CriticalVulns int `json:"critical_vulns"` // 严重漏洞数

	// 客户信息
	ClientName    string `json:"client_name"`    // 客户名称
	ContactPerson string `json:"contact_person"` // 联系人
	ContactEmail  string `json:"contact_email"`  // 联系邮箱
}

type settlementSummaryData struct {
	Counts                  map[string]int `json:"counts"`
	VulnerabilitySeverity   map[string]int `json:"vulnerability_severity"`
	VerifiedVulnerabilities int            `json:"verified_vulnerabilities"`
	FileLeakHighRisk        int            `json:"file_leak_high_risk"`
}

// GetProjectSettlement 获取项目结算信息（从攻击链执行结果汇总）
func (h *ProjectHandler) GetProjectSettlement(c *gin.Context) {
	// 🔥 添加超时控制：最多处理10分钟（因为只查询文件泄露，数据量可能较大）
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Minute)
	defer cancel()

	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	startTime := time.Now()
	log.Printf("🔍 获取项目 %d 的结算信息（开始时间: %s）", projectID, startTime.Format("15:04:05"))

	// 获取项目状态和当前步骤。必须先取项目记录，因为 completed 之外的终态也要
	// 通过 latest_execution_id 找回最近一次执行，否则结算页只有 summary 而没有可分页明细。
	var project assets.Project
	if err := h.DB.WithContext(ctx).Where("id = ?", projectID).First(&project).Error; err != nil {
		log.Printf("⚠️ 查询项目状态失败: %v", err)
	}
	log.Printf("🔍 [项目状态] ID=%d, Status=%q, CurrentStep=%q", projectID, project.Status, project.CurrentStep)

	// 🔥 优化：只查询最近50条执行记录，避免查询过多数据导致超时
	// 🔥 检查上下文是否已取消
	if ctx.Err() != nil {
		log.Printf("⚠️ 请求已取消")
		c.JSON(http.StatusRequestTimeout, gin.H{
			"success": false,
			"message": "请求超时，请稍后重试",
		})
		return
	}

	// 🔥 查询该项目的攻击链执行记录（只查询当前正在执行的任务）
	var executions []models.AttackExecution
	if err := h.DB.WithContext(ctx).Where("project_id = ? AND status IN ?", projectID, []string{"running", "pending"}).
		Order("created_at DESC").
		Find(&executions).Error; err != nil {
		log.Printf("❌ 查询攻击链执行记录失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询执行记录失败",
		})
		return
	}

	// 🔥 如果没有正在执行的任务，也查询最近完成的任务（最多1条）
	if len(executions) == 0 {
		var completedExecutions []models.AttackExecution
		if err := h.DB.WithContext(ctx).Where("project_id = ? AND status = ?", projectID, "completed").
			Order("created_at DESC").
			Limit(1).
			Find(&completedExecutions).Error; err == nil && len(completedExecutions) > 0 {
			executions = completedExecutions
		}
	}

	if len(executions) == 0 {
		var latestExecution models.AttackExecution
		latestExecutionIDFromProject := strings.TrimSpace(project.LatestExecutionID)
		if latestExecutionIDFromProject != "" {
			query := h.DB.WithContext(ctx).Where("project_id = ?", projectID)
			if id, parseErr := strconv.ParseUint(latestExecutionIDFromProject, 10, 32); parseErr == nil {
				query = query.Where("id = ? OR exec_uid = ?", uint(id), latestExecutionIDFromProject)
			} else {
				query = query.Where("exec_uid = ?", latestExecutionIDFromProject)
			}

			if err := query.Order("created_at DESC").First(&latestExecution).Error; err == nil {
				executions = []models.AttackExecution{latestExecution}
			}
		}
	}

	if len(executions) == 0 {
		var latestExecution models.AttackExecution
		if err := h.DB.WithContext(ctx).
			Where("project_id = ?", projectID).
			Order("created_at DESC").
			First(&latestExecution).Error; err == nil {
			executions = []models.AttackExecution{latestExecution}
		}
	}

	log.Printf("📊 找到 %d 条攻击链执行记录", len(executions))

	latestExecutionID := ""
	if len(executions) > 0 {
		if execUID := strings.TrimSpace(executions[0].ExecUID); execUID != "" {
			latestExecutionID = execUID
		} else {
			latestExecutionID = fmt.Sprintf("%d", executions[0].ID)
		}
	}

	// 调试：列出所有执行记录的 ID
	for i, exec := range executions {
		log.Printf("  [%d] ID: %d, Status: %s, Results长度: %d", i+1, exec.ID, exec.Status, len(exec.Results))
	}

	// 🔥 从查询参数获取要加载的执行ID和任务ID（用于阶梯式加载）
	executionID := c.Query("execution_id")
	taskID := c.Query("task_id")
	dataType := c.Query("data_type") // 可选：指定数据类型
	summaryOnly := strings.EqualFold(c.Query("summary_only"), "1") || strings.EqualFold(c.Query("summary_only"), "true")

	// 🔥 如果指定了执行ID，只加载该执行的数据
	if executionID != "" {
		// 查找指定的执行记录
		var targetExecution *models.AttackExecution
		for i := range executions {
			execUID := strings.TrimSpace(executions[i].ExecUID)
			if execUID == executionID || fmt.Sprintf("%d", executions[i].ID) == executionID {
				targetExecution = &executions[i]
				break
			}
		}

		if targetExecution != nil {
			log.Printf("🎯 阶梯式加载：执行ID %s", executionID)
			// 只处理指定的执行记录
			executions = []models.AttackExecution{*targetExecution}
		} else {
			log.Printf("⚠️ 未找到执行ID %s，返回空数据", executionID)
			executions = []models.AttackExecution{}
		}
	}

	summary := h.buildSettlementSummary(ctx, executions)

	if !shouldCollectSettlementDataPool(summaryOnly) {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"data": gin.H{
				"data_pool":           gin.H{},
				"summary":             summary,
				"total_executions":    len(executions),
				"status":              project.Status,
				"current_step":        project.CurrentStep,
				"latest_execution_id": latestExecutionID,
			},
		})
		return
	}

	// 🔥 阶梯式加载：汇总所有工具任务的输出结果（不只是文件泄露）
	allDataPools := make(map[string][]map[string]interface{})

	mergeTaskData := func(dataPool map[string]interface{}, source string, idx int) {
		if dataPool == nil {
			return
		}
		log.Printf("🔍 [执行记录 %d] %s data_pool 包含的键: %v", idx+1, source, getKeys(dataPool))

		// 🔥 提取所有数据类型的数据（阶梯式加载）
		for dataTypeKey, dataInterface := range dataPool {
			if dataType != "" && dataTypeKey != dataType {
				continue
			}

			if dataArray, ok := dataInterface.([]interface{}); ok {
				if _, exists := allDataPools[dataTypeKey]; !exists {
					allDataPools[dataTypeKey] = []map[string]interface{}{}
				}
				log.Printf("  - %s: %d 条", dataTypeKey, len(dataArray))
				for _, item := range dataArray {
					if itemMap, ok := item.(map[string]interface{}); ok {
						allDataPools[dataTypeKey] = append(allDataPools[dataTypeKey], itemMap)
					}
				}
			}
		}
	}

	for idx, execution := range executions {
		log.Printf("🔍 [执行记录 %d] ID: %d, ChainID: %d, Status: %s", idx+1, execution.ID, execution.ChainID, execution.Status)
		log.Printf("🔍 [执行记录 %d] Results 长度: %d 字节", idx+1, len(execution.Results))

		if execution.Results != "" {
			var results map[string]interface{}
			if err := json.Unmarshal([]byte(execution.Results), &results); err != nil {
				log.Printf("⚠️ 解析执行结果失败: %v", err)
			} else {
				log.Printf("🔍 [执行记录 %d] Results 包含的键: %v", idx+1, getKeys(results))
				if dataPoolInterface, exists := results["data_pool"]; exists {
					if dataPool, ok := dataPoolInterface.(map[string]interface{}); ok {
						mergeTaskData(dataPool, "持久化", idx)
					} else {
						log.Printf("⚠️ [执行记录 %d] data_pool 类型转换失败", idx+1)
					}
				} else {
					log.Printf("⚠️ [执行记录 %d] 未找到 data_pool", idx+1)
				}
			}
		} else {
			log.Printf("⚠️ [执行记录 %d] Results 为空", idx+1)
		}

		if execution.Status != "completed" && h.Executor != nil {
			if execCtx, ok := h.Executor.GetExecutionByDBID(execution.ID); ok && execCtx != nil {
				if snapshot := execCtx.SnapshotDataPool(); snapshot != nil {
					log.Printf("🔄 [执行记录 %d] 使用执行器内存中的 LiveDataPool 快照", idx+1)
					mergeTaskData(snapshot, "实时内存", idx)
				} else if dp, ok := execCtx.Results["data_pool"].(map[string]interface{}); ok {
					log.Printf("🔄 [执行记录 %d] 使用执行器内存中的 data_pool（回退）", idx+1)
					mergeTaskData(dp, "内存", idx)
				}
			}
		}
	}

	beforeLeakCount := len(allDataPools["file_leak_result"])
	ensureFileLeakResults(allDataPools)
	if after := len(allDataPools["file_leak_result"]); after > beforeLeakCount {
		log.Printf("🔧 自动补充文件泄露结果: %d -> %d", beforeLeakCount, after)
	}

	elapsed := time.Since(startTime)
	log.Printf("✅ 阶梯式数据汇总完成（耗时: %v）:", elapsed)
	for dataTypeKey, items := range allDataPools {
		log.Printf("  - %s: %d 条", dataTypeKey, len(items))
	}

	if ctx.Err() != nil {
		log.Printf("⚠️ 请求已取消（在处理过程中）")
		c.JSON(http.StatusRequestTimeout, gin.H{
			"success": false,
			"message": "请求超时，数据量较大，请稍后重试",
		})
		return
	}

	// 🔥 实时获取各个工具任务表中的结果（用于攻击链执行过程中的实时显示）
	// 🔥 running 时查进行中任务，completed 时查最近完成的任务
	if project.Status == "running" || project.Status == "completed" {
		log.Printf("🔍 [文件泄露查询] 进入查询分支，project.Status=%q", project.Status)
		// 🔥 如果指定了任务ID，只查询该任务
		if taskID != "" {
			log.Printf("🎯 阶梯式加载：任务ID %s", taskID)
		}

		// 1. 文件泄露任务（只拉取当前项目的实时任务，避免混入其他项目的数据）
		var recentTasks []models.FileLeakScanTask
		if taskID == "" || taskID == "file_leak" {
			var taskQuery *gorm.DB
			if project.Status == "running" {
				taskQuery = h.DB.WithContext(ctx).
					Where("project_id = ? AND status IN ?", projectID, []string{"running", "pending"}).
					Order("created_at DESC")
			} else {
				taskQuery = h.DB.WithContext(ctx).
					Where("project_id = ?", projectID).
					Order("created_at DESC").Limit(5)
			}
			if err := taskQuery.Find(&recentTasks).Error; err == nil {
				log.Printf("🔍 [文件泄露查询] 找到 %d 个任务 (project_id=%d)", len(recentTasks), projectID)
				for _, task := range recentTasks {
					log.Printf("🔍 [实时文件泄露] 处理任务 %d (ProjectID=%d, Status=%s)", task.ID, task.ProjectID, task.Status)
					if ctx.Err() != nil {
						break
					}
					var taskResults []models.FileLeakResult
					if err := h.DB.WithContext(ctx).Where("task_id = ?", task.ID).
						Order("created_at DESC").Find(&taskResults).Error; err == nil && len(taskResults) > 0 {
						log.Printf("🔄 [实时文件泄露] 从任务 %d 获取 %d 条结果", task.ID, len(taskResults))

						if _, exists := allDataPools["file_leak_result"]; !exists {
							allDataPools["file_leak_result"] = []map[string]interface{}{}
						}

						existingURLs := make(map[string]bool)
						for _, item := range allDataPools["file_leak_result"] {
							if url, ok := item["full_url"].(string); ok {
								existingURLs[url] = true
							}
						}

						for _, result := range taskResults {
							if existingURLs[result.FullURL] {
								continue
							}
							existingURLs[result.FullURL] = true
							allDataPools["file_leak_result"] = append(allDataPools["file_leak_result"], map[string]interface{}{
								"type":         "file_leak_result",
								"value":        result.FullURL,
								"file_path":    result.FilePath,
								"full_url":     result.FullURL,
								"source":       result.Source,
								"status_code":  result.StatusCode,
								"content_type": result.ContentType,
								"content_size": result.ContentSize,
								"risk_level":   result.RiskLevel,
								"ai_comment":   result.AIComment,
							})
						}
					}
				}
			} else {
				log.Printf("⚠️ [文件泄露查询] 查询失败: %v", err)
			}
		}

		// 🔥 TODO: 可以在这里添加其他工具任务的实时查询（指纹识别、漏洞扫描等）
		// 2. 指纹识别任务
		// 3. 漏洞扫描任务
		// 4. 端口扫描任务
		// ...
	}

	if items, exists := allDataPools["file_leak_result"]; exists {
		allDataPools["file_leak_result"] = sanitizeFileLeakResults(items)
		summary.Counts["file_leak_result"] = len(allDataPools["file_leak_result"])
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"data_pool":           allDataPools, // 返回所有数据类型
			"summary":             summary,
			"total_executions":    len(executions),
			"status":              project.Status,
			"current_step":        project.CurrentStep,
			"latest_execution_id": latestExecutionID,
		},
	})
}

// getKeys 获取 map 的所有键
func getKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func (h *ProjectHandler) buildSettlementSummary(ctx context.Context, executions []models.AttackExecution) settlementSummaryData {
	summary := settlementSummaryData{
		Counts: map[string]int{
			"initial_input":        0,
			"domain":               0,
			"subdomain_result":     0,
			"ip":                   0,
			"port_scan_result":     0,
			"url":                  0,
			"alive_url":            0,
			"fingerprint_result":   0,
			"vulnerability_result": 0,
			"file_leak_result":     0,
			"brute_force_result":   0,
			"url_derived":          0,
			"url_derived_result":   0,
		},
		VulnerabilitySeverity: map[string]int{
			"critical": 0,
			"high":     0,
			"medium":   0,
			"low":      0,
		},
		VerifiedVulnerabilities: 0,
		FileLeakHighRisk:        0,
	}

	if len(executions) == 0 {
		return summary
	}

	executionIDs := make([]uint, 0, len(executions))
	for _, execution := range executions {
		if execution.ID > 0 {
			executionIDs = append(executionIDs, execution.ID)
		}
	}

	type countRow struct {
		DataType string
		Count    int64
	}

	var rows []countRow
	if len(executionIDs) > 0 {
		if err := h.DB.WithContext(ctx).
			Model(&models.AttackChainResult{}).
			Select("data_type, COUNT(*) as count").
			Where("execution_db_id IN ?", executionIDs).
			Group("data_type").
			Scan(&rows).Error; err != nil {
			log.Printf("⚠️ 查询结构化结果汇总失败: %v", err)
		}
	}

	for _, row := range rows {
		summary.Counts[row.DataType] += int(row.Count)
	}

	for _, execution := range executions {
		// 对正在运行的执行，优先用轻量计数补齐最新数量。
		// SnapshotDataPool() 是展示快照，可能被截断；不能再用它推导 summary 总数。
		if execution.Status != "completed" && h.Executor != nil {
			if execCtx, ok := h.Executor.GetExecutionByDBID(execution.ID); ok && execCtx != nil {
				if counts := execCtx.SnapshotDataPoolCounts(); counts != nil {
					for dataType, count := range counts {
						if count > summary.Counts[dataType] {
							summary.Counts[dataType] = count
						}
					}
				}
			}
		}

		// 结构化结果尚未落地的历史执行，回退解析旧 results 里的 data_pool，但只取长度。
		if execution.Results != "" && len(rows) == 0 {
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(execution.Results), &parsed); err == nil {
				if rawPool, exists := parsed["data_pool"].(map[string]interface{}); exists {
					for dataType, raw := range rawPool {
						if items, ok := raw.([]interface{}); ok {
							summary.Counts[dataType] += len(items)
						}
					}
				}
			}
		}
	}

	return summary
}

// ensureFileLeakResults 将疑似文件泄露的数据统一归类到 file_leak_result，便于前端识别
func ensureFileLeakResults(allDataPools map[string][]map[string]interface{}) {
	if allDataPools == nil {
		return
	}

	fileLeakList := make([]map[string]interface{}, 0)
	if existing, ok := allDataPools["file_leak_result"]; ok {
		fileLeakList = append(fileLeakList, existing...)
	}

	for dataType, items := range allDataPools {
		if dataType == "file_leak_result" {
			continue
		}
		for _, item := range items {
			if looksLikeFileLeak(item) {
				fileLeakList = append(fileLeakList, item)
			}
		}
	}

	if len(fileLeakList) > 0 {
		allDataPools["file_leak_result"] = sanitizeFileLeakResults(fileLeakList)
	}
}

func looksLikeFileLeak(item map[string]interface{}) bool {
	if item == nil {
		return false
	}

	// 🎯 关键修复：只有明确标记为 file_leak_result 类型的数据才是文件泄露
	// 避免将指纹识别结果（fingerprint_result）误判为文件泄露
	if dataType, ok := item["type"].(string); ok {
		if dataType == "file_leak_result" {
			return looksLikeValidFileLeakResult(item)
		}
		// 如果有明确的其他类型标记（如 fingerprint_result），则不是文件泄露
		if dataType == "fingerprint_result" || dataType == "alive_url" || dataType == "url" {
			return false
		}
	}

	// 🎯 严格判断：必须有 file_path 字段才是文件泄露
	// 仅有 url 和 status_code 不足以判断为文件泄露（指纹识别也有这些字段）
	if v, ok := item["file_path"].(string); ok && strings.TrimSpace(v) != "" {
		// 有 file_path 字段，很可能是文件泄露
		if _, hasStatusCode := item["status_code"]; hasStatusCode {
			return looksLikeValidFileLeakResult(item)
		}
	}

	return false
}

func sanitizeFileLeakResults(items []map[string]interface{}) []map[string]interface{} {
	filtered := make([]map[string]interface{}, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		normalized, ok := normalizeFileLeakResultForSettlement(item)
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(firstStringValue(normalized, "full_url", "value", "display_path")))
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(firstStringValue(normalized, "url", "target") + "|" + firstStringValue(normalized, "file_path", "path")))
		}
		if key != "" && seen[key] {
			continue
		}
		if key != "" {
			seen[key] = true
		}
		filtered = append(filtered, normalized)
	}
	return filtered
}

func looksLikeValidFileLeakResult(item map[string]interface{}) bool {
	_, ok := normalizeFileLeakResultForSettlement(item)
	return ok
}

func normalizeFileLeakResultForSettlement(item map[string]interface{}) (map[string]interface{}, bool) {
	fullURL, origin, filePath, statusCode, ok := resolveFileLeakResultLocation(item)
	if !ok {
		return nil, false
	}
	if (fullURL == "" || extractHTTPPath(fullURL) == "/") && origin != "" && filePath != "" {
		fullURL = joinOriginAndPath(origin, filePath)
	}

	normalized := make(map[string]interface{}, len(item)+6)
	for key, value := range item {
		normalized[key] = value
	}
	normalized["type"] = "file_leak_result"
	normalized["url"] = origin
	normalized["full_url"] = fullURL
	normalized["display_path"] = firstNonEmptyString(fullURL, joinOriginAndPath(origin, filePath), filePath)
	normalized["file_path"] = filePath
	normalized["status_code"] = statusCode
	return normalized, true
}

func resolveFileLeakResultLocation(item map[string]interface{}) (string, string, string, int, bool) {
	fullURL := firstHTTPURLValue(item, "full_url", "value", "display_path", "url")
	origin := extractHTTPOrigin(fullURL)
	if origin == "" {
		origin = firstHTTPOriginValue(item, "target", "url", "full_url")
	}

	filePath := firstLeakPathValue(item, "file_path", "path")
	if filePath == "" && fullURL != "" {
		if pathFromURL := extractHTTPPath(fullURL); pathFromURL != "/" {
			filePath = pathFromURL
		}
	}
	if (filePath == "" || filePath == "/") && origin != "" {
		filePath = firstLeakPathValue(item, "value", "display_path")
	}

	statusCode := intValue(item["status_code"])
	if statusCode == 0 {
		statusCode = intValue(item["status"])
	}

	hasFullURL := fullURL != "" && extractHTTPPath(fullURL) != "" && extractHTTPPath(fullURL) != "/"
	hasOriginAndPath := origin != "" && filePath != "" && filePath != "/"
	hasPathOnlyEvidence := filePath != "" && filePath != "/" && (statusCode > 0 || stringValue(item["source"]) != "" || intValue(item["content_size"]) > 0)
	return fullURL, origin, filePath, statusCode, hasFullURL || hasOriginAndPath || hasPathOnlyEvidence
}

func firstHTTPURLValue(item map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		value := stringValue(item[key])
		if parsed, ok := parseHTTPURL(value); ok {
			return parsed.String()
		}
	}
	return ""
}

func firstHTTPOriginValue(item map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if origin := extractHTTPOrigin(stringValue(item[key])); origin != "" {
			return origin
		}
	}
	return ""
}

func firstLeakPathValue(item map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		value := stringValue(item[key])
		if isLikelyFileLeakPath(value) {
			return value
		}
	}
	return ""
}

func firstStringValue(item map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value := stringValue(item[key]); value != "" {
			return value
		}
	}
	return ""
}

func stringValue(value interface{}) string {
	if value == nil {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(text)
}

func intValue(value interface{}) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case uint:
		return int(typed)
	case uint64:
		return int(typed)
	case float64:
		return int(typed)
	case json.Number:
		parsed, _ := typed.Int64()
		return int(parsed)
	case string:
		parsed, _ := strconv.Atoi(strings.TrimSpace(typed))
		return parsed
	default:
		return 0
	}
}

func parseHTTPURL(value string) (*url.URL, bool) {
	text := strings.TrimSpace(value)
	if isFileLeakLogNoise(text) || !strings.HasPrefix(strings.ToLower(text), "http") {
		return nil, false
	}
	parsed, err := url.Parse(text)
	if err != nil || parsed == nil || parsed.Host == "" {
		return nil, false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, false
	}
	return parsed, true
}

func extractHTTPOrigin(value string) string {
	if parsed, ok := parseHTTPURL(value); ok {
		return parsed.Scheme + "://" + parsed.Host
	}
	return ""
}

func extractHTTPPath(value string) string {
	if parsed, ok := parseHTTPURL(value); ok {
		pathValue := parsed.EscapedPath()
		if pathValue == "" {
			pathValue = "/"
		}
		if parsed.RawQuery != "" {
			pathValue += "?" + parsed.RawQuery
		}
		return pathValue
	}
	return ""
}

func isLikelyFileLeakPath(value string) bool {
	text := strings.TrimSpace(value)
	if text == "" || isFileLeakLogNoise(text) || strings.HasPrefix(strings.ToLower(text), "http://") || strings.HasPrefix(strings.ToLower(text), "https://") {
		return false
	}
	if strings.ContainsAny(text, " \t\r\n") || text == "/" || text == "." || text == "./" {
		return false
	}
	if strings.HasPrefix(text, "/") {
		return len(text) > 1
	}
	if strings.HasPrefix(text, "./") {
		return len(text) > 2
	}
	if strings.HasPrefix(text, ".") {
		return len(text) > 1
	}
	if strings.Contains(text, "/") {
		return true
	}
	clean := strings.Split(strings.Split(text, "?")[0], "#")[0]
	dot := strings.LastIndex(clean, ".")
	return dot > 0 && len(clean)-dot >= 2 && len(clean)-dot <= 13
}

func isFileLeakLogNoise(value string) bool {
	text := strings.TrimSpace(value)
	if text == "" {
		return true
	}
	allDecorations := true
	for _, r := range text {
		if r != '=' && r != '═' && r != '-' {
			allDecorations = false
			break
		}
	}
	if allDecorations && len([]rune(text)) >= 3 {
		return true
	}
	logPrefixes := []string{"🔍", "📊", "🔧", "🧹", "🚫", "🎯", "✅", "⚠️", "❌"}
	for _, prefix := range logPrefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	logPhrases := []string{
		"智能文件泄露扫描工具",
		"批量扫描模式",
		"扫描模式:",
		"最大深度:",
		"并发数:",
		"线程数:",
		"单个请求超时",
		"过滤后缀",
		"过滤状态码",
		"扫描目标:",
		"扫描完成",
		"总结果=",
		"共扫描",
	}
	for _, phrase := range logPhrases {
		if strings.Contains(text, phrase) && !strings.HasPrefix(strings.ToLower(text), "http://") && !strings.HasPrefix(strings.ToLower(text), "https://") {
			return true
		}
	}
	return false
}

func joinOriginAndPath(origin, pathValue string) string {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	pathValue = strings.TrimSpace(pathValue)
	if origin == "" || pathValue == "" {
		return ""
	}
	if !strings.HasPrefix(pathValue, "/") {
		pathValue = "/" + pathValue
	}
	return origin + pathValue
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// PauseProject 暂停项目
func (h *ProjectHandler) PauseProject(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	fmt.Printf("暂停项目请求，ID: %d\n", projectID)

	// 检查数据库连接
	if h.DB == nil {
		fmt.Println("警告: 数据库连接为nil，返回模拟成功响应")
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "项目已暂停(模拟)",
		})
		return
	}

	// 更新数据库中的项目状态
	result := h.DB.Exec("UPDATE projects SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", "paused", projectID)
	if result.Error != nil {
		fmt.Printf("暂停项目失败: %v\n", result.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "暂停项目失败",
			"error":   result.Error.Error(),
		})
		return
	}

	// 检查是否有项目被更新
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在",
		})
		return
	}

	fmt.Printf("项目 %d 已成功暂停\n", projectID)
	c.JSON(http.StatusOK, gin.H{
		"success":    true,
		"message":    "项目已暂停",
		"project_id": uint(projectID),
	})
}

// ResumeProject 恢复项目
func (h *ProjectHandler) ResumeProject(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	fmt.Printf("恢复项目请求，ID: %d\n", projectID)

	// 检查数据库连接
	if h.DB == nil {
		fmt.Println("警告: 数据库连接为nil，返回模拟成功响应")
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "项目已恢复(模拟)",
		})
		return
	}

	// 更新数据库中的项目状态
	result := h.DB.Exec("UPDATE projects SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", "active", projectID)
	if result.Error != nil {
		fmt.Printf("恢复项目失败: %v\n", result.Error)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "恢复项目失败",
			"error":   result.Error.Error(),
		})
		return
	}

	// 检查是否有项目被更新
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "项目不存在",
		})
		return
	}

	fmt.Printf("项目 %d 已成功恢复\n", projectID)
	c.JSON(http.StatusOK, gin.H{
		"success":    true,
		"message":    "项目已恢复",
		"project_id": uint(projectID),
	})
}

// GetProjectProgress 获取项目进度
func (h *ProjectHandler) GetProjectProgress(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 模拟项目进度数据
	progress := gin.H{
		"project_id":      uint(projectID),
		"progress":        65, // 进度百分比
		"current_step":    "域名解析",
		"total_steps":     6,
		"completed_steps": 4,
		"status":          "active",
		"last_updated":    "2025-08-07 16:30:25",
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    progress,
	})
}

// GetProjectTasks 获取项目的所有任务
func (h *ProjectHandler) GetProjectTasks(c *gin.Context) {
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
	projectIDStr := c.Param("id")
	projectID, err := strconv.ParseUint(projectIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 查询项目的所有任务
	var tasks []map[string]interface{}
	query := `
		SELECT 
			id,
			name,
			type,
			status,
			progress,
			result,
			created_at,
			started_at,
			completed_at
		FROM tasks 
		WHERE project_id = ? 
		ORDER BY created_at DESC
	`

	rows, err := h.DB.Raw(query, projectID).Rows()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询任务失败",
			"error":   err.Error(),
		})
		return
	}
	defer rows.Close()

	for rows.Next() {
		var task map[string]interface{}
		var id, progress int
		var name, taskType, status, result string
		var createdAt, startedAt, completedAt sql.NullTime

		err := rows.Scan(&id, &name, &taskType, &status, &progress, &result, &createdAt, &startedAt, &completedAt)
		if err != nil {
			continue
		}

		task = map[string]interface{}{
			"id":       id,
			"name":     name,
			"type":     taskType,
			"status":   status,
			"progress": progress,
			"result":   result,
		}

		// 处理时间字段
		if createdAt.Valid {
			task["created_at"] = createdAt.Time.Format("2006-01-02 15:04:05")
		} else {
			task["created_at"] = ""
		}

		if startedAt.Valid {
			task["started_at"] = startedAt.Time.Format("2006-01-02 15:04:05")
		} else {
			task["started_at"] = ""
		}

		if completedAt.Valid {
			task["completed_at"] = completedAt.Time.Format("2006-01-02 15:04:05")
		} else {
			task["completed_at"] = ""
		}

		tasks = append(tasks, task)
	}

	if tasks == nil {
		tasks = []map[string]interface{}{}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    tasks,
	})
}

// ExportProjectData 导出项目数据
func (h *ProjectHandler) ExportProjectData(c *gin.Context) {
	projectID := c.Param("id")

	var req struct {
		DataType string                   `json:"data_type"`
		Data     []map[string]interface{} `json:"data"`
		Format   string                   `json:"format"` // xlsx 或 csv
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	log.Printf("📤 导出项目 %s 的 %s 数据，格式: %s", projectID, req.DataType, req.Format)

	if req.Format == "csv" {
		h.exportToCSV(c, req.DataType, req.Data)
	} else if req.Format == "xlsx" {
		h.exportToXLSX(c, req.DataType, req.Data)
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported format"})
	}
}

// exportToCSV 导出CSV
func (h *ProjectHandler) exportToCSV(c *gin.Context, dataType string, data []map[string]interface{}) {
	if len(data) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No data to export"})
		return
	}

	// 获取所有字段
	fields := make([]string, 0)
	for key := range data[0] {
		fields = append(fields, key)
	}

	// 构建CSV内容
	var csvContent strings.Builder

	// 写入表头
	csvContent.WriteString(strings.Join(fields, ",") + "\n")

	// 写入数据
	for _, row := range data {
		values := make([]string, 0)
		for _, field := range fields {
			value := row[field]
			valueStr := fmt.Sprintf("%v", value)
			// CSV转义
			if strings.Contains(valueStr, ",") || strings.Contains(valueStr, "\"") || strings.Contains(valueStr, "\n") {
				valueStr = "\"" + strings.ReplaceAll(valueStr, "\"", "\"\"") + "\""
			}
			values = append(values, valueStr)
		}
		csvContent.WriteString(strings.Join(values, ",") + "\n")
	}

	// 设置响应头
	filename := fmt.Sprintf("%s_%d.csv", dataType, time.Now().Unix())
	c.Header("Content-Type", "text/csv")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filename))

	c.String(http.StatusOK, csvContent.String())
}

// exportToXLSX 导出Excel
func (h *ProjectHandler) exportToXLSX(c *gin.Context, dataType string, data []map[string]interface{}) {
	// 简化版：返回CSV格式，前端可以另外处理
	// 如果需要真正的Excel，需要引入 excelize 等库
	h.exportToCSV(c, dataType, data)
}
