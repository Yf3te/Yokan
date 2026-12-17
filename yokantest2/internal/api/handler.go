package api

import (
	"net/http"
	"yokantest2/internal/models"
	"yokantest2/internal/scheduler"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handler struct {
	S *scheduler.Scheduler
}

func NewHandler(s *scheduler.Scheduler) *Handler {
	return &Handler{S: s}
}

func (h *Handler) StartTask(c *gin.Context) {
	var req struct {
		Target string          `json:"target"`
		Type   models.TaskType `json:"type"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	task := &models.Task{
		ID:     uuid.New().String(),
		Target: req.Target,
		Type:   req.Type,
		Status: "pending",
	}
	go h.S.HandleTask(task)
	c.JSON(http.StatusOK, gin.H{"task_id": task.ID})
}

func (h *Handler) GetTask(c *gin.Context) {
	// 这里只做演示，实际应有任务存储
	c.JSON(http.StatusOK, gin.H{"msg": "请实现任务存储和查询"})
}
