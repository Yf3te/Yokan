package main

import (
	"fmt"
	"strings"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	taskmodel "yokantest2/internal/models/task"
)

func openPerformanceIndexTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}

	if err := db.AutoMigrate(&taskmodel.Task{}, &models.AttackExecution{}, &models.Asset{}); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}

	return db
}

func TestPerformanceIndexStatements(t *testing.T) {
	statements := performanceIndexStatements()
	joined := strings.Join(statements, "\n")

	expectedNames := []string{
		"idx_tasks_project_type_created_at",
		"idx_tasks_project_status_created_at",
		"idx_attack_executions_project_status_created_at",
		"idx_attack_executions_project_source_created_at",
		"idx_assets_type_priority_created_at",
		"idx_assets_group_priority_created_at",
		"idx_assets_test_status_priority_created_at",
	}

	for _, name := range expectedNames {
		if !strings.Contains(joined, name) {
			t.Fatalf("expected performance index statements to include %s", name)
		}
	}
}

func TestApplyPerformanceIndexes(t *testing.T) {
	db := openPerformanceIndexTestDB(t)

	if err := applyPerformanceIndexes(db); err != nil {
		t.Fatalf("applyPerformanceIndexes returned error: %v", err)
	}

	expectedNames := []string{
		"idx_tasks_project_type_created_at",
		"idx_tasks_project_status_created_at",
		"idx_attack_executions_project_status_created_at",
		"idx_attack_executions_project_source_created_at",
		"idx_assets_type_priority_created_at",
		"idx_assets_group_priority_created_at",
		"idx_assets_test_status_priority_created_at",
	}

	for _, name := range expectedNames {
		var count int64
		if err := db.Raw("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?", name).Scan(&count).Error; err != nil {
			t.Fatalf("query sqlite_master for %s: %v", name, err)
		}
		if count != 1 {
			t.Fatalf("expected index %s to exist once, got count %d", name, count)
		}
	}
}
