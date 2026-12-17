package api

import (
	"fmt"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/assets"
	taskmodel "yokantest2/internal/models/task"
)

func openProjectTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}

	if err := db.AutoMigrate(&assets.Project{}, &taskmodel.Task{}); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}

	return db
}

func TestListProjectsWithTaskStatsAggregatesTasks(t *testing.T) {
	db := openProjectTestDB(t)
	handler := NewProjectHandler(db)

	now := time.Now()
	projects := []assets.Project{
		{
			ID:          1,
			Name:        "alpha",
			Description: "first project",
			Status:      "pending",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          2,
			Name:        "beta",
			Description: "second project",
			Status:      "completed",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	if err := db.Create(&projects).Error; err != nil {
		t.Fatalf("seed projects: %v", err)
	}

	tasks := []taskmodel.Task{
		{ProjectID: 1, Name: "ig-1", Type: "info_gathering", Status: "completed", Progress: 20},
		{ProjectID: 1, Name: "ig-2", Type: "info_gathering", Status: "running", Progress: 60},
		{ProjectID: 1, Name: "other", Type: "port_scan", Status: "running", Progress: 90},
	}
	if err := db.Create(&tasks).Error; err != nil {
		t.Fatalf("seed tasks: %v", err)
	}

	rows, total, err := handler.listProjectsWithTaskStats(1, 20)
	if err != nil {
		t.Fatalf("listProjectsWithTaskStats returned error: %v", err)
	}
	if total != 2 {
		t.Fatalf("expected total 2, got %d", total)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}

	first := rows[0]
	if first.ID != 1 {
		t.Fatalf("expected first project ID 1, got %d", first.ID)
	}
	if first.InfoGatheringTaskCount != 2 {
		t.Fatalf("expected 2 info-gathering tasks, got %d", first.InfoGatheringTaskCount)
	}
	if first.RunningTaskCount != 2 {
		t.Fatalf("expected 2 running tasks, got %d", first.RunningTaskCount)
	}
	if !first.AvgProgress.Valid || int(first.AvgProgress.Float64) != 40 {
		t.Fatalf("expected avg progress 40, got %#v", first.AvgProgress)
	}
}

func TestShouldCollectSettlementDataPool(t *testing.T) {
	if shouldCollectSettlementDataPool(true) {
		t.Fatal("summary-only settlement refresh should skip data-pool collection")
	}
	if !shouldCollectSettlementDataPool(false) {
		t.Fatal("full settlement refresh should collect data-pool details")
	}
}
