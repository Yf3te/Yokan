package models

import "time"

// SwaggerCollection stores a swagger/openapi source that was imported.
type SwaggerCollection struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	ProjectID      *uint     `json:"project_id" gorm:"index"`
	Title          string    `json:"title"`
	SourceURL      string    `json:"source_url"`
	BaseURL        string    `json:"base_url"`
	Version        string    `json:"version"`
	TotalEndpoints int       `json:"total_endpoints"`
	CreatedBy      uint      `json:"created_by" gorm:"index"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SwaggerEndpoint stores a single API endpoint extracted from swagger.
type SwaggerEndpoint struct {
	ID                  uint      `json:"id" gorm:"primaryKey"`
	CollectionID        uint      `json:"collection_id" gorm:"index"`
	ProjectID           *uint     `json:"project_id" gorm:"index"`
	Path                string    `json:"path"`
	Method              string    `json:"method"`
	Summary             string    `json:"summary"`
	Parameters          string    `json:"parameters" gorm:"type:text"`
	Tested              bool      `json:"tested" gorm:"index"`
	Remark              string    `json:"remark" gorm:"type:text"`
	LastStatus          int       `json:"last_status"`
	LastLatencyMs       int64     `json:"last_latency_ms"`
	LastResponseLength  int       `json:"last_response_length"`
	LastResponsePreview string    `json:"last_response_preview" gorm:"type:text"`
	LastRequestPayload  string    `json:"last_request_payload" gorm:"type:text"`
	LeakInfo            string    `json:"leak_info" gorm:"type:text"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}
