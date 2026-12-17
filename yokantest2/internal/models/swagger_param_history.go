package models

import "time"

// SwaggerParamHistory stores parameter name with multiple values extracted from responses
// for quick fill in repeater page. Each param_name can have up to 10 different values.
type SwaggerParamHistory struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	CollectionID uint      `json:"collection_id" gorm:"index"`
	EndpointID   uint      `json:"endpoint_id" gorm:"index"`
	ParamName    string    `json:"param_name" gorm:"index"`
	ParamValues  string    `json:"param_values" gorm:"type:text"` // JSON array of values, max 10
	ParamType    string    `json:"param_type"`                    // string, number, boolean, object, array
	Source       string    `json:"source"`                        // response_body, response_header
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
