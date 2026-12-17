package models

import "time"

// SubdomainQueryResult 子域名查询结果（PG 持久化，用于分页查询）
type SubdomainQueryResult struct {
	ID         uint64    `gorm:"primaryKey" json:"id"`
	TaskID     string    `gorm:"size:36;not null;index:idx_subquery_task_id,priority:1;index:idx_subquery_task_domain_id,priority:1;index:idx_subquery_task_subdomain,priority:1;uniqueIndex:uniq_subquery_task_domain_value,priority:1" json:"task_id"`
	RootDomain string    `gorm:"size:255;not null;index:idx_subquery_task_domain_id,priority:2;uniqueIndex:uniq_subquery_task_domain_value,priority:2" json:"root_domain"`
	Subdomain  string    `gorm:"size:255;not null;index:idx_subquery_task_subdomain,priority:2;uniqueIndex:uniq_subquery_task_domain_value,priority:3" json:"subdomain"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (SubdomainQueryResult) TableName() string {
	return "subdomain_query_results"
}
