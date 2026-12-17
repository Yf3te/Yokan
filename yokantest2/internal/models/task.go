package models

type TaskType string

const (
	TaskTypeSubdomain   TaskType = "subdomain"
	TaskTypePortScan    TaskType = "port_scan"
	TaskTypeAliveCheck  TaskType = "alive_check"
	TaskTypeFingerprint TaskType = "fingerprint"
	TaskTypeHostCollide TaskType = "host_collision"
	TaskTypeVulnScan    TaskType = "vuln_scan"
)

type Task struct {
	ID     string   `json:"id"`
	Target string   `json:"target"`
	Type   TaskType `json:"type"`
	Status string   `json:"status"`
	Result string   `json:"result"`
}
