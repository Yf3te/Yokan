package models

import "time"

// Tool 工具模型
type Tool struct {
	ID                uint   `json:"id" gorm:"primaryKey;autoIncrement"`
	Name              string `json:"name" gorm:"type:varchar(255);not null"`                   // 工具名称（暂时移除uniqueIndex）
	Module            string `json:"module" gorm:"type:varchar(100);not null;index"`           // 工具模块
	Description       string `json:"description" gorm:"type:text"`                             // 工具描述
	Command           string `json:"command" gorm:"type:text;not null"`                        // 执行命令模板
	Path              string `json:"path" gorm:"type:varchar(500)"`                            // 工具路径
	Parameters        string `json:"parameters" gorm:"type:text"`                              // 参数模板JSON
	ExecutionType     string `json:"execution_type" gorm:"type:varchar(50);default:'generic'"` // 执行类型
	Enabled           bool   `json:"enabled" gorm:"default:true;index"`                        // 是否启用
	AcceptedDataTypes string `json:"accepted_data_types" gorm:"type:text"`                     // 接受的数据类型(JSON数组)
	OutputDataTypes   string `json:"output_data_types" gorm:"type:text"`                       // 输出数据类型(JSON数组，支持多个)

	// 性能配置
	Threads     int `json:"threads" gorm:"default:1"`     // 线程数
	Concurrency int `json:"concurrency" gorm:"default:3"` // 并发数
	Timeout     int `json:"timeout" gorm:"default:60"`    // 超时时间(秒)

	// 外部工具配置
	ToolFileType   string `json:"tool_file_type" gorm:"type:varchar(50);default:'exe'"` // 工具文件类型: exe/python/python3/java/java8/node/binary
	ToolFileName   string `json:"tool_file_name" gorm:"type:varchar(255)"`              // 工具文件名称
	ToolArgs       string `json:"tool_args" gorm:"type:text"`                           // 工具参数（支持占位符）
	OutputType     string `json:"output_type" gorm:"type:varchar(50);default:'stdout'"` // 输出处理方式: stdout/file
	OutputFilePath string `json:"output_file_path" gorm:"type:varchar(500)"`            // 输出文件路径（相对于工具目录）
	FileFormat     string `json:"file_format" gorm:"type:varchar(50)"`                  // 文件格式: csv/xlsx/json/txt
	ExtractColumn  string `json:"extract_column" gorm:"type:varchar(100)"`              // 提取列名或索引
	ExtractRegex   string `json:"extract_regex" gorm:"type:text"`                       // 提取正则表达式

	CreatedAt time.Time  `json:"created_at" gorm:"autoCreateTime"`  // 创建时间
	UpdatedAt time.Time  `json:"updated_at" gorm:"autoUpdateTime"`  // 更新时间
	DeletedAt *time.Time `json:"deleted_at,omitempty" gorm:"index"` // 软删除
}

// TableName 指定表名
func (Tool) TableName() string {
	return "tools"
}
