package database

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// DBConfig 数据库连接配置
type DBConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	DBName   string
}

// DefaultDBConfig 返回默认数据库配置（可被环境变量覆盖）
func DefaultDBConfig() DBConfig {
	cfg := DBConfig{
		Host:     "127.0.0.1",
		Port:     "9487",
		User:     "postgres",
		Password: "",
		DBName:   "yokandb",
	}

	if v := os.Getenv("DB_HOST"); v != "" {
		cfg.Host = v
	}
	if v := os.Getenv("DB_PORT"); v != "" {
		cfg.Port = v
	}
	if v := os.Getenv("DB_USER"); v != "" {
		cfg.User = v
	}
	if v := os.Getenv("DB_PASSWORD"); v != "" {
		cfg.Password = v
	}
	if v := os.Getenv("DB_NAME"); v != "" {
		cfg.DBName = v
	}

	return cfg
}

// DSN 返回 PostgreSQL 连接字符串
func (c DBConfig) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		c.Host, c.Port, c.User, c.Password, c.DBName,
	)
}

func PrepareStatementsEnabled() bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv("DB_PREPARE_STMT")))
	return raw == "1" || raw == "true" || raw == "yes" || raw == "on"
}

// Connect 创建 GORM 数据库连接（共享逻辑，Server 和 Worker 都使用）
func Connect(cfg DBConfig) (*gorm.DB, error) {
	log.Printf("📡 连接数据库: host=%s port=%s user=%s dbname=%s", cfg.Host, cfg.Port, cfg.User, cfg.DBName)

	gormCfg := &gorm.Config{
		SkipDefaultTransaction:                   true,
		DisableForeignKeyConstraintWhenMigrating: true,
		PrepareStmt:                              PrepareStatementsEnabled(),
	}

	db, err := gorm.Open(postgres.Open(cfg.DSN()), gormCfg)
	if err != nil {
		return nil, fmt.Errorf("数据库连接失败: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("获取底层数据库连接失败: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(pingCtx); err != nil {
		return nil, fmt.Errorf("数据库健康检查失败: %w", err)
	}

	return db, nil
}
