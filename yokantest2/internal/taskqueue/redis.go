package taskqueue

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/hibiken/asynq"
)

// RedisConfig Redis 连接配置
type RedisConfig struct {
	Addr     string `json:"addr"`
	Password string `json:"password"`
	DB       int    `json:"db"`
}

// GetRedisOpt 从配置文件和环境变量获取 Redis 连接选项
func GetRedisOpt() asynq.RedisClientOpt {
	cfg := RedisConfig{
		Addr:     "127.0.0.1:10090",
		Password: "",
		DB:       0,
	}

	// 从 global-config.json 读取
	if data, err := os.ReadFile("data/global-config.json"); err == nil {
		var config map[string]interface{}
		if err := json.Unmarshal(data, &config); err == nil {
			if redisCfg, ok := config["redis"].(map[string]interface{}); ok {
				if addr, ok := redisCfg["addr"].(string); ok && addr != "" {
					cfg.Addr = addr
				}
				if pw, ok := redisCfg["password"].(string); ok {
					cfg.Password = pw
				}
				if db, ok := redisCfg["db"].(float64); ok {
					cfg.DB = int(db)
				}
			}
		}
	}

	// 环境变量覆盖
	if addr := os.Getenv("REDIS_ADDR"); addr != "" {
		cfg.Addr = addr
	}
	if pw := os.Getenv("REDIS_PASSWORD"); pw != "" {
		cfg.Password = pw
	}
	if dbStr := os.Getenv("REDIS_DB"); dbStr != "" {
		if db, err := strconv.Atoi(dbStr); err == nil {
			cfg.DB = db
		}
	}

	fmt.Printf("📡 Redis 配置: addr=%s db=%d\n", cfg.Addr, cfg.DB)

	return asynq.RedisClientOpt{
		Addr:     cfg.Addr,
		Password: cfg.Password,
		DB:       cfg.DB,
	}
}
