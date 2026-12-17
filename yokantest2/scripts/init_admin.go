//go:build ignore
// +build ignore

package main

import (
	"bufio"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"syscall"

	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

const (
	defaultUsername = "Yokadmin"
	defaultEmail    = "admin@yokan.local"
)

func main() {
	// 从环境变量读取数据库配置，或使用默认值
	dbHost := getEnv("DB_HOST", "127.0.0.1")
	dbPort := getEnv("DB_PORT", "9487")
	dbUser := getEnv("DB_USER", "postgres")
	dbPassword := getEnv("DB_PASSWORD", "")
	dbName := getEnv("DB_NAME", "yokandb")

	// 构建PostgreSQL连接字符串
	connStr := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		dbHost, dbPort, dbUser, dbPassword, dbName)

	// 连接数据库
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		fmt.Printf("❌ 数据库连接失败: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	// 测试连接
	if err := db.Ping(); err != nil {
		fmt.Printf("❌ 数据库连接测试失败: %v\n", err)
		os.Exit(1)
	}

	// 创建users表（如果不存在）
	createTableSQL := `
	CREATE TABLE IF NOT EXISTS users (
		id SERIAL PRIMARY KEY,
		username VARCHAR(255) UNIQUE NOT NULL,
		password VARCHAR(255) NOT NULL,
		email VARCHAR(255) UNIQUE NOT NULL,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);`

	if _, err := db.Exec(createTableSQL); err != nil {
		fmt.Printf("❌ 创建表失败: %v\n", err)
		os.Exit(1)
	}

	// 检查管理员是否已存在
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM users WHERE username = $1", defaultUsername).Scan(&count)
	if err != nil {
		fmt.Printf("❌ 查询失败: %v\n", err)
		os.Exit(1)
	}

	if count > 0 {
		fmt.Printf("✓ 管理员账户已存在: %s\n", defaultUsername)
		return
	}

	// 首次启动，需要设置密码
	fmt.Println("========================================")
	fmt.Println("  首次启动 - 设置管理员密码")
	fmt.Println("========================================")
	fmt.Printf("\n默认用户名: %s\n\n", defaultUsername)

	var password string
	for {
		// 读取密码
		password = readPassword()
		if password == "" {
			fmt.Println("❌ 密码不能为空，请重新输入\n")
			continue
		}

		// 确认密码
		fmt.Print("确认密码: ")
		confirmPassword := readPasswordSilent()
		fmt.Println()

		if password != confirmPassword {
			fmt.Println("❌ 两次密码不一致，请重新输入\n")
			continue
		}

		// 密码验证通过，跳出循环
		break
	}

	// 使用bcrypt哈希密码（与后端auth包一致）
	hashedPassword, err := hashPassword(password)
	if err != nil {
		fmt.Printf("❌ 密码哈希失败: %v\n", err)
		os.Exit(1)
	}

	// 插入管理员账户
	_, err = db.Exec(
		"INSERT INTO users (username, password, email) VALUES ($1, $2, $3)",
		defaultUsername,
		hashedPassword,
		defaultEmail,
	)
	if err != nil {
		fmt.Printf("❌ 创建管理员账户失败: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n========================================")
	fmt.Printf("✓ 管理员账户创建成功\n")
	fmt.Printf("  用户名: %s\n", defaultUsername)
	fmt.Println("========================================\n")
}

// getEnv 获取环境变量，如果不存在则返回默认值
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// readPassword 读取密码（带提示）
func readPassword() string {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("请设置密码: ")
	password, _ := reader.ReadString('\n')
	return strings.TrimSpace(password)
}

// readPasswordSilent 静默读取密码（不显示输入）
func readPasswordSilent() string {
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(bytePassword))
}

// hashPassword 使用bcrypt哈希密码（与后端auth包一致，cost=14）
func hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	return string(bytes), err
}
