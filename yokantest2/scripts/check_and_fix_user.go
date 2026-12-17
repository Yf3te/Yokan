//go:build ignore
// +build ignore

package main

import (
	"fmt"
	"log"
	"os"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type User struct {
	ID        uint   `gorm:"primarykey"`
	Username  string `gorm:"uniqueIndex"`
	Password  string
	Email     string
	CreatedAt string
	UpdatedAt string
}

func main() {
	// 数据库连接
	dsn := fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		getEnv("DB_HOST", "127.0.0.1"),
		getEnv("DB_PORT", "9487"),
		getEnv("DB_USER", "postgres"),
		getEnv("DB_PASSWORD", ""),
		getEnv("DB_NAME", "yokandb"),
	)
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Fatalf("连接数据库失败: %v", err)
	}

	fmt.Println("======================================")
	fmt.Println("检查并修复用户账户")
	fmt.Println("======================================")

	adminPassword := os.Getenv("ADMIN_DEFAULT_PASSWORD")
	if adminPassword == "" {
		log.Fatal("请通过环境变量 ADMIN_DEFAULT_PASSWORD 提供要校验/修复的管理员密码")
	}

	// 查询现有用户
	var user User
	result := db.Where("username = ?", "Yokadmin").First(&user)

	if result.Error == gorm.ErrRecordNotFound {
		fmt.Println("❌ 用户不存在，正在创建...")

		// 生成密码哈希
		hashedPassword, err := bcrypt.GenerateFromPassword([]byte(adminPassword), 12)
		if err != nil {
			log.Fatalf("生成密码哈希失败: %v", err)
		}

		// 创建新用户
		newUser := User{
			Username: "Yokadmin",
			Password: string(hashedPassword),
			Email:    "admin@yokan.local",
		}

		if err := db.Create(&newUser).Error; err != nil {
			log.Fatalf("创建用户失败: %v", err)
		}

		fmt.Println("✅ 用户创建成功！")
		fmt.Printf("ID: %d\n", newUser.ID)
		fmt.Printf("用户名: %s\n", newUser.Username)
		fmt.Printf("邮箱: %s\n", newUser.Email)
		fmt.Printf("密码哈希: %s\n", newUser.Password)

	} else if result.Error != nil {
		log.Fatalf("查询用户失败: %v", result.Error)
	} else {
		fmt.Println("✅ 用户已存在")
		fmt.Printf("ID: %d\n", user.ID)
		fmt.Printf("用户名: %s\n", user.Username)
		fmt.Printf("邮箱: %s\n", user.Email)
		fmt.Printf("当前密码哈希: %s\n", user.Password)

		// 测试密码
		err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(adminPassword))
		if err != nil {
			fmt.Println("\n❌ 密码验证失败！正在更新密码...")

			// 生成新的密码哈希
			hashedPassword, err := bcrypt.GenerateFromPassword([]byte(adminPassword), 12)
			if err != nil {
				log.Fatalf("生成密码哈希失败: %v", err)
			}

			// 更新密码
			if err := db.Model(&user).Update("password", string(hashedPassword)).Error; err != nil {
				log.Fatalf("更新密码失败: %v", err)
			}

			fmt.Println("✅ 密码更新成功！")
			fmt.Printf("新密码哈希: %s\n", string(hashedPassword))
		} else {
			fmt.Println("\n✅ 密码验证成功！")
		}
	}

	fmt.Println("\n======================================")
	fmt.Println("现在可以使用以下凭证登录:")
	fmt.Println("用户名: Yokadmin")
	fmt.Println("密码: <由 ADMIN_DEFAULT_PASSWORD 提供>")
	fmt.Println("======================================")
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
