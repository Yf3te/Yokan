package main

import (
	"fmt"
	"log"
	"os"

	"yokantest2/internal/auth"
	"yokantest2/internal/database"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func main() {
	cfg := database.DefaultDBConfig()
	dsn := cfg.DSN()

	// 连接数据库
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Fatalf("数据库连接失败: %v", err)
	}

	log.Printf("✅ 成功连接到数据库: %s@%s:%s/%s", cfg.User, cfg.Host, cfg.Port, cfg.DBName)

	// 自动迁移用户表
	if err := database.AutoMigrate(db, &auth.User{}); err != nil {
		log.Fatalf("用户表迁移失败: %v", err)
	}

	// 创建认证服务
	authService := auth.NewService(db)

	// 检查是否已存在admin用户
	var existingUser auth.User
	if err := db.Where("username = ?", "admin").First(&existingUser).Error; err == nil {
		fmt.Println("✅ 默认用户已存在:")
		fmt.Printf("   用户名: %s\n", existingUser.Username)
		fmt.Printf("   邮箱: %s\n", existingUser.Email)
		fmt.Printf("   创建时间: %s\n", existingUser.CreatedAt.Format("2006-01-02 15:04:05"))
		return
	}

	initPassword := os.Getenv("INIT_USER_PASSWORD")
	if initPassword == "" {
		log.Fatal("请通过环境变量 INIT_USER_PASSWORD 提供初始化密码")
	}

	// 创建默认管理员用户
	defaultUser := auth.UserRegister{
		Username: "admin",
		Password: initPassword,
		Email:    "admin@yokan.local",
	}

	if err := authService.RegisterUser(defaultUser); err != nil {
		log.Fatalf("创建默认用户失败: %v", err)
	}

	fmt.Println("✅ 默认用户创建成功!")
	fmt.Println("==================================================")
	fmt.Println("登录信息:")
	fmt.Printf("  用户名: %s\n", defaultUser.Username)
	fmt.Printf("  密码: %s\n", defaultUser.Password)
	fmt.Printf("  邮箱: %s\n", defaultUser.Email)
	fmt.Println("==================================================")
	fmt.Println("\n请使用以上信息登录系统")
	fmt.Println("登录地址: http://localhost:3159/login")
}
