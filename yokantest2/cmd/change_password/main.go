package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"

	"golang.org/x/term"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"yokantest2/internal/auth"
	"yokantest2/internal/database"
)

// isStrongPassword 检查密码强度
func isStrongPassword(password string) (bool, string) {
	if len(password) < 8 {
		return false, "密码长度至少8位"
	}

	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, c := range password {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case strings.ContainsRune("!@#$%^&*()_+-=[]{}|;':\",./<>?`~", c):
			hasSpecial = true
		}
	}

	count := 0
	if hasUpper {
		count++
	}
	if hasLower {
		count++
	}
	if hasDigit {
		count++
	}
	if hasSpecial {
		count++
	}

	if count < 3 {
		return false, "密码需包含大写字母、小写字母、数字、特殊字符中的至少3种"
	}

	return true, ""
}

// initDatabase 初始化数据库连接
func initDatabase() (*gorm.DB, error) {
	dsn := database.DefaultDBConfig().DSN()

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("数据库连接失败: %v", err)
	}

	return db, nil
}

func main() {
	log.SetFlags(log.LstdFlags)

	fmt.Println("")
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║           🔐 Yokan 用户密码修改工具                        ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println("")

	// 连接数据库
	fmt.Println("正在连接数据库...")
	db, err := initDatabase()
	if err != nil {
		log.Fatalf("❌ %v", err)
	}
	fmt.Println("✅ 数据库连接成功")
	fmt.Println("")

	reader := bufio.NewReader(os.Stdin)

	// 列出所有用户
	var users []auth.User
	if err := db.Find(&users).Error; err != nil {
		log.Fatalf("❌ 查询用户列表失败: %v", err)
	}

	if len(users) == 0 {
		fmt.Println("❌ 数据库中没有用户")
		os.Exit(1)
	}

	fmt.Println("📋 当前系统用户列表：")
	fmt.Println("────────────────────────────────────────────────────────────")
	for i, user := range users {
		fmt.Printf("%d. 用户名: %s\n", i+1, user.Username)
	}
	fmt.Println("────────────────────────────────────────────────────────────")
	fmt.Println("")

	// 选择用户
	var selectedUser *auth.User
	for {
		fmt.Print("请输入要修改密码的用户名（或输入序号）: ")
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)

		// 尝试按序号查找
		var index int
		if _, err := fmt.Sscanf(input, "%d", &index); err == nil {
			if index > 0 && index <= len(users) {
				selectedUser = &users[index-1]
				break
			}
		}

		// 按用户名查找
		for i := range users {
			if users[i].Username == input {
				selectedUser = &users[i]
				break
			}
		}

		if selectedUser != nil {
			break
		}

		fmt.Println("❌ 用户不存在，请重新输入")
	}

	fmt.Printf("\n✅ 已选择用户: %s\n", selectedUser.Username)
	fmt.Println("")

	// 输入新密码
	fmt.Println("📋 密码要求：")
	fmt.Println("   • 长度至少8位")
	fmt.Println("   • 包含大写字母、小写字母、数字、特殊字符中的至少3种")
	fmt.Println("")

	var newPassword string
	for {
		fmt.Print("请输入新密码: ")
		if pwBytes, err := term.ReadPassword(int(syscall.Stdin)); err == nil {
			newPassword = string(pwBytes)
			fmt.Println()
		} else {
			input, _ := reader.ReadString('\n')
			newPassword = strings.TrimSpace(input)
		}

		if ok, msg := isStrongPassword(newPassword); ok {
			break
		} else {
			fmt.Printf("❌ %s，请重新输入\n", msg)
		}
	}

	// 确认密码
	for {
		fmt.Print("请再次输入密码确认: ")
		var confirmPassword string
		if pwBytes, err := term.ReadPassword(int(syscall.Stdin)); err == nil {
			confirmPassword = string(pwBytes)
			fmt.Println()
		} else {
			input, _ := reader.ReadString('\n')
			confirmPassword = strings.TrimSpace(input)
		}

		if confirmPassword == newPassword {
			break
		}

		fmt.Println("❌ 两次输入的密码不一致，请重新输入")
	}

	// 更新密码
	fmt.Println("")
	fmt.Println("正在更新密码...")

	// 使用 bcrypt 加密密码
	hashed, err := auth.HashPassword(newPassword)
	if err != nil {
		log.Fatalf("❌ 密码加密失败: %v", err)
	}
	selectedUser.Password = hashed

	// 保存到数据库
	if err := db.Save(selectedUser).Error; err != nil {
		log.Fatalf("❌ 保存密码失败: %v", err)
	}

	fmt.Println("")
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║           ✅ 密码修改成功！                                ║")
	fmt.Println("╠════════════════════════════════════════════════════════════╣")
	fmt.Printf("║   用户名: %-48s ║\n", selectedUser.Username)
	fmt.Println("╠════════════════════════════════════════════════════════════╣")
	fmt.Println("║   请使用新密码登录系统                                     ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println("")
}
