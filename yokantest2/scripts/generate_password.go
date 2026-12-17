//go:build ignore
// +build ignore

package main

import (
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("使用方法: go run generate_password.go <密码>")
		fmt.Println("示例: go run generate_password.go change-me")
		os.Exit(1)
	}

	password := os.Args[1]

	// 使用bcrypt生成密码哈希 (cost=14)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	if err != nil {
		fmt.Printf("生成密码哈希失败: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("======================================")
	fmt.Printf("原始密码: %s\n", password)
	fmt.Printf("密码哈希: %s\n", string(hash))
	fmt.Println("======================================")
	fmt.Println("\nSQL插入语句:")
	fmt.Printf("INSERT INTO users (username, password, email) VALUES ('Yokadmin', '%s', 'admin@yokan.local');\n", string(hash))
}
