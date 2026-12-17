package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// 密钥种子（与前端保持一致）
const secretKey = "CHANGE_ME_SIGNING_KEY"

// NonceStore 随机数存储
type NonceStore struct {
	nonces map[string]time.Time
	mu     sync.RWMutex
}

var nonceStore = &NonceStore{
	nonces: make(map[string]time.Time),
}

// GenerateNonce 生成随机数
func GenerateNonce() (string, int64) {
	timestamp := time.Now().Unix()
	nonce := fmt.Sprintf("%d_%s", timestamp, generateRandomString(32))

	// 存储nonce，5分钟后过期
	nonceStore.mu.Lock()
	nonceStore.nonces[nonce] = time.Now().Add(5 * time.Minute)
	nonceStore.mu.Unlock()

	// 清理过期的nonce
	go cleanExpiredNonces()

	return nonce, timestamp
}

// ValidateNonce 验证随机数
func ValidateNonce(nonce string) bool {
	nonceStore.mu.Lock()
	defer nonceStore.mu.Unlock()

	expireTime, exists := nonceStore.nonces[nonce]
	if !exists {
		return false
	}

	// 检查是否过期
	if time.Now().After(expireTime) {
		delete(nonceStore.nonces, nonce)
		return false
	}

	// 使用后删除（防止重放攻击）
	delete(nonceStore.nonces, nonce)
	return true
}

// cleanExpiredNonces 清理过期的nonce
func cleanExpiredNonces() {
	nonceStore.mu.Lock()
	defer nonceStore.mu.Unlock()

	now := time.Now()
	for nonce, expireTime := range nonceStore.nonces {
		if now.After(expireTime) {
			delete(nonceStore.nonces, nonce)
		}
	}
}

// GenerateSignature 生成签名
// 签名算法：SHA256(username + password + nonce + timestamp + secretKey)
func GenerateSignature(username, password, nonce string, timestamp int64) string {
	data := fmt.Sprintf("%s%s%s%d%s", username, password, nonce, timestamp, secretKey)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// ValidateSignature 验证签名
func ValidateSignature(username, password, nonce, signature string, timestamp int64) error {
	// 1. 验证时间戳（5分钟内有效）
	now := time.Now().Unix()
	if now-timestamp > 300 || timestamp-now > 60 {
		return errors.New("时间戳无效或已过期")
	}

	// 2. 验证nonce
	if !ValidateNonce(nonce) {
		return errors.New("随机数无效或已使用")
	}

	// 3. 生成期望的签名
	expectedSignature := GenerateSignature(username, password, nonce, timestamp)

	// 4. 比较签名
	if signature != expectedSignature {
		return errors.New("签名验证失败")
	}

	return nil
}

// GenerateRequestSignature 生成API请求签名
// 签名算法：SHA256(token + timestamp + path + secretKey)
func GenerateRequestSignature(token string, timestamp int64, path string) string {
	data := fmt.Sprintf("%s%d%s%s", token, timestamp, path, secretKey)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// ValidateRequestSignature 验证API请求签名
func ValidateRequestSignature(token string, timestamp int64, path, signature string) error {
	// 1. 验证时间戳（1分钟内有效）
	now := time.Now().Unix()
	if now-timestamp > 60 || timestamp-now > 60 {
		return errors.New("请求时间戳无效")
	}

	// 2. 生成期望的签名
	expectedSignature := GenerateRequestSignature(token, timestamp, path)

	// 3. 比较签名
	if signature != expectedSignature {
		return errors.New("请求签名验证失败")
	}

	return nil
}

// generateRandomString 生成随机字符串
func generateRandomString(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = charset[time.Now().UnixNano()%int64(len(charset))]
	}
	return string(b)
}
