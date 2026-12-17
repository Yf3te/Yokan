package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var jwtSecret = loadJWTSecret()

type cachedClaimsEntry struct {
	claims      Claims
	cachedUntil time.Time
}

var (
	tokenCacheMu sync.RWMutex
	tokenCache   = make(map[string]cachedClaimsEntry)
)

func loadJWTSecret() []byte {
	if secret := os.Getenv("JWT_SECRET"); secret != "" {
		return []byte(secret)
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err == nil {
		return []byte(hex.EncodeToString(buf))
	}

	return []byte(hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano))))
}

// Claims 自定义JWT声明结构
type Claims struct {
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	jwt.RegisteredClaims
}

// GenerateToken 生成JWT token
func GenerateToken(userID uint, username string) (string, error) {
	// 设置token有效期为24小时
	expirationTime := time.Now().Add(24 * time.Hour)

	// 创建JWT声明
	claims := Claims{
		UserID:   userID,
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "yokan-security",
			Subject:   "user-token",
		},
	}

	// 创建token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// 签名并获取完整的签名字符串token
	return token.SignedString(jwtSecret)
}

// GenerateInternalServiceToken 生成内部服务专用的JWT token（长期有效）
func GenerateInternalServiceToken() (string, error) {
	// 设置token有效期为10年（内部服务令牌长期有效）
	expirationTime := time.Now().Add(87600 * time.Hour) // 10年

	// 创建JWT声明
	claims := Claims{
		UserID:   0, // 系统用户ID
		Username: "internal-service",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "yokan-security",
			Subject:   "internal-service-token",
		},
	}

	// 创建token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// 签名并获取完整的签名字符串token
	return token.SignedString(jwtSecret)
}

// ParseToken 解析JWT token
func ParseToken(tokenString string) (*Claims, error) {
	now := time.Now()

	tokenCacheMu.RLock()
	if entry, exists := tokenCache[tokenString]; exists && now.Before(entry.cachedUntil) {
		claimsCopy := entry.claims
		tokenCacheMu.RUnlock()
		return &claimsCopy, nil
	}
	tokenCacheMu.RUnlock()

	// 解析token
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		return jwtSecret, nil
	})

	if err != nil {
		return nil, err
	}

	// 验证token
	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		cachedUntil := now.Add(30 * time.Second)
		if claims.ExpiresAt != nil && claims.ExpiresAt.Time.Before(cachedUntil) {
			cachedUntil = claims.ExpiresAt.Time
		}

		tokenCacheMu.Lock()
		if len(tokenCache) > 2048 {
			for tokenKey, entry := range tokenCache {
				if now.After(entry.cachedUntil) {
					delete(tokenCache, tokenKey)
				}
			}
		}
		tokenCache[tokenString] = cachedClaimsEntry{claims: *claims, cachedUntil: cachedUntil}
		tokenCacheMu.Unlock()

		return claims, nil
	}

	return nil, errors.New("无效的令牌")
}
