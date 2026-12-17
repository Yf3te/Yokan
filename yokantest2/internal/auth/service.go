package auth

import (
	"errors"

	"gorm.io/gorm"
)

var ErrDBUnavailable = errors.New("数据库未初始化，请检查后端与数据库连接状态")

// Service 认证服务
type Service struct {
	db *gorm.DB
}

// NewService 创建新的认证服务
func NewService(db *gorm.DB) *Service {
	return &Service{db: db}
}

// ensureDB 确保数据库连接已初始化
func (s *Service) ensureDB() error {
	if s == nil || s.db == nil {
		return ErrDBUnavailable
	}
	return nil
}

// RegisterUser 注册新用户
func (s *Service) RegisterUser(register UserRegister) error {
	if err := s.ensureDB(); err != nil {
		return err
	}

	// 检查用户名是否已存在
	var existingUser User
	if err := s.db.Where("username = ?", register.Username).First(&existingUser).Error; err == nil {
		return errors.New("用户名已存在")
	} else if err != gorm.ErrRecordNotFound {
		return err
	}

	// 检查邮箱是否已存在
	if err := s.db.Where("email = ?", register.Email).First(&existingUser).Error; err == nil {
		return errors.New("邮箱已被注册")
	} else if err != gorm.ErrRecordNotFound {
		return err
	}

	// 哈希密码
	hashedPassword, err := HashPassword(register.Password)
	if err != nil {
		return err
	}

	// 创建新用户
	user := User{
		Username: register.Username,
		Password: hashedPassword,
		Email:    register.Email,
	}

	return s.db.Create(&user).Error
}

// Login 用户登录
func (s *Service) Login(login UserLogin) (string, User, error) {
	if err := s.ensureDB(); err != nil {
		return "", User{}, err
	}

	var user User

	// 查找用户
	if err := s.db.Where("username = ?", login.Username).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", User{}, errors.New("用户不存在")
		}
		return "", User{}, err
	}

	// 验证密码
	if !CheckPasswordHash(login.Password, user.Password) {
		return "", User{}, errors.New("密码错误")
	}

	// 生成JWT token
	token, err := GenerateToken(user.ID, user.Username)
	if err != nil {
		return "", User{}, err
	}

	return token, user, nil
}

// GetUserByID 通过ID获取用户
func (s *Service) GetUserByID(id uint) (User, error) {
	if err := s.ensureDB(); err != nil {
		return User{}, err
	}

	var user User
	if err := s.db.First(&user, id).Error; err != nil {
		return User{}, err
	}
	return user, nil
}
