package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// 1. 数据库模型定义
type User struct {
	ID        uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Username  string    `gorm:"size:50;not null;uniqueIndex" json:"username"`
	Password  string    `gorm:"size:255;not null" json:"-"`
	Email     string    `gorm:"size:100;not null;uniqueIndex" json:"email"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Posts     []Post    `json:"-" gorm:"foreignKey:UserID"`
	Comments  []Comment `json:"-" gorm:"foreignKey:UserID"`
}

type Post struct {
	ID        uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Title     string    `gorm:"size:200;not null" json:"title"`
	Content   string    `gorm:"type:text;not null" json:"content"`
	UserID    uint      `gorm:"not null" json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	User      User      `json:"user" gorm:"foreignKey:UserID"`
	Comments  []Comment `json:"comments" gorm:"foreignKey:PostID"`
}

type Comment struct {
	ID        uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Content   string    `gorm:"type:text;not null" json:"content"`
	UserID    uint      `gorm:"not null" json:"user_id"`
	PostID    uint      `gorm:"not null" json:"post_id"`
	CreatedAt time.Time `json:"created_at"`
	User      User      `json:"user" gorm:"foreignKey:UserID"`
	Post      Post      `json:"-" gorm:"foreignKey:PostID"`
}

// JWT 声明
type Claims struct {
	UserID uint `json:"user_id"`
	jwt.RegisteredClaims
}

// 应用配置
type Config struct {
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	JWTSecret  string
}

// 全局变量
var (
	db     *gorm.DB
	config Config
)

func main() {
	// 初始化配置
	loadConfig()

	// 初始化数据库
	initDB()

	// 创建路由
	router := gin.Default()

	// 中间件
	router.Use(loggerMiddleware())
	router.Use(errorHandlerMiddleware())

	// 公共路由
	public := router.Group("/api")
	{
		public.POST("/register", registerHandler)
		public.POST("/login", loginHandler)
		public.GET("/posts", getAllPostsHandler)
		public.GET("/posts/:id", getPostHandler)
		public.GET("/posts/:id/comments", getPostCommentsHandler)
	}

	// 需要认证的路由
	private := router.Group("/api")
	private.Use(authMiddleware())
	{
		// 文章管理
		private.POST("/posts", createPostHandler)
		private.PUT("/posts/:id", updatePostHandler)
		private.DELETE("/posts/:id", deletePostHandler)

		// 评论管理
		private.POST("/comments", createCommentHandler)
	}

	// 启动服务器
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("🚀 服务器启动，监听端口 %s", port)
	if err := router.Run(":" + port); err != nil {
		log.Fatalf("无法启动服务器: %v", err)
	}
}

// 加载配置
func loadConfig() {
	config = Config{
		DBHost:     getEnv("DB_HOST", "localhost"),
		DBPort:     getEnv("DB_PORT", "3306"),
		DBUser:     getEnv("DB_USER", "root"),
		DBPassword: getEnv("DB_PASSWORD", "password"),
		DBName:     getEnv("DB_NAME", "blog_db"),
		JWTSecret:  getEnv("JWT_SECRET", "my-secret-key"),
	}
}

func getEnv(key, defaultValue string) string {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	return value
}

// 初始化数据库
func initDB() {
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?charset=utf8mb4&parseTime=True&loc=Local",
		config.DBUser, config.DBPassword, config.DBHost, config.DBPort, config.DBName)

	gormLogger := logger.New(
		log.New(os.Stdout, "\r\n", log.LstdFlags),
		logger.Config{
			SlowThreshold: time.Second,
			LogLevel:      logger.Info,
			Colorful:      true,
		},
	)

	var err error
	db, err = gorm.Open(mysql.Open(dsn), &gorm.Config{
		Logger: gormLogger,
	})
	if err != nil {
		log.Fatalf("数据库连接失败: %v", err)
	}

	// 自动迁移
	if err := db.AutoMigrate(&User{}, &Post{}, &Comment{}); err != nil {
		log.Fatalf("数据库迁移失败: %v", err)
	}

	log.Println("✅ 数据库连接成功并完成迁移")
}

// 中间件：认证检查
func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenString := c.GetHeader("Authorization")
		if tokenString == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "未提供认证令牌"})
			return
		}

		// 移除 "Bearer " 前缀
		if len(tokenString) > 7 && tokenString[:7] == "Bearer " {
			tokenString = tokenString[7:]
		}

		claims := &Claims{}
		token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
			return []byte(config.JWTSecret), nil
		})

		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "无效的认证令牌"})
			return
		}

		// 将用户ID添加到上下文
		c.Set("userID", claims.UserID)
		c.Next()
	}
}

// 中间件：错误处理
func errorHandlerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()

		// 检查是否有错误
		if len(c.Errors) > 0 {
			err := c.Errors.Last()
			log.Printf("请求错误: %v", err.Err)

			// 根据错误类型返回不同的状态码
			status := http.StatusInternalServerError
			switch err.Err {
			case gorm.ErrRecordNotFound:
				status = http.StatusNotFound
			case bcrypt.ErrMismatchedHashAndPassword:
				status = http.StatusUnauthorized
			}

			c.JSON(status, gin.H{"error": err.Error()})
		}
	}
}

// 中间件：日志记录
func loggerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		duration := time.Since(start)

		log.Printf("%s %s %d %s",
			c.Request.Method,
			c.Request.URL.Path,
			c.Writer.Status(),
			duration,
		)
	}
}

// 用户注册
func registerHandler(c *gin.Context) {
	var input struct {
		Username string `json:"username" binding:"required,min=3,max=50"`
		Password string `json:"password" binding:"required,min=6"`
		Email    string `json:"email" binding:"required,email"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.Error(err).SetType(gin.ErrorTypeBind)
		return
	}

	// 检查用户名是否已存在
	var existingUser User
	if err := db.Where("username = ?", input.Username).First(&existingUser).Error; err == nil {
		c.Error(fmt.Errorf("用户名已被使用")).SetType(gin.ErrorTypePublic)
		return
	}

	// 检查邮箱是否已存在
	if err := db.Where("email = ?", input.Email).First(&existingUser).Error; err == nil {
		c.Error(fmt.Errorf("邮箱已被使用")).SetType(gin.ErrorTypePublic)
		return
	}

	// 加密密码
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		c.Error(fmt.Errorf("密码加密失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	// 创建用户
	user := User{
		Username: input.Username,
		Password: string(hashedPassword),
		Email:    input.Email,
	}

	if err := db.Create(&user).Error; err != nil {
		c.Error(fmt.Errorf("创建用户失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"message": "用户注册成功",
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

// 用户登录
func loginHandler(c *gin.Context) {
	var input struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.Error(err).SetType(gin.ErrorTypeBind)
		return
	}

	// 查找用户
	var user User
	if err := db.Where("username = ?", input.Username).First(&user).Error; err != nil {
		c.Error(fmt.Errorf("用户名或密码错误")).SetType(gin.ErrorTypePublic)
		return
	}

	// 验证密码
	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(input.Password)); err != nil {
		c.Error(fmt.Errorf("用户名或密码错误")).SetType(gin.ErrorTypePublic)
		return
	}

	// 生成JWT
	expirationTime := time.Now().Add(24 * time.Hour)
	claims := &Claims{
		UserID: user.ID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte(config.JWTSecret))
	if err != nil {
		c.Error(fmt.Errorf("生成令牌失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "登录成功",
		"token":   tokenString,
		"expires": expirationTime,
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

// 获取所有文章
func getAllPostsHandler(c *gin.Context) {
	var posts []Post
	if err := db.Preload("User").Order("created_at DESC").Find(&posts).Error; err != nil {
		c.Error(fmt.Errorf("获取文章列表失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	// 简化响应数据
	simplifiedPosts := make([]gin.H, len(posts))
	for i, post := range posts {
		simplifiedPosts[i] = gin.H{
			"id":         post.ID,
			"title":      post.Title,
			"created_at": post.CreatedAt,
			"user": gin.H{
				"id":       post.User.ID,
				"username": post.User.Username,
			},
		}
	}

	c.JSON(http.StatusOK, simplifiedPosts)
}

// 获取单个文章
func getPostHandler(c *gin.Context) {
	postID := c.Param("id")

	var post Post
	if err := db.Preload("User").Preload("Comments.User").First(&post, postID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.Error(fmt.Errorf("文章不存在")).SetType(gin.ErrorTypePublic)
		} else {
			c.Error(fmt.Errorf("获取文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		}
		return
	}

	// 简化响应数据
	simplifiedComments := make([]gin.H, len(post.Comments))
	for i, comment := range post.Comments {
		simplifiedComments[i] = gin.H{
			"id":         comment.ID,
			"content":    comment.Content,
			"created_at": comment.CreatedAt,
			"user": gin.H{
				"id":       comment.User.ID,
				"username": comment.User.Username,
			},
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"id":         post.ID,
		"title":      post.Title,
		"content":    post.Content,
		"created_at": post.CreatedAt,
		"updated_at": post.UpdatedAt,
		"user": gin.H{
			"id":       post.User.ID,
			"username": post.User.Username,
		},
		"comments": simplifiedComments,
	})
}

// 创建文章
func createPostHandler(c *gin.Context) {
	userID := c.MustGet("userID").(uint)

	var input struct {
		Title   string `json:"title" binding:"required,min=3,max=200"`
		Content string `json:"content" binding:"required,min=10"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.Error(err).SetType(gin.ErrorTypeBind)
		return
	}

	post := Post{
		Title:   input.Title,
		Content: input.Content,
		UserID:  userID,
	}

	if err := db.Create(&post).Error; err != nil {
		c.Error(fmt.Errorf("创建文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"message": "文章创建成功",
		"post": gin.H{
			"id":         post.ID,
			"title":      post.Title,
			"content":    post.Content,
			"created_at": post.CreatedAt,
			"user_id":    post.UserID,
		},
	})
}

// 更新文章
func updatePostHandler(c *gin.Context) {
	userID := c.MustGet("userID").(uint)
	postID := c.Param("id")

	var input struct {
		Title   string `json:"title" binding:"omitempty,min=3,max=200"`
		Content string `json:"content" binding:"omitempty,min=10"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.Error(err).SetType(gin.ErrorTypeBind)
		return
	}

	// 查找文章
	var post Post
	if err := db.First(&post, postID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.Error(fmt.Errorf("文章不存在")).SetType(gin.ErrorTypePublic)
		} else {
			c.Error(fmt.Errorf("获取文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		}
		return
	}

	// 检查用户是否是文章作者
	if post.UserID != userID {
		c.Error(fmt.Errorf("无权更新此文章")).SetType(gin.ErrorTypePublic)
		return
	}

	// 更新文章
	updates := make(map[string]interface{})
	if input.Title != "" {
		updates["title"] = input.Title
	}
	if input.Content != "" {
		updates["content"] = input.Content
	}
	updates["updated_at"] = time.Now()

	if err := db.Model(&post).Updates(updates).Error; err != nil {
		c.Error(fmt.Errorf("更新文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "文章更新成功",
		"post": gin.H{
			"id":         post.ID,
			"title":      post.Title,
			"content":    post.Content,
			"updated_at": post.UpdatedAt,
		},
	})
}

// 删除文章
func deletePostHandler(c *gin.Context) {
	userID := c.MustGet("userID").(uint)
	postID := c.Param("id")

	// 查找文章
	var post Post
	if err := db.First(&post, postID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.Error(fmt.Errorf("文章不存在")).SetType(gin.ErrorTypePublic)
		} else {
			c.Error(fmt.Errorf("获取文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		}
		return
	}

	// 检查用户是否是文章作者
	if post.UserID != userID {
		c.Error(fmt.Errorf("无权删除此文章")).SetType(gin.ErrorTypePublic)
		return
	}

	// 删除文章及相关评论
	if err := db.Transaction(func(tx *gorm.DB) error {
		// 删除相关评论
		if err := tx.Where("post_id = ?", postID).Delete(&Comment{}).Error; err != nil {
			return err
		}
		
		// 删除文章
		if err := tx.Delete(&post).Error; err != nil {
			return err
		}
		return nil
	}); err != nil {
		c.Error(fmt.Errorf("删除文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "文章删除成功",
	})
}

// 获取文章评论
func getPostCommentsHandler(c *gin.Context) {
	postID := c.Param("id")

	var comments []Comment
	if err := db.Preload("User").Where("post_id = ?", postID).Order("created_at DESC").Find(&comments).Error; err != nil {
		c.Error(fmt.Errorf("获取评论失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	// 简化响应数据
	simplifiedComments := make([]gin.H, len(comments))
	for i, comment := range comments {
		simplifiedComments[i] = gin.H{
			"id":         comment.ID,
			"content":    comment.Content,
			"created_at": comment.CreatedAt,
			"user": gin.H{
				"id":       comment.User.ID,
				"username": comment.User.Username,
			},
		}
	}

	c.JSON(http.StatusOK, simplifiedComments)
}

// 创建评论
func createCommentHandler(c *gin.Context) {
	userID := c.MustGet("userID").(uint)

	var input struct {
		Content string `json:"content" binding:"required,min=3,max=500"`
		PostID  uint   `json:"post_id" binding:"required"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.Error(err).SetType(gin.ErrorTypeBind)
		return
	}

	// 检查文章是否存在
	var post Post
	if err := db.First(&post, input.PostID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.Error(fmt.Errorf("文章不存在")).SetType(gin.ErrorTypePublic)
		} else {
			c.Error(fmt.Errorf("获取文章失败: %w", err)).SetType(gin.ErrorTypePrivate)
		}
		return
	}

	// 创建评论
	comment := Comment{
		Content: input.Content,
		UserID:  userID,
		PostID:  input.PostID,
	}

	if err := db.Create(&comment).Error; err != nil {
		c.Error(fmt.Errorf("创建评论失败: %w", err)).SetType(gin.ErrorTypePrivate)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"message": "评论创建成功",
		"comment": gin.H{
			"id":         comment.ID,
			"content":    comment.Content,
			"created_at": comment.CreatedAt,
			"user_id":    comment.UserID,
			"post_id":    comment.PostID,
		},
	})
}
