package fingerprint

import (
	"encoding/json"
	"yokantest2/internal/models"

	"gorm.io/gorm"
)

// InitializeDefaultRules 初始化默认指纹规则
func InitializeDefaultRules(db *gorm.DB) error {
	// 检查是否已经初始化过
	var count int64
	db.Model(&models.FingerprintRule{}).Count(&count)
	if count > 0 {
		return nil // 已经有规则，跳过初始化
	}

	rules := getDefaultRules()

	for _, rule := range rules {
		if err := db.Create(&rule).Error; err != nil {
			return err
		}
	}

	return nil
}

// getDefaultRules 获取默认指纹规则
func getDefaultRules() []models.FingerprintRule {
	rules := []models.FingerprintRule{}

	// Apache HTTP Server
	apacheRules := []models.FingerprintRuleData{
		{Type: "header", Method: "contains", Content: "Apache", Confidence: 0.8},
		{Type: "header", Method: "regex", Content: "Apache/([\\d.]+)", Confidence: 0.9},
	}
	apacheRulesJSON, _ := json.Marshal(apacheRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Apache HTTP Server",
		Category:    "web_server",
		Description: "Apache HTTP Server Web服务器",
		Author:      "System",
		Rules:       string(apacheRulesJSON),
		Priority:    5,
	})

	// Nginx
	nginxRules := []models.FingerprintRuleData{
		{Type: "header", Method: "contains", Content: "nginx", Confidence: 0.8},
		{Type: "header", Method: "regex", Content: "nginx/([\\d.]+)", Confidence: 0.9},
	}
	nginxRulesJSON, _ := json.Marshal(nginxRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Nginx",
		Category:    "web_server",
		Description: "Nginx Web服务器",
		Author:      "System",
		Rules:       string(nginxRulesJSON),
		Priority:    5,
	})

	// WordPress
	wpRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "wp-content", Confidence: 0.6},
		{Type: "body", Method: "contains", Content: "wp-includes", Confidence: 0.6},
		{Type: "body", Method: "regex", Content: "/wp-content/themes/([^/]+)/", Confidence: 0.8},
		{Type: "body", Method: "contains", Content: "WordPress", Confidence: 0.5},
	}
	wpRulesJSON, _ := json.Marshal(wpRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "WordPress",
		Category:    "cms",
		Description: "WordPress内容管理系统",
		Author:      "System",
		Rules:       string(wpRulesJSON),
		Priority:    4,
	})

	// Drupal
	drupalRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "Drupal", Confidence: 0.7},
		{Type: "body", Method: "contains", Content: "/sites/default/files/", Confidence: 0.6},
		{Type: "body", Method: "regex", Content: "Drupal\\.settings", Confidence: 0.8},
	}
	drupalRulesJSON, _ := json.Marshal(drupalRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Drupal",
		Category:    "cms",
		Description: "Drupal内容管理系统",
		Author:      "System",
		Rules:       string(drupalRulesJSON),
		Priority:    4,
	})

	// Joomla
	joomlaRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "/media/jui/", Confidence: 0.7},
		{Type: "body", Method: "contains", Content: "Joomla!", Confidence: 0.8},
		{Type: "body", Method: "regex", Content: "/components/com_([^/]+)/", Confidence: 0.6},
	}
	joomlaRulesJSON, _ := json.Marshal(joomlaRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Joomla",
		Category:    "cms",
		Description: "Joomla内容管理系统",
		Author:      "System",
		Rules:       string(joomlaRulesJSON),
		Priority:    4,
	})

	// Tomcat
	tomcatRules := []models.FingerprintRuleData{
		{Type: "header", Method: "contains", Content: "Tomcat", Confidence: 0.8},
		{Type: "title", Method: "contains", Content: "Apache Tomcat", Confidence: 0.9},
		{Type: "body", Method: "contains", Content: "Apache Tomcat", Confidence: 0.7},
	}
	tomcatRulesJSON, _ := json.Marshal(tomcatRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Apache Tomcat",
		Category:    "web_server",
		Description: "Apache Tomcat应用服务器",
		Author:      "System",
		Rules:       string(tomcatRulesJSON),
		Priority:    5,
	})

	// IIS
	iisRules := []models.FingerprintRuleData{
		{Type: "header", Method: "contains", Content: "Microsoft-IIS", Confidence: 0.9},
		{Type: "header", Method: "contains", Content: "IIS", Confidence: 0.6},
	}
	iisRulesJSON, _ := json.Marshal(iisRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Microsoft IIS",
		Category:    "web_server",
		Description: "Microsoft Internet Information Services",
		Author:      "System",
		Rules:       string(iisRulesJSON),
		Priority:    5,
	})

	// Spring Boot
	springRules := []models.FingerprintRuleData{
		{Type: "header", Method: "contains", Content: "Spring", Confidence: 0.6},
		{Type: "body", Method: "contains", Content: "Whitelabel Error Page", Confidence: 0.8},
		{Type: "body", Method: "contains", Content: "Spring Boot", Confidence: 0.9},
	}
	springRulesJSON, _ := json.Marshal(springRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Spring Boot",
		Category:    "framework",
		Description: "Spring Boot Java框架",
		Author:      "System",
		Rules:       string(springRulesJSON),
		Priority:    3,
	})

	// Laravel
	laravelRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "laravel_session", Confidence: 0.8},
		{Type: "body", Method: "contains", Content: "Laravel", Confidence: 0.6},
		{Type: "header", Method: "contains", Content: "laravel", Confidence: 0.7},
	}
	laravelRulesJSON, _ := json.Marshal(laravelRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Laravel",
		Category:    "framework",
		Description: "Laravel PHP框架",
		Author:      "System",
		Rules:       string(laravelRulesJSON),
		Priority:    3,
	})

	// Django
	djangoRules := []models.FingerprintRuleData{
		{Type: "header", Method: "contains", Content: "Django", Confidence: 0.8},
		{Type: "body", Method: "contains", Content: "csrfmiddlewaretoken", Confidence: 0.7},
		{Type: "body", Method: "contains", Content: "Django", Confidence: 0.6},
	}
	djangoRulesJSON, _ := json.Marshal(djangoRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Django",
		Category:    "framework",
		Description: "Django Python框架",
		Author:      "System",
		Rules:       string(djangoRulesJSON),
		Priority:    3,
	})

	// React
	reactRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "react", Confidence: 0.5},
		{Type: "body", Method: "regex", Content: "react[.-]([\\d.]+)", Confidence: 0.7},
		{Type: "body", Method: "contains", Content: "data-reactroot", Confidence: 0.8},
	}
	reactRulesJSON, _ := json.Marshal(reactRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "React",
		Category:    "frontend_framework",
		Description: "React前端框架",
		Author:      "System",
		Rules:       string(reactRulesJSON),
		Priority:    2,
	})

	// Vue.js
	vueRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "vue.js", Confidence: 0.7},
		{Type: "body", Method: "regex", Content: "vue[.-]([\\d.]+)", Confidence: 0.8},
		{Type: "body", Method: "contains", Content: "Vue.js", Confidence: 0.6},
	}
	vueRulesJSON, _ := json.Marshal(vueRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Vue.js",
		Category:    "frontend_framework",
		Description: "Vue.js前端框架",
		Author:      "System",
		Rules:       string(vueRulesJSON),
		Priority:    2,
	})

	// PHPMyAdmin
	phpmyadminRules := []models.FingerprintRuleData{
		{Type: "title", Method: "contains", Content: "phpMyAdmin", Confidence: 0.9},
		{Type: "body", Method: "contains", Content: "phpMyAdmin", Confidence: 0.8},
		{Type: "body", Method: "contains", Content: "pma_", Confidence: 0.7},
	}
	phpmyadminRulesJSON, _ := json.Marshal(phpmyadminRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "phpMyAdmin",
		Category:    "database_tool",
		Description: "phpMyAdmin数据库管理工具",
		Author:      "System",
		Rules:       string(phpmyadminRulesJSON),
		Priority:    4,
	})

	// ElasticSearch
	elasticRules := []models.FingerprintRuleData{
		{Type: "body", Method: "contains", Content: "elasticsearch", Confidence: 0.8},
		{Type: "body", Method: "regex", Content: "\"version\"\\s*:\\s*\\{[^}]*\"number\"\\s*:\\s*\"([^\"]+)\"", Confidence: 0.9},
		{Type: "header", Method: "contains", Content: "elasticsearch", Confidence: 0.7},
	}
	elasticRulesJSON, _ := json.Marshal(elasticRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Elasticsearch",
		Category:    "database",
		Description: "Elasticsearch搜索引擎",
		Author:      "System",
		Rules:       string(elasticRulesJSON),
		Priority:    4,
	})

	// Jenkins
	jenkinsRules := []models.FingerprintRuleData{
		{Type: "title", Method: "contains", Content: "Jenkins", Confidence: 0.9},
		{Type: "body", Method: "contains", Content: "Jenkins", Confidence: 0.7},
		{Type: "header", Method: "contains", Content: "Jenkins", Confidence: 0.8},
	}
	jenkinsRulesJSON, _ := json.Marshal(jenkinsRules)
	rules = append(rules, models.FingerprintRule{
		Name:        "Jenkins",
		Category:    "ci_cd",
		Description: "Jenkins持续集成工具",
		Author:      "System",
		Rules:       string(jenkinsRulesJSON),
		Priority:    4,
	})

	return rules
}
