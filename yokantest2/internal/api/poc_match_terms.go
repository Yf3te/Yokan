package api

import (
	"sort"
	"strings"
	"unicode"

	"yokantest2/internal/models"

	"gorm.io/gorm"
)

var pocProductAliases = map[string][]string{
	"apache":        {"httpd", "apache-httpd", "apache2"},
	"nginx":         {"openresty"},
	"tomcat":        {"apache-tomcat"},
	"wordpress":     {"wp"},
	"mysql":         {"mariadb"},
	"jenkins":       {"hudson"},
	"jboss":         {"wildfly"},
	"weblogic":      {"oracle-weblogic"},
	"iis":           {"microsoft-iis"},
	"phpmyadmin":    {"pma"},
	"confluence":    {"atlassian-confluence"},
	"jira":          {"atlassian-jira"},
	"mongodb":       {"mongo"},
	"elasticsearch": {"elastic"},
	"kubernetes":    {"k8s"},
	"spring":        {"spring-boot", "springboot"},
	"struts":        {"apache-struts", "struts2"},
	"solr":          {"apache-solr"},
	"zookeeper":     {"apache-zookeeper"},
	"kafka":         {"apache-kafka"},
	"hadoop":        {"apache-hadoop"},
	"spark":         {"apache-spark"},
	"cassandra":     {"apache-cassandra"},
	"couchdb":       {"apache-couchdb"},
	"activemq":      {"apache-activemq"},
	"thinkphp":      {"think-php"},
	"shiro":         {"apache-shiro"},
	"websphere":     {"ibm-websphere"},
	"nacos":         {"alibaba-nacos"},
	"dubbo":         {"apache-dubbo"},
	"xxl-job":       {"xxljob"},
}

var pocTermStopWords = map[string]bool{
	"": true, "a": true, "an": true, "and": true, "or": true, "the": true,
	"app": true, "application": true, "web": true, "website": true, "page": true,
	"server": true, "service": true, "framework": true, "platform": true, "system": true,
	"http": true, "https": true, "html": true, "login": true, "admin": true,
}

var pocVendorTokens = map[string]bool{
	"alibaba": true, "apache": true, "atlassian": true, "microsoft": true,
	"oracle": true, "ibm": true, "vmware": true, "cisco": true,
}

func sortedPOCMatchTerms(input string) []string {
	scoreByTerm := buildPOCMatchScoreTerms(input, 1.0)
	terms := make([]string, 0, len(scoreByTerm))
	for term := range scoreByTerm {
		terms = append(terms, term)
	}
	sort.Strings(terms)
	return terms
}

func buildPOCMatchScoreTerms(input string, confidence float64) map[string]float64 {
	if confidence <= 0 {
		confidence = 1.0
	}
	terms := make(map[string]float64)

	addTerm := func(term string, score float64) {
		term = normalizePOCMatchTerm(term)
		if term == "" || pocTermStopWords[term] || len(term) < 2 {
			return
		}
		if terms[term] < score {
			terms[term] = score
		}
	}

	normalized := normalizePOCMatchTerm(input)
	addTerm(normalized, 5.0*confidence)

	tokens := splitPOCMatchTokens(normalized)
	for _, token := range tokens {
		if pocVendorTokens[token] && len(tokens) > 1 {
			continue
		}
		addTerm(token, 3.0*confidence)
	}

	for term := range terms {
		for mainProduct, aliases := range pocProductAliases {
			if term == mainProduct || strings.Contains(term, mainProduct) {
				addTerm(mainProduct, 4.5*confidence)
				for _, alias := range aliases {
					addTerm(alias, 4.0*confidence)
				}
			}
			for _, alias := range aliases {
				if term == alias || strings.Contains(term, alias) {
					addTerm(mainProduct, 4.5*confidence)
					addTerm(alias, 4.0*confidence)
				}
			}
		}
	}

	return terms
}

func normalizePOCMatchTerm(input string) string {
	value := strings.TrimSpace(strings.ToLower(input))
	value = strings.Trim(value, "\"'`[](){}<>")
	value = strings.Join(strings.Fields(value), " ")
	return value
}

func splitPOCMatchTokens(input string) []string {
	fields := strings.FieldsFunc(input, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r))
	})
	seen := make(map[string]bool)
	tokens := make([]string, 0, len(fields))
	for _, field := range fields {
		token := normalizePOCMatchTerm(field)
		if token == "" || pocTermStopWords[token] || len(token) < 2 || seen[token] {
			continue
		}
		seen[token] = true
		tokens = append(tokens, token)
	}
	return tokens
}

func applyPOCMatchTermQuery(query *gorm.DB, term string) *gorm.DB {
	like := "%" + strings.ToLower(term) + "%"
	return query.Or(
		"LOWER(tags) LIKE ? OR LOWER(product) LIKE ? OR LOWER(name) LIKE ? OR LOWER(template_id) LIKE ? OR LOWER(description) LIKE ?",
		like, like, like, like, like,
	)
}

func pocMatchedFields(poc models.PocYaml, term string) []string {
	term = strings.ToLower(term)
	fields := []struct {
		name  string
		value string
	}{
		{"tags", poc.Tags},
		{"product", poc.Product},
		{"name", poc.Name},
		{"template_id", poc.TemplateID},
		{"description", poc.Description},
	}

	matched := make([]string, 0, len(fields))
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field.value), term) {
			matched = append(matched, field.name)
		}
	}
	return matched
}
