package services

import (
	"fmt"
	"os"
	"strings"
)

const toolExecutionAPIPath = "/api/v1/tools/execute"

func resolveToolExecutionAPIURL() string {
	for _, key := range []string{"INTERNAL_API_BASE_URL", "BACKEND_URL"} {
		if baseURL := strings.TrimSpace(os.Getenv(key)); baseURL != "" {
			return strings.TrimRight(baseURL, "/") + toolExecutionAPIPath
		}
	}

	apiHost := strings.TrimSpace(os.Getenv("API_HOST"))
	if apiHost == "" {
		apiHost = "localhost"
	}
	apiPort := strings.TrimSpace(os.Getenv("PORT"))
	if apiPort == "" {
		apiPort = "8080"
	}

	return fmt.Sprintf("http://%s:%s%s", apiHost, apiPort, toolExecutionAPIPath)
}
