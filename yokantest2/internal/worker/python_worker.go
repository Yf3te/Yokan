package worker

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

type PythonWorkerPool struct{}

func NewPythonWorkerPool() *PythonWorkerPool {
	return &PythonWorkerPool{}
}

func (p *PythonWorkerPool) RunTool(tool models.Tool, args []string) (string, error) {
	cmd := exec.Command("python3", "worker/worker_entry.py", tool.Name, strings.Join(args, " "))
	proxyEnv, _, proxyErr := utils.ResolveManagedProxyEnvironment(nil, utils.ProxyClassTargetProbe)
	if proxyErr != nil {
		return "", fmt.Errorf("Python Worker代理配置无效，已阻止直连: %w", proxyErr)
	}
	cmd.Env = utils.MergeEnvironment(os.Environ(), proxyEnv)
	output, err := cmd.CombinedOutput()
	return string(output), err
}
