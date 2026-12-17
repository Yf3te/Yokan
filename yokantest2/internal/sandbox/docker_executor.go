package sandbox

import (
	"context"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/client"
)

// ExecuteRequest 沙箱执行请求
type ExecuteRequest struct {
	ToolDir        string        // 工具目录绝对路径（宿主机），只读挂载进容器
	Cmd            []string      // 容器内执行的命令
	Env            []string      // 额外环境变量（如全局代理池选出的代理）
	Timeout        time.Duration // 执行超时，默认 5 分钟
	ExecutionType  string        // python / java / binary / linux_cmd
	MaxOutputBytes int           // 日志读取上限；0 表示不限制
}

// ExecuteResult 沙箱执行结果
type ExecuteResult struct {
	Output          string
	OutputTruncated bool
	ExitCode        int
	Duration        int64 // 毫秒
	Error           string
}

func imageForType(execType string) string {
	switch strings.ToLower(execType) {
	case "python", "python3":
		return "python:3.11-slim"
	case "java", "jar", "java17":
		return "eclipse-temurin:17-jre-alpine"
	case "java11":
		return "eclipse-temurin:11-jre-alpine"
	case "java8":
		return "eclipse-temurin:8-jre-alpine"
	case "node":
		return "node:20-alpine"
	default:
		return "alpine:3.19"
	}
}

// RunInSandbox 在一次性 Docker 容器中执行工具，执行完毕后立即销毁
func RunInSandbox(req ExecuteRequest) ExecuteResult {
	start := time.Now()

	if req.Timeout == 0 {
		req.Timeout = 5 * time.Minute
	}

	ctx, cancel := context.WithTimeout(context.Background(), req.Timeout)
	defer cancel()

	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return ExecuteResult{Error: fmt.Sprintf("无法连接 Docker: %v", err)}
	}
	defer cli.Close()

	toolDirAbs, err := filepath.Abs(req.ToolDir)
	if err != nil {
		return ExecuteResult{Error: fmt.Sprintf("工具路径解析失败: %v", err)}
	}

	imgName := imageForType(req.ExecutionType)

	// 确保镜像存在，不存在则自动拉取
	if err := ensureImage(ctx, cli, imgName); err != nil {
		return ExecuteResult{Error: fmt.Sprintf("拉取镜像 %s 失败: %v", imgName, err)}
	}

	env := []string{
		"PIP_ROOT_USER_ACTION=ignore",
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
	}
	env = append(env, req.Env...)

	containerCfg := &container.Config{
		Image:      imgName,
		Cmd:        buildCmd(req, toolDirAbs),
		WorkingDir: "/tool",
		Env:        env,
	}

	useInit := true
	pidsLimit := int64(100)

	hostCfg := &container.HostConfig{
		Mounts: []mount.Mount{{
			Type:     mount.TypeBind,
			Source:   toolDirAbs,
			Target:   "/tool",
			ReadOnly: true, // 工具目录只读，无法自我修改
		}},
		Resources: container.Resources{
			Memory:    256 * 1024 * 1024, // 256MB 内存上限
			NanoCPUs:  1_000_000_000,     // 1 CPU 核心上限
			PidsLimit: &pidsLimit,        // 防止 fork bomb
		},
		// bridge 模式：工具可以向外部目标发包（扫描需要），
		// 但宿主机应配置 iptables DOCKER-USER 规则阻断容器访问内网段
		NetworkMode: "bridge",
		// 禁止容器内进程获取新权限（防止 SUID 提权）
		// 不传 seccomp= 选项，Docker 自动应用官方默认 Seccomp 规则（屏蔽 44 个高危系统调用）
		SecurityOpt:    []string{"no-new-privileges:true"},
		ReadonlyRootfs: true, // 根文件系统只读
		Tmpfs: map[string]string{
			"/tmp":  "size=512m,exec", // pip 包安装目录 + 工具临时文件
			"/root": "size=64m",       // pip 可能写入 /root/.local 等临时路径
		},
		Init:       &useInit, // tini 作为 PID 1，负责回收僵尸进程
		AutoRemove: false,    // 手动删除，确保日志在容器销毁前可读
	}

	resp, err := cli.ContainerCreate(ctx, containerCfg, hostCfg, nil, nil, "")
	if err != nil {
		return ExecuteResult{Error: fmt.Sprintf("创建容器失败: %v", err)}
	}
	containerID := resp.ID

	// 兜底清理：无论任何情况（超时/panic/正常退出）都强制销毁容器
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		stopTimeout := 3
		_ = cli.ContainerStop(cleanCtx, containerID, container.StopOptions{Timeout: &stopTimeout})
		_ = cli.ContainerRemove(cleanCtx, containerID, container.RemoveOptions{Force: true})
	}()

	if err := cli.ContainerStart(ctx, containerID, container.StartOptions{}); err != nil {
		return ExecuteResult{Error: fmt.Sprintf("启动容器失败: %v", err)}
	}

	// 等待容器结束
	statusCh, errCh := cli.ContainerWait(ctx, containerID, container.WaitConditionNotRunning)
	var exitCode int
	select {
	case status := <-statusCh:
		exitCode = int(status.StatusCode)

	case err := <-errCh:
		return ExecuteResult{
			Error:    fmt.Sprintf("等待容器结束失败: %v", err),
			Duration: time.Since(start).Milliseconds(),
		}

	case <-ctx.Done():
		// 超时：defer 里的 ContainerStop+Remove 会强制 kill
		return ExecuteResult{
			Error:    fmt.Sprintf("执行超时（%s），容器已强制终止", req.Timeout),
			ExitCode: -1,
			Duration: time.Since(start).Milliseconds(),
		}
	}

	// 收集输出（容器已结束，用 background context 避免 ctx 已超时导致读不到日志）
	output, outputTruncated := collectLogs(cli, containerID, req.MaxOutputBytes)

	return ExecuteResult{
		Output:          output,
		OutputTruncated: outputTruncated,
		ExitCode:        exitCode,
		Duration:        time.Since(start).Milliseconds(),
	}
}

// collectLogs 读取容器 stdout+stderr，处理 Docker multiplexed stream 格式
func collectLogs(cli *client.Client, containerID string, maxOutputBytes int) (string, bool) {
	logCtx, logCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer logCancel()

	logReader, err := cli.ContainerLogs(logCtx, containerID, container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
	})
	if err != nil {
		return "", false
	}
	defer logReader.Close()

	var reader io.Reader = logReader
	if maxOutputBytes > 0 {
		// Docker 的 stdout/stderr 是多路复用帧，读取时给帧头和最后一帧预留少量空间。
		reader = io.LimitReader(logReader, int64(maxOutputBytes+64*1024))
	}

	raw, _ := io.ReadAll(reader)
	var buf strings.Builder
	outputTruncated := false

	// Docker multiplexed stream: 每帧 8 字节 header + payload
	// header[0]: stream type (1=stdout, 2=stderr)
	// header[4:8]: payload size (big-endian uint32)
	for len(raw) >= 8 {
		frameSize := int(raw[4])<<24 | int(raw[5])<<16 | int(raw[6])<<8 | int(raw[7])
		if frameSize <= 0 || 8+frameSize > len(raw) {
			break
		}
		payload := raw[8 : 8+frameSize]
		if maxOutputBytes > 0 && buf.Len()+len(payload) > maxOutputBytes {
			remaining := maxOutputBytes - buf.Len()
			if remaining > 0 {
				buf.Write(payload[:remaining])
			}
			outputTruncated = true
			break
		}

		buf.Write(payload)
		raw = raw[8+frameSize:]
	}

	return buf.String(), outputTruncated
}

// ensureImage 检查镜像是否存在，不存在则从 registry 拉取
func ensureImage(ctx context.Context, cli *client.Client, imgName string) error {
	_, _, err := cli.ImageInspectWithRaw(ctx, imgName)
	if err == nil {
		return nil // 已存在
	}
	log.Printf("📥 镜像 %s 不存在，开始拉取...", imgName)
	pullCtx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rc, err := cli.ImagePull(pullCtx, imgName, image.PullOptions{})
	if err != nil {
		return err
	}
	defer rc.Close()
	io.Copy(io.Discard, rc) // 等待拉取完成
	log.Printf("✅ 镜像 %s 拉取完成", imgName)
	return nil
}

// buildCmd 构建容器执行命令
// Python 工具：若工具目录存在 requirements.txt，先 pip install 再执行（在容器内判断）
func buildCmd(req ExecuteRequest, toolDirAbs string) []string {
	execType := strings.ToLower(req.ExecutionType)
	if execType != "python" && execType != "python3" {
		return req.Cmd
	}

	// 在容器内用 shell 判断 requirements.txt 是否存在，避免宿主机/容器路径不一致问题
	userCmd := strings.Join(req.Cmd, " ")
	script := `[ -f /tool/requirements.txt ] && pip install -q --no-cache-dir --target=/tmp/pip-pkgs -r /tool/requirements.txt; PYTHONPATH=/tmp/pip-pkgs ` + userCmd
	return []string{"sh", "-c", script}
}
