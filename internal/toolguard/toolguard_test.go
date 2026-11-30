package toolguard

import (
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestDetectCapabilities(t *testing.T) {
	caps := DetectCapabilities()
	if runtime.GOOS == "windows" {
		if !caps.MemoryLimit || !caps.ProcessLimit || !caps.KillOnClose {
			t.Fatalf("Windows 应报告完整作业对象能力：%+v", caps)
		}
	}
}

func TestBindProcessReclaimsChild(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("当前平台没有进程组回收能力")
	}
	var command *exec.Cmd
	if runtime.GOOS == "windows" {
		command = exec.Command("cmd", "/c", "ping", "-n", "30", "127.0.0.1")
	} else {
		command = exec.Command("sleep", "30")
	}
	if err := command.Start(); err != nil {
		t.Skipf("无法启动测试子进程：%v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()

	cleanup, err := BindProcess(command.Process.Pid, Limits{MaxMemoryBytes: 256 << 20, MaxProcesses: 8})
	if err != nil {
		command.Process.Kill()
		<-waited
		t.Fatalf("绑定子进程失败：%v", err)
	}
	caps := DetectCapabilities()
	cleanup()
	cleanup()

	if !caps.KillOnClose {
		command.Process.Kill()
		<-waited
		t.Skip("当前平台不支持关闭资源组时终止子进程")
	}
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		command.Process.Kill()
		<-waited
		t.Fatal("调用清理函数后子进程仍存活")
	}
}
