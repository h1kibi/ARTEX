// Package toolguard 为外部工具进程提供平台资源限制。
package toolguard

// Limits 描述单个工具进程允许使用的资源上限。
type Limits struct {
	MaxMemoryBytes int64
	MaxProcesses   int
}

// Capabilities 描述当前平台实际支持的资源限制能力。
type Capabilities struct {
	MemoryLimit  bool `json:"memory_limit"`
	ProcessLimit bool `json:"process_limit"`
	KillOnClose  bool `json:"kill_on_close"`
}

// DetectCapabilities 返回当前平台的资源限制能力。
func DetectCapabilities() Capabilities {
	return detectCapabilities()
}

// BindProcess 把指定进程绑定到资源限制组，返回可重复调用的清理函数。
func BindProcess(pid int, limits Limits) (func(), error) {
	return bindProcess(pid, limits)
}
