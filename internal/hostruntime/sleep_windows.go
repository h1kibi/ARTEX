//go:build windows

package hostruntime

import "golang.org/x/sys/windows"

const (
	esContinuous     = 0x80000000
	esSystemRequired = 0x00000001
)

var setThreadExecutionState = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadExecutionState")

func applyWakeState(active bool) {
	flags := uintptr(esContinuous)
	if active {
		flags |= esSystemRequired
	}
	_, _, _ = setThreadExecutionState.Call(flags)
}
