// Package hostruntime 维护宿主防休眠状态并诊断时钟跳变。
package hostruntime

import (
	"sync"
	"time"
)

var (
	wakeMu   sync.Mutex
	wakeRefs = make(map[string]int)
)

// AcquireWakeLock 为指定任务获取防休眠锁，返回的释放函数可重复调用。
func AcquireWakeLock(taskID string) func() {
	wakeMu.Lock()
	_, existed := wakeRefs[taskID]
	wakeRefs[taskID]++
	if !existed && len(wakeRefs) == 1 {
		applyWakeState(true)
	}
	wakeMu.Unlock()

	released := false
	return func() {
		wakeMu.Lock()
		defer wakeMu.Unlock()
		if released {
			return
		}
		released = true
		count, ok := wakeRefs[taskID]
		if !ok {
			return
		}
		if count <= 1 {
			delete(wakeRefs, taskID)
			if len(wakeRefs) == 0 {
				applyWakeState(false)
			}
			return
		}
		wakeRefs[taskID] = count - 1
	}
}

// ReleaseAllWakeLocks 释放全部任务的防休眠锁。
func ReleaseAllWakeLocks() {
	wakeMu.Lock()
	defer wakeMu.Unlock()
	if len(wakeRefs) == 0 {
		return
	}
	wakeRefs = make(map[string]int)
	applyWakeState(false)
}

// ActiveWakeLockCount 返回当前持有防休眠锁的任务数量。
func ActiveWakeLockCount() int {
	wakeMu.Lock()
	defer wakeMu.Unlock()
	return len(wakeRefs)
}

// SuspendDetector 通过比较相邻采样的墙钟时间识别宿主休眠或进程冻结。
type SuspendDetector struct {
	mu        sync.Mutex
	last      time.Time
	threshold time.Duration
}

// NewSuspendDetector 创建检测器。阈值非正时使用 2 分钟。
func NewSuspendDetector(threshold time.Duration) *SuspendDetector {
	if threshold <= 0 {
		threshold = 2 * time.Minute
	}
	return &SuspendDetector{threshold: threshold}
}

// Observe 采样一次墙钟时间，返回距上次采样的间隔与是否超过阈值。
func (d *SuspendDetector) Observe() (time.Duration, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if d.last.IsZero() {
		d.last = now
		return 0, false
	}
	gap := time.Duration(now.UnixNano() - d.last.UnixNano())
	d.last = now
	if gap < 0 {
		return 0, false
	}
	return gap, gap > d.threshold
}

// ObserveSleep 比较墙钟间隔与预期休眠时长，返回超出预期部分的时长与是否超过阈值。
func (d *SuspendDetector) ObserveSleep(expected time.Duration) (time.Duration, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if d.last.IsZero() {
		d.last = now
		return 0, false
	}
	wallGap := time.Duration(now.UnixNano() - d.last.UnixNano())
	d.last = now
	if expected < 0 {
		expected = 0
	}
	drift := wallGap - expected
	if drift > d.threshold {
		return drift, true
	}
	return 0, false
}
