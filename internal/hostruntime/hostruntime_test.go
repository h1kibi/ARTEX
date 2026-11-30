package hostruntime

import (
	"testing"
	"time"
)

func TestWakeLockReferenceCounting(t *testing.T) {
	ReleaseAllWakeLocks()
	releaseA := AcquireWakeLock("task-a")
	releaseB := AcquireWakeLock("task-b")
	if got := ActiveWakeLockCount(); got != 2 {
		t.Fatalf("活跃任务数=%d, want 2", got)
	}
	releaseA()
	releaseA()
	if got := ActiveWakeLockCount(); got != 1 {
		t.Fatalf("重复释放后活跃任务数=%d, want 1", got)
	}
	releaseB()
	if got := ActiveWakeLockCount(); got != 0 {
		t.Fatalf("全部释放后活跃任务数=%d, want 0", got)
	}
	releaseB()
	if got := ActiveWakeLockCount(); got != 0 {
		t.Fatalf("重复释放后活跃任务数=%d, want 0", got)
	}
}

func TestWakeLockSameTask(t *testing.T) {
	ReleaseAllWakeLocks()
	first := AcquireWakeLock("task-c")
	second := AcquireWakeLock("task-c")
	if got := ActiveWakeLockCount(); got != 1 {
		t.Fatalf("同一任务活跃数=%d, want 1", got)
	}
	first()
	if got := ActiveWakeLockCount(); got != 1 {
		t.Fatalf("释放一次后活跃数=%d, want 1", got)
	}
	second()
	if got := ActiveWakeLockCount(); got != 0 {
		t.Fatalf("全部释放后活跃数=%d, want 0", got)
	}
}

func TestReleaseAllWakeLocks(t *testing.T) {
	ReleaseAllWakeLocks()
	release := AcquireWakeLock("task-d")
	AcquireWakeLock("task-e")
	ReleaseAllWakeLocks()
	if got := ActiveWakeLockCount(); got != 0 {
		t.Fatalf("统一释放后活跃数=%d, want 0", got)
	}
	release()
	if got := ActiveWakeLockCount(); got != 0 {
		t.Fatalf("统一释放后再次调用释放函数，活跃数=%d, want 0", got)
	}
}

func TestSuspendDetector(t *testing.T) {
	detector := NewSuspendDetector(50 * time.Millisecond)
	if gap, suspected := detector.Observe(); gap != 0 || suspected {
		t.Fatalf("首次采样 gap=%v suspected=%v", gap, suspected)
	}
	detector.mu.Lock()
	detector.last = time.Now().Add(-time.Minute)
	detector.mu.Unlock()
	gap, suspected := detector.Observe()
	if !suspected || gap < 59*time.Second {
		t.Fatalf("长时间间隔未识别：gap=%v suspected=%v", gap, suspected)
	}
	if gap, suspected := detector.Observe(); suspected || gap > time.Second {
		t.Fatalf("短间隔被误判：gap=%v suspected=%v", gap, suspected)
	}
}

func TestSuspendDetectorObserveSleep(t *testing.T) {
	detector := NewSuspendDetector(5 * time.Second)
	if drift, suspected := detector.ObserveSleep(10 * time.Second); drift != 0 || suspected {
		t.Fatalf("首次采样 drift=%v suspected=%v", drift, suspected)
	}

	detector.mu.Lock()
	detector.last = time.Now().Add(-30 * time.Second)
	detector.mu.Unlock()
	if drift, suspected := detector.ObserveSleep(30 * time.Second); drift != 0 || suspected {
		t.Fatalf("符合预期休眠被误判：drift=%v suspected=%v", drift, suspected)
	}

	detector.mu.Lock()
	detector.last = time.Now().Add(-90 * time.Second)
	detector.mu.Unlock()
	drift, suspected := detector.ObserveSleep(30 * time.Second)
	if !suspected || drift < 59*time.Second {
		t.Fatalf("宿主休眠未识别：drift=%v suspected=%v", drift, suspected)
	}

	detector.mu.Lock()
	detector.last = time.Now().Add(-20 * time.Second)
	detector.mu.Unlock()
	drift, suspected = detector.ObserveSleep(-10 * time.Second)
	if !suspected || drift < 19*time.Second {
		t.Fatalf("负预期时长处理异常：drift=%v suspected=%v", drift, suspected)
	}
}
