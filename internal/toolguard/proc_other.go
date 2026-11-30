//go:build !windows && !linux

package toolguard

func detectCapabilities() Capabilities {
	return Capabilities{}
}

func bindProcess(pid int, limits Limits) (func(), error) {
	return func() {}, nil
}
