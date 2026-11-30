package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDataDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".vault-test-")
	if err != nil {
		t.Fatalf("创建测试目录失败：%v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestOpenCreatesAndReusesKey(t *testing.T) {
	dir := testDataDir(t)
	first, err := Open(dir)
	if err != nil {
		t.Fatalf("首次打开保险库失败：%v", err)
	}
	keyPath := filepath.Join(dir, "_system", "vault.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("密钥文件未创建：%v", err)
	}
	if info.Size() != keySize {
		t.Fatalf("密钥文件长度=%d, want %d", info.Size(), keySize)
	}
	ciphertext, _, hash, err := first.Encrypt(11, []byte("s3cret-value"))
	if err != nil {
		t.Fatalf("加密失败：%v", err)
	}

	second, err := Open(dir)
	if err != nil {
		t.Fatalf("重启后打开保险库失败：%v", err)
	}
	plaintext, err := second.Decrypt(11, ciphertext)
	if err != nil {
		t.Fatalf("重启后解密失败：%v", err)
	}
	if string(plaintext) != "s3cret-value" {
		t.Fatalf("解密结果=%q", plaintext)
	}
	_, _, secondHash, err := second.Encrypt(11, []byte("s3cret-value"))
	if err != nil {
		t.Fatalf("重新加密失败：%v", err)
	}
	if hash != secondHash {
		t.Fatal("同一密钥的 HMAC 摘要应保持一致")
	}
}

func TestHintMask(t *testing.T) {
	dir := testDataDir(t)
	vault, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		secret string
		hint   string
	}{
		{"", ""},
		{"abc", "****"},
		{"s3cret", "s***t"},
	}
	for _, tc := range cases {
		_, hint, _, err := vault.Encrypt(1, []byte(tc.secret))
		if err != nil {
			t.Fatal(err)
		}
		if hint != tc.hint {
			t.Fatalf("明文 %q 的掩码=%q, want %q", tc.secret, hint, tc.hint)
		}
	}
}

func TestCorruptKeyFileRejected(t *testing.T) {
	dir := testDataDir(t)
	systemDir := filepath.Join(dir, "_system")
	if err := os.MkdirAll(systemDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(systemDir, "vault.key")
	corrupt := []byte("bad-key")
	if err := os.WriteFile(keyPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("损坏的密钥文件应返回错误")
	}
	content, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, corrupt) {
		t.Fatal("已存在的密钥文件不得被覆盖")
	}
}

func TestHexKeyFileAccepted(t *testing.T) {
	dir := testDataDir(t)
	systemDir := filepath.Join(dir, "_system")
	if err := os.MkdirAll(systemDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hexKey := strings.Repeat("ab", keySize)
	if err := os.WriteFile(filepath.Join(systemDir, "vault.key"), []byte(hexKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("64 位十六进制密钥文件应可用：%v", err)
	}
}

func TestEnvKeyOverride(t *testing.T) {
	dir := testDataDir(t)
	t.Setenv(keyEnv, strings.Repeat("cd", keySize))
	vault, err := Open(dir)
	if err != nil {
		t.Fatalf("环境变量密钥打开失败：%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "_system", "vault.key")); !os.IsNotExist(err) {
		t.Fatal("环境变量提供密钥时不应创建密钥文件")
	}
	plaintext := []byte("env-secret")
	ciphertext, _, _, err := vault.Encrypt(5, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := vault.Decrypt(5, ciphertext)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("环境变量密钥解密：got=%q err=%v", got, err)
	}

	t.Setenv(keyEnv, "not-a-valid-key")
	if _, err := Open(dir); err == nil {
		t.Fatal("非法环境变量密钥应返回错误")
	}
}

func TestCrossTaskDecryptRejected(t *testing.T) {
	t.Setenv(keyEnv, strings.Repeat("ef", keySize))
	vault, err := Open(testDataDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, _, _, err := vault.Encrypt(1, []byte("task-one"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Decrypt(2, ciphertext); err == nil {
		t.Fatal("跨任务解密应被拒绝")
	}
	if _, err := vault.Decrypt(1, ciphertext[:8]); err == nil {
		t.Fatal("过短的密文应被拒绝")
	}
}

func TestGenerateTOTP(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tc := range cases {
		code, err := GenerateTOTP(secret, time.Unix(tc.unix, 0).UTC())
		if err != nil {
			t.Fatalf("T=%d 计算失败：%v", tc.unix, err)
		}
		if code != tc.want {
			t.Fatalf("T=%d 口令=%s, want %s", tc.unix, code, tc.want)
		}
	}
	spaced, err := GenerateTOTP("GEZD-GNBV GY3T-QOJQ GEZD-GNBV GY3T-QOJQ", time.Unix(59, 0).UTC())
	if err != nil || spaced != "287082" {
		t.Fatalf("带空格密钥：code=%s err=%v", spaced, err)
	}
	if _, err := GenerateTOTP("", time.Now()); err == nil {
		t.Fatal("空密钥应返回错误")
	}
	if _, err := GenerateTOTP("***", time.Now()); err == nil {
		t.Fatal("非法 Base32 密钥应返回错误")
	}
}
