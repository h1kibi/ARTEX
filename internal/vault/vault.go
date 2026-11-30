// Package vault 提供任务凭据的加密存储与一次性口令计算。
package vault

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keySize      = 32
	keyEnv       = "ARTEX_VAULT_KEY"
	systemDir    = "_system"
	vaultKeyFile = "vault.key"
	aadPrefix    = "artex-vault-v1:task:"
)

// Vault 保存任务凭据加解密所需的主密钥。
type Vault struct {
	key []byte
}

// Open 从环境变量或数据目录载入主密钥。密钥文件缺失时创建一次。
func Open(dataDir string) (*Vault, error) {
	if raw := strings.TrimSpace(os.Getenv(keyEnv)); raw != "" {
		key, err := decodeVaultKey(raw)
		if err != nil {
			return nil, err
		}
		return &Vault{key: key}, nil
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("保险库数据目录为空")
	}
	keyPath := filepath.Join(dataDir, systemDir, vaultKeyFile)
	content, err := os.ReadFile(keyPath)
	if err == nil {
		key, keyErr := parseVaultKeyFile(content)
		if keyErr != nil {
			return nil, fmt.Errorf("保险库密钥文件不可用：%w", keyErr)
		}
		return &Vault{key: key}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取保险库密钥文件失败：%w", err)
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("生成保险库密钥失败：%w", err)
	}
	if err := writeKeyFile(filepath.Dir(keyPath), keyPath, key); err != nil {
		return nil, err
	}
	return &Vault{key: key}, nil
}

func decodeVaultKey(raw string) ([]byte, error) {
	value := strings.TrimSpace(raw)
	if len(value) == 64 {
		if decoded, err := hex.DecodeString(value); err == nil {
			if len(decoded) == keySize {
				return decoded, nil
			}
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(value)
		if err == nil && len(decoded) == keySize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("%s 必须是 32 字节密钥的 64 位十六进制或 base64 编码", keyEnv)
}

func parseVaultKeyFile(content []byte) ([]byte, error) {
	if len(content) == keySize {
		return append([]byte(nil), content...), nil
	}
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == keySize {
		return append([]byte(nil), trimmed...), nil
	}
	if len(trimmed) == keySize*2 {
		decoded, err := hex.DecodeString(string(trimmed))
		if err == nil && len(decoded) == keySize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("密钥长度必须为 32 字节或 64 位十六进制字符，实际 %d 字节", len(content))
}

func writeKeyFile(dir, path string, key []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建保险库系统目录失败：%w", err)
	}
	temp, err := os.CreateTemp(dir, ".vault-key-")
	if err != nil {
		return fmt.Errorf("创建保险库密钥临时文件失败：%w", err)
	}
	tempPath := temp.Name()
	cleanup := func() {
		temp.Close()
		os.Remove(tempPath)
	}
	if err := temp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("设置保险库密钥文件权限失败：%w", err)
	}
	if _, err := temp.Write(key); err != nil {
		cleanup()
		return fmt.Errorf("写入保险库密钥失败：%w", err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("同步保险库密钥文件失败：%w", err)
	}
	if err := temp.Close(); err != nil {
		os.Remove(tempPath)
		return fmt.Errorf("关闭保险库密钥临时文件失败：%w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		os.Remove(tempPath)
		return fmt.Errorf("写入保险库密钥文件失败：%w", err)
	}
	return nil
}

func (v *Vault) aad(taskID int64) []byte {
	return []byte(fmt.Sprintf("%s%d", aadPrefix, taskID))
}

func (v *Vault) aead() (cipher.AEAD, error) {
	return chacha20poly1305.NewX(v.key)
}

// Encrypt 使用 XChaCha20-Poly1305 加密任务凭据，返回密文、掩码提示与主密钥 HMAC。
func (v *Vault) Encrypt(taskID int64, plaintext []byte) (ciphertext []byte, hint string, secretHash string, err error) {
	cipher, err := v.aead()
	if err != nil {
		return nil, "", "", fmt.Errorf("初始化保险库加密器失败：%w", err)
	}
	nonce := make([]byte, cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", "", fmt.Errorf("生成保险库随机数失败：%w", err)
	}
	sealed := cipher.Seal(nil, nonce, plaintext, v.aad(taskID))
	ciphertext = make([]byte, 0, len(nonce)+len(sealed))
	ciphertext = append(ciphertext, nonce...)
	ciphertext = append(ciphertext, sealed...)

	mac := hmac.New(sha256.New, v.key)
	mac.Write(plaintext)
	secretHash = hex.EncodeToString(mac.Sum(nil))
	return ciphertext, maskSecret(plaintext), secretHash, nil
}

// Decrypt 解密指定任务的凭据密文，任务编号不一致时拒绝。
func (v *Vault) Decrypt(taskID int64, ciphertext []byte) ([]byte, error) {
	cipher, err := v.aead()
	if err != nil {
		return nil, fmt.Errorf("初始化保险库加密器失败：%w", err)
	}
	if len(ciphertext) < cipher.NonceSize()+cipher.Overhead() {
		return nil, errors.New("保险库密文长度不足")
	}
	nonce := ciphertext[:cipher.NonceSize()]
	payload := ciphertext[cipher.NonceSize():]
	plaintext, err := cipher.Open(nil, nonce, payload, v.aad(taskID))
	if err != nil {
		return nil, fmt.Errorf("保险库解密失败，请检查任务归属与密钥：%w", err)
	}
	return plaintext, nil
}

func maskSecret(plaintext []byte) string {
	runes := []rune(string(plaintext))
	switch {
	case len(runes) == 0:
		return ""
	case len(runes) <= 4:
		return "****"
	default:
		return string(runes[0]) + "***" + string(runes[len(runes)-1])
	}
}
