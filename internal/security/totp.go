package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const totpPeriodSec = 30

// GenerateTOTPSecret 生成 160-bit (20 字节) 高熵 Base32 TOTP 密钥
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// ComputeTOTP 按 RFC 6238 / RFC 4226 计算指定时间片（30s）的 6 位动态验证码
func ComputeTOTP(secret string, step int64) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
	if err != nil {
		// 兼容带 '=' 填充的 Base32 密钥
		key, err = base32.StdEncoding.DecodeString(norm)
		if err != nil {
			return "", fmt.Errorf("invalid base32 totp secret: %w", err)
		}
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", codeInt%1000000), nil
}

// VerifyTOTP 校验 6 位 TOTP 验证码：允许 ±1 个时间片时钟漂移，并严格校验 step > lastUsedStep 防止 30s 窗口内重放攻击
func VerifyTOTP(secret, code string, now time.Time, lastUsedStep int64) (bool, int64) {
	clean := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(clean) != 6 {
		return false, 0
	}
	curStep := now.Unix() / totpPeriodSec
	for delta := int64(-1); delta <= 1; delta++ {
		step := curStep + delta
		if step <= lastUsedStep {
			continue
		}
		expected, err := ComputeTOTP(secret, step)
		if err != nil {
			return false, 0
		}
		if subtle.ConstantTimeCompare([]byte(clean), []byte(expected)) == 1 {
			return true, step
		}
	}
	return false, 0
}

func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// BuildQRCodeDataURL 纯离线生成 Base64 PNG 二维码，避免把 TOTP 密钥发送给任何外部二维码网站
func BuildQRCodeDataURL(uri string) (string, error) {
	pngBytes, err := qrcode.Encode(uri, qrcode.Medium, 220)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes), nil
}

// GenerateRecoveryCodes 生成一次性应急恢复码（明文仅返回一次，落库仅保存 SHA-256 哈希）
func GenerateRecoveryCodes(n int) ([]string, string, error) {
	if n <= 0 {
		n = 8
	}
	plain := make([]string, 0, n)
	hashes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return nil, "", err
		}
		hx := strings.ToUpper(hex.EncodeToString(buf))
		code := hx[:5] + "-" + hx[5:]
		plain = append(plain, code)
		hashes = append(hashes, hashRecoveryCode(code))
	}
	raw, _ := json.Marshal(hashes)
	return plain, string(raw), nil
}

func hashRecoveryCode(code string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	sum := sha256.Sum256([]byte("ebpf-mfa-recovery:" + norm))
	return hex.EncodeToString(sum[:])
}

// ConsumeRecoveryCode 校验并立即销毁单次使用的恢复码
func ConsumeRecoveryCode(code, hashesJSON string) (bool, string) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(hashesJSON) == "" {
		return false, hashesJSON
	}
	var hashes []string
	if err := json.Unmarshal([]byte(hashesJSON), &hashes); err != nil || len(hashes) == 0 {
		return false, hashesJSON
	}
	target := hashRecoveryCode(code)
	matchedIdx := -1
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(target)) == 1 {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return false, hashesJSON
	}
	next := append(hashes[:matchedIdx], hashes[matchedIdx+1:]...)
	raw, _ := json.Marshal(next)
	return true, string(raw)
}

// EncryptSecret 使用 AES-256-GCM 加密敏感密钥（TOTP 密钥、LDAP 绑定密码、OIDC ClientSecret）
func EncryptSecret(key []byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if len(key) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func DecryptSecret(key []byte, encoded string) (string, error) {
	if strings.TrimSpace(encoded) == "" {
		return "", nil
	}
	if len(key) != 32 {
		return "", errors.New("decryption key must be 32 bytes")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
