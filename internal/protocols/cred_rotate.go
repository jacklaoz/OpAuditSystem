package protocols

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"op-audit/internal/sshbastion"
	"op-audit/internal/store"

	"golang.org/x/crypto/ssh"
)

const safePassCharset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*_-+="

func GenerateStrongPassword(length int) (string, error) {
	if length < 16 {
		length = 20
	}
	out := make([]byte, length)
	max := big.NewInt(int64(len(safePassCharset)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = safePassCharset[n.Int64()]
	}
	return string(out), nil
}

// RotateAssetCredential 自动化资产凭证轮换：先在远端更新，再立即使用新凭证建立独立 SSH 连接验证通过后，才原子覆写加密凭证库
func RotateAssetCredential(
	ctx context.Context,
	st *store.Store,
	sshMgr *sshbastion.Manager,
	asset *store.SSHAsset,
	rotationType string, // password | ssh_key
	actor string,
) (*store.CredentialRotationLog, error) {
	rotType := strings.ToLower(strings.TrimSpace(rotationType))
	if rotType == "" {
		rotType = "password"
	}
	if rotType != "password" && rotType != "ssh_key" {
		return nil, fmt.Errorf("不支持的轮换类型 %q（支持 password / ssh_key）", rotType)
	}

	logRec := &store.CredentialRotationLog{
		AssetID:      asset.ID,
		AssetName:    asset.Name,
		Host:         asset.Host,
		RemoteUser:   asset.Username,
		RotationType: rotType,
		ExecutedBy:   actor,
		ExecutedAt:   time.Now(),
	}
	recordFail := func(msg string) (*store.CredentialRotationLog, error) {
		logRec.Status = "failed"
		logRec.Message = msg
		_ = st.CreateCredentialRotationLog(logRec)
		return logRec, errors.New(msg)
	}

	opCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	// 1. 使用当前托管凭证连入目标主机（支持 Agent 反向隧道）
	cli, _, err := sshMgr.DialAssetSSH(opCtx, asset)
	if err != nil {
		return recordFail("连接目标主机失败: " + err.Error())
	}
	defer cli.Close()

	var newAuthType, newSecret string
	var summary string

	if rotType == "password" {
		newPass, err := GenerateStrongPassword(20)
		if err != nil {
			return recordFail("生成强随机密码失败: " + err.Error())
		}
		sess, err := cli.NewSession()
		if err != nil {
			return recordFail("创建远端会话失败: " + err.Error())
		}
		// 通过 stdin 传入 user:newpass 给 chpasswd，严禁将明文密码出现在命令行参数或 ps 列表中
		sess.Stdin = strings.NewReader(fmt.Sprintf("%s:%s\n", asset.Username, newPass))
		var errOut bytes.Buffer
		sess.Stderr = &errOut
		runErr := sess.Run("chpasswd")
		_ = sess.Close()
		if runErr != nil {
			return recordFail(fmt.Sprintf("远端执行 chpasswd 失败: %v (%s)", runErr, strings.TrimSpace(errOut.String())))
		}
		newAuthType = store.SSHAuthPassword
		newSecret = newPass
		summary = "已生成 20 位强随机密码、远端 chpasswd 更新并完成新密码二次登录校验"
	} else {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return recordFail("生成 Ed25519 密钥对失败: " + err.Error())
		}
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			return recordFail("编码 SSH 公钥失败: " + err.Error())
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return recordFail("编码私钥失败: " + err.Error())
		}
		privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
		pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " ebpf-rotated-" + time.Now().Format("20060102")

		sess, err := cli.NewSession()
		if err != nil {
			return recordFail("创建远端会话失败: " + err.Error())
		}
		sess.Stdin = strings.NewReader(pubLine + "\n")
		var errOut bytes.Buffer
		sess.Stderr = &errOut
		runErr := sess.Run("mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys")
		_ = sess.Close()
		if runErr != nil {
			return recordFail(fmt.Sprintf("写入远端 authorized_keys 失败: %v (%s)", runErr, strings.TrimSpace(errOut.String())))
		}
		newAuthType = store.SSHAuthPrivateKey
		newSecret = privPEM
		summary = "已生成新 Ed25519 密钥对、下发公钥并完成新私钥独立登录校验 (" + ssh.FingerprintSHA256(sshPub) + ")"
	}

	// 2. 原子校验：立即用【新凭证】发起第二次独立 SSH 握手验证，验证通过才更新数据库！
	verifyCli, vErr := sshMgr.DialWithCustomCredentials(opCtx, asset, newAuthType, newSecret, "")
	if vErr != nil {
		return recordFail("远端已变更但新凭证登录回验失败（数据库原凭证已保留以防失联）: " + vErr.Error())
	}
	_ = verifyCli.Close()

	// 3. AES-256-GCM 加密新凭证并原子落库
	encNew, err := sshMgr.Encrypt(newSecret)
	newSecret = ""
	if err != nil {
		return recordFail("加密新凭证失败: " + err.Error())
	}
	if _, err := st.UpdateSSHAsset(asset.ID, map[string]any{
		"auth_type":            newAuthType,
		"encrypted_secret":     encNew,
		"encrypted_passphrase": "",
	}); err != nil {
		return recordFail("更新数据库托管凭证失败: " + err.Error())
	}

	logRec.Status = "success"
	logRec.Message = summary
	_ = st.CreateCredentialRotationLog(logRec)
	return logRec, nil
}
