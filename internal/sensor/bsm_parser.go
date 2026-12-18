package sensor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"op-audit/internal/rules"
)

// OpenBSM Token IDs (<bsm/audit_record.h>, Big-Endian)
const (
	bsmTokTrailer     byte = 0x13
	bsmTokHeader32    byte = 0x14
	bsmTokHeader32Ex  byte = 0x15
	bsmTokPath        byte = 0x23
	bsmTokSubject32   byte = 0x24
	bsmTokProcess32   byte = 0x26
	bsmTokReturn32    byte = 0x27
	bsmTokText        byte = 0x28
	bsmTokArg32       byte = 0x2d
	bsmTokSeq         byte = 0x2f
	bsmTokExecArgs    byte = 0x3c
	bsmTokExecEnv     byte = 0x3d
	bsmTokAttr32      byte = 0x3e
	bsmTokZoneName    byte = 0x60
	bsmTokArg64       byte = 0x71
	bsmTokReturn64    byte = 0x72
	bsmTokAttr64      byte = 0x73
	bsmTokHeader64    byte = 0x74
	bsmTokSubject64   byte = 0x75
	bsmTokProcess64   byte = 0x76
	bsmTokSubject32Ex byte = 0x77
	bsmTokHeader64Ex  byte = 0x79
	bsmTokSubject64Ex byte = 0x7a

	bsmAddrIPv4 uint32 = 4
	bsmAddrIPv6 uint32 = 16

	maxBSMRecordBytes = 1 << 20 // 1MB 上限，防恶意畸形长度 OOM
)

// OpenBSM Audit Event IDs (<bsm/audit_kevents.h>)
const (
	AUEUnlink     uint16 = 10
	AUEExecve     uint16 = 23
	AUERename     uint16 = 42
	AUEOpenW      uint16 = 74
	AUEOpenWC     uint16 = 75
	AUEOpenWT     uint16 = 76
	AUEOpenWTC    uint16 = 77
	AUEOpenRW     uint16 = 78
	AUEOpenRWC    uint16 = 79
	AUEOpenRWT    uint16 = 80
	AUEOpenRWTC   uint16 = 81
	AUERmdir      uint16 = 137
	AUEOpenatW    uint16 = 43101
	AUEOpenatWC   uint16 = 43102
	AUEOpenatWT   uint16 = 43103
	AUEOpenatWTC  uint16 = 43104
	AUEOpenatRW   uint16 = 43105
	AUEOpenatRWC  uint16 = 43106
	AUEOpenatRWT  uint16 = 43107
	AUEOpenatRWTC uint16 = 43108
	AUERenameat   uint16 = 43117
	AUEUnlinkat   uint16 = 43118
	AUEFexecve    uint16 = 43123
)

// BSMRecord 表示解析后的单条 FreeBSD OpenBSM 审计事件
type BSMRecord struct {
	EventType uint16
	Timestamp time.Time
	AuditUID  uint32 // 等价于 Linux loginuid
	EUID      uint32
	RUID      uint32
	PID       uint32
	SessionID uint32
	Paths     []string
	ExecArgs  []string
	Texts     []string
	ReturnErr byte
}

func isBSMHeaderToken(tok byte) bool {
	return tok == bsmTokHeader32 || tok == bsmTokHeader32Ex || tok == bsmTokHeader64 || tok == bsmTokHeader64Ex
}

// ReadNextBSMRecord 从 /dev/auditpipe 二进制流中同步帧头并读取一条完整 BSM 记录
func ReadNextBSMRecord(r *bufio.Reader) (*BSMRecord, error) {
	for {
		tok, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if !isBSMHeaderToken(tok) {
			continue
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		recLen := binary.BigEndian.Uint32(lenBuf[:])
		if recLen < 18 || recLen > maxBSMRecordBytes {
			continue
		}
		raw := make([]byte, recLen)
		raw[0] = tok
		copy(raw[1:5], lenBuf[:])
		if _, err := io.ReadFull(r, raw[5:]); err != nil {
			return nil, err
		}
		rec, err := ParseBSMRecord(raw)
		if err != nil {
			continue
		}
		return rec, nil
	}
}

// ParseBSMRecord 纯 Go 解析单条大端 OpenBSM 二进制审计记录（零 CGO，带严格越界检查）
func ParseBSMRecord(raw []byte) (*BSMRecord, error) {
	if len(raw) < 18 {
		return nil, errors.New("bsm record too short")
	}
	rec := &BSMRecord{}
	pos := 0

	// 1. 解析 Header Token
	hdrTok := raw[0]
	if !isBSMHeaderToken(hdrTok) {
		return nil, fmt.Errorf("unexpected header token 0x%02x", hdrTok)
	}
	recLen := int(binary.BigEndian.Uint32(raw[1:5]))
	if recLen < 18 || recLen > len(raw) {
		recLen = len(raw)
	}
	// raw[5] = version
	rec.EventType = binary.BigEndian.Uint16(raw[6:8])
	// raw[8:10] = modifier
	pos = 10

	switch hdrTok {
	case bsmTokHeader32:
		if pos+8 > recLen {
			return nil, errors.New("truncated header32")
		}
		sec := int64(binary.BigEndian.Uint32(raw[pos : pos+4]))
		msec := int64(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
		rec.Timestamp = time.Unix(sec, msec*int64(time.Millisecond))
		pos += 8

	case bsmTokHeader32Ex:
		if pos+4 > recLen {
			return nil, errors.New("truncated header32_ex addr_type")
		}
		addrType := binary.BigEndian.Uint32(raw[pos : pos+4])
		addrLen := bsmAddrLen(addrType)
		pos += 4 + addrLen
		if pos+8 > recLen {
			return nil, errors.New("truncated header32_ex time")
		}
		sec := int64(binary.BigEndian.Uint32(raw[pos : pos+4]))
		msec := int64(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
		rec.Timestamp = time.Unix(sec, msec*int64(time.Millisecond))
		pos += 8

	case bsmTokHeader64:
		if pos+16 > recLen {
			return nil, errors.New("truncated header64")
		}
		sec := int64(binary.BigEndian.Uint64(raw[pos : pos+8]))
		msec := int64(binary.BigEndian.Uint64(raw[pos+8 : pos+16]))
		rec.Timestamp = time.Unix(sec, msec*int64(time.Millisecond))
		pos += 16

	case bsmTokHeader64Ex:
		if pos+4 > recLen {
			return nil, errors.New("truncated header64_ex addr_type")
		}
		addrType := binary.BigEndian.Uint32(raw[pos : pos+4])
		addrLen := bsmAddrLen(addrType)
		pos += 4 + addrLen
		if pos+16 > recLen {
			return nil, errors.New("truncated header64_ex time")
		}
		sec := int64(binary.BigEndian.Uint64(raw[pos : pos+8]))
		msec := int64(binary.BigEndian.Uint64(raw[pos+8 : pos+16]))
		rec.Timestamp = time.Unix(sec, msec*int64(time.Millisecond))
		pos += 16
	}

	// 2. 逐个解析后续 Token
	for pos < recLen {
		tok := raw[pos]
		pos++
		switch tok {
		case bsmTokTrailer:
			return rec, nil

		case bsmTokPath:
			s, next, ok := readBSMString16(raw, pos, recLen)
			if !ok {
				return rec, nil
			}
			if s != "" {
				rec.Paths = append(rec.Paths, s)
			}
			pos = next

		case bsmTokText, bsmTokZoneName:
			s, next, ok := readBSMString16(raw, pos, recLen)
			if !ok {
				return rec, nil
			}
			if s != "" {
				rec.Texts = append(rec.Texts, s)
			}
			pos = next

		case bsmTokExecArgs:
			args, next, ok := readBSMStringArray(raw, pos, recLen)
			if !ok {
				return rec, nil
			}
			rec.ExecArgs = append(rec.ExecArgs, args...)
			pos = next

		case bsmTokExecEnv:
			_, next, ok := readBSMStringArray(raw, pos, recLen)
			if !ok {
				return rec, nil
			}
			pos = next

		case bsmTokSubject32:
			if pos+36 > recLen {
				return rec, nil
			}
			parseSubjectFixed(rec, raw[pos:pos+28])
			pos += 36 // 7*4 + 4(port) + 4(addr)

		case bsmTokSubject64:
			if pos+40 > recLen {
				return rec, nil
			}
			parseSubjectFixed(rec, raw[pos:pos+28])
			pos += 40 // 7*4 + 8(port) + 4(addr)

		case bsmTokSubject32Ex:
			if pos+36 > recLen {
				return rec, nil
			}
			parseSubjectFixed(rec, raw[pos:pos+28])
			addrType := binary.BigEndian.Uint32(raw[pos+32 : pos+36])
			pos += 36 + bsmAddrLen(addrType)

		case bsmTokSubject64Ex:
			if pos+40 > recLen {
				return rec, nil
			}
			parseSubjectFixed(rec, raw[pos:pos+28])
			addrType := binary.BigEndian.Uint32(raw[pos+36 : pos+40])
			pos += 40 + bsmAddrLen(addrType)

		case bsmTokReturn32:
			if pos+5 > recLen {
				return rec, nil
			}
			rec.ReturnErr = raw[pos]
			pos += 5

		case bsmTokReturn64:
			if pos+9 > recLen {
				return rec, nil
			}
			rec.ReturnErr = raw[pos]
			pos += 9

		case bsmTokArg32:
			if pos+5 > recLen {
				return rec, nil
			}
			pos += 5
			_, next, ok := readBSMString16(raw, pos, recLen)
			if !ok {
				return rec, nil
			}
			pos = next

		case bsmTokArg64:
			if pos+9 > recLen {
				return rec, nil
			}
			pos += 9
			_, next, ok := readBSMString16(raw, pos, recLen)
			if !ok {
				return rec, nil
			}
			pos = next

		case bsmTokAttr32:
			pos += 28
		case bsmTokAttr64:
			pos += 36
		case bsmTokProcess32:
			pos += 36
		case bsmTokProcess64:
			pos += 40
		case bsmTokSeq:
			pos += 4
		default:
			// 遇到未知可选扩展 Token 时安全停止当前记录内继续扫描，由外层 recLen 精确对齐下一条记录
			return rec, nil
		}
	}
	return rec, nil
}

func bsmAddrLen(addrType uint32) int {
	if addrType == bsmAddrIPv6 {
		return 16
	}
	return 4
}

func parseSubjectFixed(rec *BSMRecord, b []byte) {
	rec.AuditUID = binary.BigEndian.Uint32(b[0:4])
	rec.EUID = binary.BigEndian.Uint32(b[4:8])
	rec.RUID = binary.BigEndian.Uint32(b[12:16])
	rec.PID = binary.BigEndian.Uint32(b[20:24])
	rec.SessionID = binary.BigEndian.Uint32(b[24:28])
}

func readBSMString16(raw []byte, pos, limit int) (string, int, bool) {
	if pos+2 > limit {
		return "", pos, false
	}
	n := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if n < 0 || pos+n > limit {
		return "", pos, false
	}
	s := string(bytes.TrimRight(raw[pos:pos+n], "\x00"))
	return s, pos + n, true
}

func readBSMStringArray(raw []byte, pos, limit int) ([]string, int, bool) {
	if pos+4 > limit {
		return nil, pos, false
	}
	count := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if count < 0 || count > 2048 {
		return nil, pos, false
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		idx := bytes.IndexByte(raw[pos:limit], 0)
		if idx < 0 {
			return out, limit, false
		}
		out = append(out, string(raw[pos:pos+idx]))
		pos += idx + 1
	}
	return out, pos, true
}

// bsmEventToVFSOpMask 将 FreeBSD OpenBSM 文件操作事件映射为 rules.yaml 统一的 VFSOp* 位掩码
func bsmEventToVFSOpMask(evType uint16) uint8 {
	switch evType {
	case AUEUnlink, AUEUnlinkat, AUERmdir:
		return rules.VFSOpUnlink
	case AUERename, AUERenameat:
		return rules.VFSOpRename
	case AUEOpenW, AUEOpenWC, AUEOpenWT, AUEOpenWTC,
		AUEOpenRW, AUEOpenRWC, AUEOpenRWT, AUEOpenRWTC,
		AUEOpenatW, AUEOpenatWC, AUEOpenatWT, AUEOpenatWTC,
		AUEOpenatRW, AUEOpenatRWC, AUEOpenatRWT, AUEOpenatRWTC:
		return rules.VFSOpWrite
	default:
		return 0
	}
}

// EvaluateBSMRecord 将解析后的 FreeBSD OpenBSM 事件送入统一 rules.yaml 规则引擎并转换为跨平台 sensor.Event
func EvaluateBSMRecord(rec *BSMRecord, matcher *RuleMatcher) (*Event, bool) {
	if rec == nil || matcher == nil {
		return nil, false
	}
	tsNs := uint64(time.Now().UnixNano())
	if !rec.Timestamp.IsZero() && rec.Timestamp.Unix() > 0 {
		tsNs = uint64(rec.Timestamp.UnixNano())
	}
	loginUID := rec.AuditUID
	if loginUID == 0xffffffff {
		loginUID = rec.RUID
	}

	// 1. execve / fexecve 进程执行审计
	if rec.EventType == AUEExecve || rec.EventType == AUEFexecve {
		binPath := ""
		if len(rec.Paths) > 0 {
			binPath = rec.Paths[0]
		} else if len(rec.ExecArgs) > 0 {
			binPath = rec.ExecArgs[0]
		}
		argv := rec.ExecArgs
		if len(argv) == 0 && binPath != "" {
			argv = []string{binPath}
		}
		hit, ok := matcher.EvaluateExec(binPath, argv, "", filepath.Base(binPath), SourceBSDAuditPipe)
		if !ok {
			return nil, false
		}
		evType := EventCmdAlert
		if hit.Action == rules.ActionKill {
			evType = EventCmdBlock
		}
		return &Event{
			TsNs:     tsNs,
			Type:     evType,
			Pid:      rec.PID,
			LoginUID: loginUID,
			TTYName:  "auditpipe",
			Cmd:      &hit,
		}, true
	}

	// 2. 敏感文件写入 / 删除 / 重命名 VFS 审计
	if opMask := bsmEventToVFSOpMask(rec.EventType); opMask != 0 {
		for _, p := range rec.Paths {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			hit, ok := matcher.EvaluateVFS(opMask, p, "auditpipe", SourceBSDAuditPipe)
			if !ok {
				continue
			}
			evType := EventVFSAlert
			if hit.Action == rules.ActionKill {
				evType = EventVFSBlock
			}
			return &Event{
				TsNs:     tsNs,
				Type:     evType,
				Pid:      rec.PID,
				LoginUID: loginUID,
				TTYName:  "auditpipe",
				Cmd:      &hit,
			}, true
		}
	}
	return nil, false
}
