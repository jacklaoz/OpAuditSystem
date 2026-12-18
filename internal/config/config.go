package config

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ParseFile 读取 .conf (key = value) 或 .yaml/.yml 配置文件，返回规范化后的 key -> value 映射。
// 键名自动归一化为小写并将下划线 '_' 转为中划线 '-'（如 server_url 与 server-url 等价）。
func ParseFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yaml" || ext == ".yml" {
		return parseYAML(data)
	}
	return parseConf(data)
}

func normalizeKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	return strings.ReplaceAll(k, "_", "-")
}

func parseYAML(data []byte) (map[string]string, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if v == nil {
			continue
		}
		nk := normalizeKey(k)
		if nk == "" {
			continue
		}
		out[nk] = fmt.Sprintf("%v", v)
	}
	return out, nil
}

func parseConf(data []byte) (map[string]string, error) {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// 允许可选 INI [section] 段落头（如 [server] / [agent]）
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			continue
		}

		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			return nil, fmt.Errorf("line %d: expected 'key = value', got %q", lineNo, line)
		}

		key := normalizeKey(line[:idx])
		if key == "" {
			return nil, fmt.Errorf("line %d: empty key", lineNo)
		}

		val, err := parseConfValue(strings.TrimSpace(line[idx+1:]))
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// parseConfValue 支持单/双引号包裹值及无引号值的行尾注释剥离
func parseConfValue(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	quote := raw[0]
	if quote == '"' || quote == '\'' {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(raw); i++ {
			ch := raw[i]
			if escaped {
				switch ch {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if quote == '"' && ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				rest := strings.TrimSpace(raw[i+1:])
				if rest != "" && !strings.HasPrefix(rest, "#") && !strings.HasPrefix(rest, ";") {
					return "", fmt.Errorf("unexpected trailing characters %q after closing quote", rest)
				}
				return b.String(), nil
			}
			b.WriteByte(ch)
		}
		return "", fmt.Errorf("unterminated quoted value")
	}

	// 无引号值：剥离空白后的 # 或 ; 行尾注释
	for i := 0; i < len(raw); i++ {
		if (raw[i] == '#' || raw[i] == ';') && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i]), nil
		}
	}
	return strings.TrimSpace(raw), nil
}

// ApplyToFlagSet 将配置文件中的键值注入 FlagSet，优先级：命令行显式参数 > 配置文件 > 环境变量/默认值。
func ApplyToFlagSet(fs *flag.FlagSet, path string) error {
	kv, err := ParseFile(path)
	if err != nil {
		return err
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	for k, v := range kv {
		if k == "c" || k == "config" {
			continue
		}
		f := fs.Lookup(k)
		if f == nil {
			return fmt.Errorf("unknown config option %q in %s", k, path)
		}
		if explicit[k] {
			continue
		}
		if err := fs.Set(k, v); err != nil {
			return fmt.Errorf("invalid value for %q (%q) in %s: %w", k, v, path, err)
		}
	}
	return nil
}
