package nuclei

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"

	"dddd-next/internal/types"
)

// assessSpringEnv uses only the matched response; it never validates exposed
// credentials against a service. Unreadable evidence retains the template tier.
func assessSpringEnv(f *types.Finding) {
	switch f.ID {
	case "springboot-env", "springboot-env-all-check", "hikivision-env":
	default:
		return
	}
	assessed := false
	defer func() {
		if !assessed {
			f.Detail = strings.TrimSpace(f.Detail + " 环境响应缺失、不完整或格式无法识别，沿用模板等级")
		}
	}()
	body := f.Response
	if strings.HasPrefix(body, "HTTP/") {
		// Nuclei records a decoded body with the original transport headers.
		// Reapplying Transfer-Encoding would reject valid chunked responses.
		header, payload, ok := strings.Cut(body, "\r\n\r\n")
		if !ok {
			header, payload, ok = strings.Cut(body, "\n\n")
		}
		status := strings.Fields(header)
		if !ok || len(status) < 2 || status[1] != "200" {
			return
		}
		body = payload
	}
	var root map[string]any
	if json.Unmarshal([]byte(body), &root) != nil {
		return
	}
	var groups []map[string]any
	if sources, ok := root["propertySources"].([]any); ok {
		for _, source := range sources {
			entry, ok := source.(map[string]any)
			if !ok {
				return
			}
			props, ok := entry["properties"].(map[string]any)
			if !ok {
				return
			}
			groups = append(groups, props)
		}
	} else {
		// Spring Boot 1.x groups properties directly under the source name.
		for _, source := range root {
			if props, ok := source.(map[string]any); ok {
				groups = append(groups, props)
			}
		}
	}
	if len(groups) == 0 {
		return
	}
	secrets, configuration := map[string]bool{}, map[string]bool{}
	for _, props := range groups {
		for key, value := range props {
			if wrapper, ok := value.(map[string]any); ok {
				var present bool
				value, present = wrapper["value"]
				if !present {
					return
				}
			}
			text, ok := value.(string)
			if number, numeric := value.(float64); numeric {
				text, ok = fmt.Sprint(number), true
			}
			if !ok || !springEnvValueVisible(text) {
				continue
			}
			// POSIX PWD/OLDPWD are directory paths, not password aliases.
			if key == "PWD" || key == "OLDPWD" {
				configuration[key] = true
				continue
			}
			name := strings.Map(func(r rune) rune {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					return unicode.ToLower(r)
				}
				return -1
			}, key)
			if springEnvSecretName(name) || springEnvURLHasSecret(text) {
				secrets[key] = true
			} else {
				for _, suffix := range []string{"username", "user", "host", "hostname", "serveraddr", "address", "ip", "url", "uri", "userhome", "userdir", "javaclasspath"} {
					if strings.HasSuffix(name, suffix) {
						configuration[key] = true
						break
					}
				}
			}
		}
	}
	assessed = true
	f.Severity = types.SeverityLow
	reason := "环境端点暴露；未识别到明文凭据或敏感连接配置"
	if len(secrets) > 0 {
		f.Severity = types.SeverityHigh
		reason = "明文敏感字段暴露（未验证凭据有效性）: " + springEnvFieldNames(secrets)
	} else if len(configuration) > 0 {
		f.Severity = types.SeverityMedium
		reason = "敏感环境配置暴露: " + springEnvFieldNames(configuration)
	}
	f.Detail = strings.TrimSpace(f.Detail + " " + reason)
}

func springEnvSecretName(name string) bool {
	for _, suffix := range []string{"password", "passwd", "pwd", "secret", "token", "credential", "credentials", "apikey", "accesskey", "privatekey", "aeskey", "encryptionkey", "signingkey"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func springEnvValueVisible(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.Trim(value, "*•") == "" || (strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}")) {
		return false
	}
	switch strings.ToLower(value) {
	case "null", "<null>", "redacted", "[redacted]", "<redacted>", "[hidden]":
		return false
	}
	return true
}

func springEnvURLHasSecret(value string) bool {
	u, err := url.Parse(strings.TrimPrefix(value, "jdbc:"))
	if err != nil || u.Scheme == "" {
		return false
	}
	if password, ok := u.User.Password(); ok && springEnvValueVisible(password) {
		return true
	}
	for key, values := range u.Query() {
		if !springEnvSecretName(strings.ToLower(key)) {
			continue
		}
		for _, value := range values {
			if springEnvValueVisible(value) {
				return true
			}
		}
	}
	return false
}

func springEnvFieldNames(fields map[string]bool) string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, fmt.Sprintf("%q", key))
	}
	sort.Strings(keys)
	if len(keys) > 5 {
		keys = append(keys[:5], fmt.Sprintf("另有 %d 项", len(keys)-5))
	}
	return strings.Join(keys, ", ")
}
