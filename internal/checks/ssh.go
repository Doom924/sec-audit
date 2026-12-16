package checks

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// CheckSSHConfig checks the global directives in sshd_config. Directives
// inside Match blocks are ignored because they apply only to selected sessions.
func CheckSSHConfig(path string) ([]Finding, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	settings := make(map[string]string)
	inMatch := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			inMatch = true
			continue
		}
		if inMatch {
			continue
		}
		if len(fields) >= 2 {
			if _, exists := settings[key]; !exists {
				settings[key] = strings.Trim(fields[1], "\"'")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	findings := make([]Finding, 0, 3)
	rootLogin := strings.ToLower(settings["permitrootlogin"])
	switch rootLogin {
	case "yes":
		findings = append(findings, sshFinding(LevelCrit, "PermitRootLogin", "root SSH login is enabled", rootLogin))
	case "no", "prohibit-password", "without-password":
		findings = append(findings, sshFinding(LevelOK, "PermitRootLogin", "root SSH login is restricted", rootLogin))
	case "":
		findings = append(findings, sshFinding(LevelWarn, "PermitRootLogin", "PermitRootLogin is not explicitly configured; verify the effective sshd setting", "default"))
	default:
		findings = append(findings, sshFinding(LevelWarn, "PermitRootLogin", "unrecognized PermitRootLogin value", rootLogin))
	}

	passwordAuth := strings.ToLower(settings["passwordauthentication"])
	switch passwordAuth {
	case "yes":
		findings = append(findings, sshFinding(LevelWarn, "PasswordAuthentication", "password-based SSH authentication is enabled", passwordAuth))
	case "no":
		findings = append(findings, sshFinding(LevelOK, "PasswordAuthentication", "password-based SSH authentication is disabled", passwordAuth))
	case "":
		findings = append(findings, sshFinding(LevelWarn, "PasswordAuthentication", "PasswordAuthentication is not explicitly configured; verify the effective sshd setting", "default"))
	default:
		findings = append(findings, sshFinding(LevelWarn, "PasswordAuthentication", "unrecognized PasswordAuthentication value", passwordAuth))
	}

	port := settings["port"]
	if port == "" {
		findings = append(findings, sshFinding(LevelOK, "Port", "SSH uses the default port 22", "22"))
	} else if value, err := strconv.Atoi(port); err != nil || value < 1 || value > 65535 {
		findings = append(findings, sshFinding(LevelWarn, "Port", "invalid SSH port configured", port))
	} else if value == 22 {
		findings = append(findings, sshFinding(LevelOK, "Port", "SSH uses the standard port 22", port))
	} else {
		findings = append(findings, sshFinding(LevelWarn, "Port", fmt.Sprintf("SSH uses non-standard port %d", value), port))
	}
	return findings, nil
}

func sshFinding(level Level, directive, message, value string) Finding {
	return Finding{
		Level: level, Check: "ssh", Message: message,
		Details: map[string]string{"directive": directive, "value": value},
	}
}
