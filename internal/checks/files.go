package checks

import (
	"fmt"
	"os"
)

type fileRule struct {
	path  string
	check func(os.FileMode) (bool, string)
}

// CheckCriticalFiles verifies access modes for common authentication and
// privilege configuration files.
func CheckCriticalFiles() ([]Finding, error) {
	rules := []fileRule{
		{
			path: "/etc/shadow",
			check: func(mode os.FileMode) (bool, string) {
				if mode.Perm()&0027 != 0 {
					return false, "group/other access is broader than expected"
				}
				return true, "permissions are restricted"
			},
		},
		{
			path: "/etc/passwd",
			check: func(mode os.FileMode) (bool, string) {
				if mode.Perm()&0022 != 0 {
					return false, "group/other write permission is enabled"
				}
				return true, "group/other write permission is disabled"
			},
		},
		{
			path:  "/etc/sudoers",
			check: checkSudoersMode,
		},
	}
	findings := make([]Finding, 0, len(rules))
	for _, rule := range rules {
		info, err := os.Stat(rule.path)
		if err != nil {
			findings = append(findings, Finding{
				Level: LevelWarn, Check: "files",
				Message: fmt.Sprintf("cannot inspect %s: %v", rule.path, err),
			})
			continue
		}
		ok, explanation := rule.check(info.Mode())
		level := LevelOK
		if !ok {
			level = LevelCrit
		}
		findings = append(findings, Finding{
			Level: level, Check: "files",
			Message: fmt.Sprintf("%s mode %04o: %s", rule.path, info.Mode().Perm(), explanation),
			Details: map[string]string{"path": rule.path, "mode": fmt.Sprintf("%04o", info.Mode().Perm())},
		})
	}
	return findings, nil
}

func checkSudoersMode(mode os.FileMode) (bool, string) {
	if mode.Perm()&(0020|0007|0111) != 0 {
		return false, "group write, other access, or execute permission is enabled"
	}
	return true, "group write, other access, and execute permissions are disabled"
}
