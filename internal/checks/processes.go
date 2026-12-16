package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const bytesPerMiB = 1024 * 1024

// CheckProcesses reports processes in uninterruptible sleep, with high RSS,
// or whose executable is located in a temporary shared-memory directory.
func CheckProcesses(procRoot string, rssThresholdMB int64) ([]Finding, error) {
	if rssThresholdMB < 0 || rssThresholdMB > int64(^uint64(0)>>1)/bytesPerMiB {
		return nil, fmt.Errorf("RSS threshold must be between 0 and %d MiB", int64(^uint64(0)>>1)/bytesPerMiB)
	}
	rssThresholdBytes := rssThresholdMB * bytesPerMiB
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	unreadableStats := 0
	unreadableExecutables := 0
	for _, entry := range entries {
		pid := entry.Name()
		if !entry.IsDir() || !isNumeric(pid) {
			continue
		}
		stat, err := os.ReadFile(filepath.Join(procRoot, pid, "stat"))
		if err != nil {
			if os.IsPermission(err) {
				unreadableStats++
			}
			continue // process may exit while being inspected
		}
		state, rss, ok := parseProcessStat(string(stat))
		if !ok {
			continue
		}
		nameBytes, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		name := strings.TrimSpace(string(nameBytes))
		if name == "" {
			name = "unknown"
		}
		executable, exeErr := os.Readlink(filepath.Join(procRoot, pid, "exe"))
		if os.IsPermission(exeErr) {
			unreadableExecutables++
		}
		details := map[string]string{"pid": pid, "process": name}
		if executable != "" {
			details["executable"] = executable
		}
		if state == "D" {
			findings = append(findings, Finding{
				Level: LevelWarn, Check: "processes",
				Message: fmt.Sprintf("process %s is in uninterruptible sleep (D state)", name),
				Details: cloneDetails(details),
			})
		}
		if rss >= rssThresholdBytes {
			rssDetails := cloneDetails(details)
			rssDetails["rss_bytes"] = strconv.FormatInt(rss, 10)
			findings = append(findings, Finding{
				Level: LevelWarn, Check: "processes",
				Message: fmt.Sprintf("process %s has high RSS (%s)", name, formatBytes(rss)),
				Details: rssDetails,
			})
		}
		if isTemporaryExecutable(executable) {
			findings = append(findings, Finding{
				Level: LevelCrit, Check: "processes",
				Message: fmt.Sprintf("process %s is running from a temporary directory", name),
				Details: cloneDetails(details),
			})
		}
	}
	if len(findings) == 0 {
		findings = append(findings, Finding{Level: LevelOK, Check: "processes", Message: "no anomalous processes detected among inspected processes"})
	}
	if unreadableStats > 0 || unreadableExecutables > 0 {
		findings = append(findings, Finding{
			Level: LevelWarn, Check: "processes",
			Message: fmt.Sprintf("permission denied while inspecting %d process stat files and %d executable links", unreadableStats, unreadableExecutables),
			Details: map[string]string{
				"unreadable_stats":       strconv.Itoa(unreadableStats),
				"unreadable_executables": strconv.Itoa(unreadableExecutables),
			},
		})
	}
	return findings, nil
}

func parseProcessStat(value string) (string, int64, bool) {
	closing := strings.LastIndex(value, ")")
	if closing < 0 || closing+2 >= len(value) {
		return "", 0, false
	}
	fields := strings.Fields(value[closing+1:])
	// Remaining fields start at field 3 (state); RSS is field 24.
	if len(fields) <= 21 {
		return "", 0, false
	}
	pages, err := strconv.ParseInt(fields[21], 10, 64)
	if err != nil || pages < 0 {
		return "", 0, false
	}
	return fields[0], pages * int64(os.Getpagesize()), true
}

func isTemporaryExecutable(path string) bool {
	path = strings.TrimSuffix(path, " (deleted)")
	clean := filepath.Clean(path)
	for _, prefix := range []string{"/tmp", "/dev/shm"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func formatBytes(value int64) string {
	return fmt.Sprintf("%.1f MiB", float64(value)/bytesPerMiB)
}

func cloneDetails(details map[string]string) map[string]string {
	copy := make(map[string]string, len(details))
	for key, value := range details {
		copy[key] = value
	}
	return copy
}
