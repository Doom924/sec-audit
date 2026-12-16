package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseProcAddress(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		ipv6    bool
		address string
		port    uint16
	}{
		{name: "IPv4 wildcard", value: "00000000:0016", address: "0.0.0.0", port: 22},
		{name: "IPv6 wildcard", value: "00000000000000000000000000000000:01BB", ipv6: true, address: "::", port: 443},
		{name: "IPv6 loopback", value: "00000000000000000000000001000000:0050", ipv6: true, address: "::1", port: 80},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			address, port, err := parseProcAddress(test.value, test.ipv6)
			if err != nil {
				t.Fatal(err)
			}
			if address != test.address || port != test.port {
				t.Fatalf("got %s:%d, want %s:%d", address, port, test.address, test.port)
			}
		})
	}
}

func TestParseProcessStatWithParenthesesInName(t *testing.T) {
	// Field 24 (RSS pages) follows the process state and 21 other fields.
	stat := "42 (worker (pool)) D"
	for i := 0; i < 20; i++ {
		stat += " 0"
	}
	stat += " 7"
	state, rss, ok := parseProcessStat(stat)
	if !ok {
		t.Fatal("expected process stat to parse")
	}
	if state != "D" || rss != 7*int64(os.Getpagesize()) {
		t.Fatalf("got state=%q rss=%d", state, rss)
	}
}

func TestIsTemporaryExecutable(t *testing.T) {
	for _, path := range []string{"/tmp/tool", "/dev/shm/payload", "/tmp/removed (deleted)"} {
		if !isTemporaryExecutable(path) {
			t.Errorf("%q should be considered temporary", path)
		}
	}
	for _, path := range []string{"/var/tmp/tool", "/tmp-other/tool", "/usr/bin/tool"} {
		if isTemporaryExecutable(path) {
			t.Errorf("%q should not be considered temporary", path)
		}
	}
}

func TestCheckSudoersMode(t *testing.T) {
	tests := []struct {
		name string
		mode os.FileMode
		ok   bool
	}{
		{name: "standard 0440", mode: 0440, ok: true},
		{name: "owner read only", mode: 0400, ok: true},
		{name: "group write", mode: 0460, ok: false},
		{name: "other read", mode: 0444, ok: false},
		{name: "owner execute", mode: 0540, ok: false},
		{name: "group execute", mode: 0450, ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ok, _ := checkSudoersMode(test.mode)
			if ok != test.ok {
				t.Fatalf("checkSudoersMode(%04o) = %t, want %t", test.mode, ok, test.ok)
			}
		})
	}
}

func TestCheckProcessesRSSThreshold(t *testing.T) {
	procRoot := t.TempDir()
	processDir := filepath.Join(procRoot, "123")
	if err := os.Mkdir(processDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(processDir, "comm"), []byte("test-process\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rssPages := 2 * bytesPerMiB / int64(os.Getpagesize())
	fields := make([]string, 22)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[21] = strconv.FormatInt(rssPages, 10)
	stat := fmt.Sprintf("123 (test-process) %s", strings.Join(fields, " "))
	if err := os.WriteFile(filepath.Join(processDir, "stat"), []byte(stat), 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := CheckProcesses(procRoot, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFindingMessage(findings, "has high RSS") {
		t.Fatalf("expected 2 MiB process to exceed 1 MiB threshold: %+v", findings)
	}

	findings, err = CheckProcesses(procRoot, 3)
	if err != nil {
		t.Fatal(err)
	}
	if hasFindingMessage(findings, "has high RSS") {
		t.Fatalf("expected 2 MiB process to stay below 3 MiB threshold: %+v", findings)
	}
}

func hasFindingMessage(findings []Finding, fragment string) bool {
	for _, finding := range findings {
		if strings.Contains(finding.Message, fragment) {
			return true
		}
	}
	return false
}

func TestCheckSSHConfigIgnoresMatchDirectives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	config := "PermitRootLogin no\nPasswordAuthentication no\nPort 2222\nMatch User guest\n  PermitRootLogin yes\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckSSHConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3", len(findings))
	}
	for _, finding := range findings {
		if finding.Level == LevelCrit {
			t.Errorf("Match block unexpectedly affected global configuration: %+v", finding)
		}
	}
}
