package checks

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type socket struct {
	address string
	port    uint16
	inode   string
}

// CheckPorts inspects TCP listeners and associates their socket inodes with
// processes by walking /proc/<pid>/fd.
func CheckPorts(procRoot string) ([]Finding, error) {
	var sockets []socket
	var findings []Finding
	for _, name := range []string{"tcp", "tcp6"} {
		path := filepath.Join(procRoot, "net", name)
		parsed, err := readListeners(path, name == "tcp6")
		if err != nil {
			findings = append(findings, Finding{
				Level: LevelWarn, Check: "ports",
				Message: fmt.Sprintf("cannot inspect %s: %v", path, err),
			})
			continue
		}
		sockets = append(sockets, parsed...)
	}
	if len(sockets) == 0 && len(findings) == 0 {
		findings = append(findings, Finding{Level: LevelOK, Check: "ports", Message: "no TCP listeners found"})
		return findings, nil
	}

	processes := socketProcesses(procRoot)
	for _, s := range sockets {
		process := processes[s.inode]
		details := map[string]string{
			"address": s.address,
			"port":    strconv.Itoa(int(s.port)),
			"inode":   s.inode,
		}
		if process.pid != "" {
			details["pid"] = process.pid
			details["process"] = process.name
		} else {
			details["process"] = "unknown (permission denied or process exited)"
		}
		level := LevelOK
		message := fmt.Sprintf("TCP listener on %s:%d", s.address, s.port)
		if isWildcard(s.address) {
			level = LevelWarn
			message += " is bound to a wildcard address"
		}
		findings = append(findings, Finding{Level: level, Check: "ports", Message: message, Details: details})
	}
	return findings, nil
}

func readListeners(path string, ipv6 bool) ([]socket, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var result []socket
	scanner := bufio.NewScanner(file)
	scanner.Scan() // header
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[3] != "0A" { // TCP_LISTEN
			continue
		}
		address, port, err := parseProcAddress(fields[1], ipv6)
		if err != nil {
			continue
		}
		result = append(result, socket{address: address, port: port, inode: fields[9]})
	}
	if err := scanner.Err(); err != nil {
		return result, err
	}
	return result, nil
}

func parseProcAddress(value string, ipv6 bool) (string, uint16, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid proc address %q", value)
	}
	portValue, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hexBytes(parts[0])
	if err != nil {
		return "", 0, err
	}
	if ipv6 {
		if len(raw) != net.IPv6len {
			return "", 0, fmt.Errorf("invalid IPv6 address length")
		}
		// /proc/net/tcp6 prints each 32-bit word in host byte order.
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
	} else {
		if len(raw) != net.IPv4len {
			return "", 0, fmt.Errorf("invalid IPv4 address length")
		}
		for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
			raw[i], raw[j] = raw[j], raw[i]
		}
	}
	return net.IP(raw).String(), uint16(portValue), nil
}

func hexBytes(value string) ([]byte, error) {
	if len(value)%2 != 0 {
		return nil, fmt.Errorf("invalid hex value")
	}
	result := make([]byte, len(value)/2)
	for i := range result {
		n, err := strconv.ParseUint(value[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		result[i] = byte(n)
	}
	return result, nil
}

type processInfo struct {
	pid  string
	name string
}

func socketProcesses(procRoot string) map[string]processInfo {
	result := make(map[string]processInfo)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return result
	}
	for _, entry := range entries {
		if !entry.IsDir() || !isNumeric(entry.Name()) {
			continue
		}
		pid := entry.Name()
		nameBytes, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		name := strings.TrimSpace(string(nameBytes))
		fdDir := filepath.Join(procRoot, pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, exists := result[inode]; !exists {
				result[inode] = processInfo{pid: pid, name: name}
			}
		}
	}
	return result
}

func isNumeric(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isWildcard(address string) bool {
	return address == "0.0.0.0" || address == "::"
}
