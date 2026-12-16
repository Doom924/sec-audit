package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	"sec-audit/internal/checks"
)

func main() {
	jsonOutput := flag.Bool("json", false, "write findings as JSON")
	rssThresholdMB := flag.Int64("rss-threshold-mb", 1024, "RSS warning threshold in MiB")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: sec-audit [--json] [--rss-threshold-mb <MiB>]")
		os.Exit(2)
	}
	if *rssThresholdMB < 0 || *rssThresholdMB > int64(^uint64(0)>>1)/(1024*1024) {
		fmt.Fprintln(os.Stderr, "RSS threshold must be a non-negative value that fits in bytes")
		os.Exit(2)
	}

	findings := make([]checks.Finding, 0)
	runCheck := func(name string, check func() ([]checks.Finding, error)) {
		results, err := check()
		if err != nil {
			findings = append(findings, checks.Finding{
				Level: checks.LevelWarn, Check: name,
				Message: fmt.Sprintf("check failed: %v", err),
			})
			return
		}
		findings = append(findings, results...)
	}
	runCheck("ports", func() ([]checks.Finding, error) { return checks.CheckPorts("/proc") })
	runCheck("processes", func() ([]checks.Finding, error) {
		return checks.CheckProcesses("/proc", *rssThresholdMB)
	})
	runCheck("ssh", func() ([]checks.Finding, error) { return checks.CheckSSHConfig("/etc/ssh/sshd_config") })
	runCheck("files", checks.CheckCriticalFiles)

	if *jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(findings); err != nil {
			fmt.Fprintln(os.Stderr, "cannot encode JSON:", err)
			os.Exit(2)
		}
	} else {
		printReport(findings)
	}
	for _, finding := range findings {
		if finding.Level == checks.LevelCrit {
			os.Exit(1)
		}
	}
}

func printReport(findings []checks.Finding) {
	color := isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	fmt.Println("sec-audit: Linux host security checks")
	for _, finding := range findings {
		label := "[" + string(finding.Level) + "]"
		if color {
			switch finding.Level {
			case checks.LevelOK:
				label = "\033[32m" + label + "\033[0m"
			case checks.LevelWarn:
				label = "\033[33m" + label + "\033[0m"
			case checks.LevelCrit:
				label = "\033[31m" + label + "\033[0m"
			}
		}
		fmt.Printf("%s %-9s %s\n", label, finding.Check, finding.Message)
		if len(finding.Details) > 0 {
			keys := make([]string, 0, len(finding.Details))
			for key := range finding.Details {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				fmt.Printf("    %s: %s\n", key, finding.Details[key])
			}
		}
	}
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
