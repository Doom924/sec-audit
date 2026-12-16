# sec-audit

`sec-audit` is a read-only Linux host security-audit utility implemented with
the Go standard library. It checks TCP listeners and their owning processes,
unusual process characteristics, selected SSH daemon settings, and permissions
on critical account and privilege files. Run it as root for the most complete
process/socket attribution and file-permission results.

## Build

```sh
make
```

The binary is written to `bin/sec-audit`.

## Run

```sh
sudo ./bin/sec-audit
sudo ./bin/sec-audit --json
sudo ./bin/sec-audit --rss-threshold-mb 1536
```

The terminal report uses `[OK]`, `[WARN]`, and `[CRIT]` levels. `--json` emits
the same findings as a JSON array, suitable for scripts and log collectors.
The command exits with status `1` if any critical finding is reported, `0`
otherwise, and `2` for command-line or output errors. Warnings do not change
the exit status.

Checks include:

- Listening IPv4/IPv6 TCP sockets, highlighting wildcard binds and associating
  socket inodes with a PID and process name when accessible.
- Processes in `D` state, processes using at least 1024 MiB RSS by default
  (configurable with `--rss-threshold-mb`), and processes whose executable is
  under `/tmp` or `/dev/shm`.
- Global `PermitRootLogin`, `PasswordAuthentication`, and `Port` directives in
  `/etc/ssh/sshd_config` (directives in `Match` blocks are ignored).
- Access modes on `/etc/shadow`, `/etc/passwd`, and `/etc/sudoers`.

The tool only reads host state; it does not change configuration or processes.
