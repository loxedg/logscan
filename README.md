# logscan

A local SSH and web access log analyzer. It highlights indicators for review; it does not prove an attack or compromise. Check every finding against the original logs.

## Build and test
Requirements: a C++17 compiler and CMake 3.16 or newer. From the project root:

```sh
cmake -S . -B build
cmake --build build --config Release
cmake -E chdir build ctest -C Release --output-on-failure
```

On Windows with Visual Studio, the executable is typically `build\Release\logscan.exe`. With single-config generators it is usually `build/logscan` (or `build\logscan.exe` on Windows).

## Quick start
The examples below use the Windows Visual Studio build. Substitute `./build/logscan` on Unix with a single-config generator.

```bat
build\Release\logscan.exe --demo
build\Release\logscan.exe --help
build\Release\logscan.exe "auth.log" "access.log" --json report.json
```

Replace the sample paths with readable log files. The JSON path is overwritten if it exists; choose a separate output file and keep backups. Do not use an input file as output, including a file supplied through standard input.

Use `-` as a file argument to read standard input, for example `type auth.log | build\Release\logscan.exe -` in cmd. On Unix: `cat auth.log | ./build/logscan -`.

## Options and exit status
`--threshold N` sets failed logins for an alert (default 5); `--window N` sets the window in seconds (300); `--max404 N` sets the 404 threshold (20).
`--syslog-year N` selects the year for yearless syslog timestamps (default 2000). N must be an integer from 1 to 9999.

Threshold, window and max404 values  must be integers from 1 to 1000000. `--ignore IP` excludes an address and can be repeated. `--json FILE` writes a JSON report.

Exit status: 0 means no findings (or help), 1 means findings, and 2 means an error. Redirected output has no ANSI color; set `NO_COLOR` to disable color in a terminal.

## Input and interpretation
The parser targets OpenSSH `sshd` messages and common/combined web access logs with a bracketed timestamp, quoted request, and status. Other formats may be skipped or only partly understood.

Findings are heuristic: repeated SSH failures, a later accepted login for the same address and user, 404 bursts, and URL or user-agent signatures. A finding is not proof of compromise; no findings do not prove safety.

Yearless syslog timestamps use `--syslog-year N` (default 2000); year rollover is not inferred. Split logs by year and avoid mixing hosts or time zones in one run. Repeated-message summaries are assigned the summary timestamp, not individual event times.

Per run, input is limited to 1 MiB per line, 64 MiB and 200,000 nonempty lines total, 200,000 expanded SSH failures, and 10,000 repetitions per summary. Exceeding a limit is an error, not a partial report. For large logs, use batches with overlapping windows and account for duplicate results. Reports may contain addresses and usernames; protect them like the logs.

## Testing and screenshots
See [TESTING.md](TESTING.md) for test results, data sources, and validation limits.

Built-in demo (synthetic input):

![Demo output](demo.png)

Command-line help:

![Command-line help](help.png)