# logscan

A C++17 command-line tool for reviewing local OpenSSH and HTTP access logs. It reports bursts of failures, successful logins after repeated failures, unusual request patterns and bursts of HTTP 404s. Each finding is a lead to check against the original records. **Detection precision and recall have not been validated.**

## Build and run

Use CMake 3.16 or newer and a C++17 compiler. Python 3.8+ enables the CLI integration tests. The executable has no Python dependency.

```sh
cmake -S . -B cmake-build -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build --config Release
cmake -E chdir cmake-build ctest -C Release --output-on-failure
```

With Visual Studio on Windows, run these commands from the project root. With a single-configuration generator on Unix, use `./cmake-build/logscan` in place of `cmake-build\Release\logscan.exe`.

```bat
cmake-build\Release\logscan.exe --demo
cmake-build\Release\logscan.exe --help
cmake-build\Release\logscan.exe --json review.json auth.log access.log
cmake-build\Release\logscan.exe --syslog-year 2025 --syslog-rollover december.log january.log
type access.log | cmake-build\Release\logscan.exe -
```

Use real file paths and a **new** JSON filename. `--demo` runs separately from file inputs. The example produces five findings and exits with code 1.

![Report on 40 synthetic log lines, including a login after five failures](demo.png)

## Options and exit codes

| Option | Meaning | Default |
| --- | --- | --- |
| `--threshold N` | Minimum SSH failures in a window | 5 |
| `--window N` | Sliding window in seconds | 300 |
| `--max404 N` | Minimum HTTP 404s in a window | 20 |
| `--syslog-year N` | Base year for timestamps without a year, from 1 to 9999 | 2000 |
| `--syslog-rollover` | Advance a year on an ordered December to January transition. Requires an explicit base year. | Off |
| `--ignore HOST` | Exclude one IP or web hostname from analysis. Repeat for additional hosts. | None |
| `--json FILE` | Write one report to a new file | Off |
| `--demo` | Analyze the built-in synthetic example | Off |
| `-h`, `--help` | Show usage | |

The first three options accept decimal integers from 1 to 1,000,000. Only `--ignore` can be repeated. Use `-` once for standard input and `--` before positional filenames that begin with a dash. Use `./-name` for an output filename beginning with a dash.

| Exit | Meaning |
| --- | --- |
| 0 | No findings in recognized records, or help |
| 1 | One or more findings |
| 2 | Invalid arguments, no recognized records, read/write error, resource limit or invalid rollover order |

Check the **unrecognized** count even on exit 0. Empty or wholly unrecognized input now exits 2. The CLI writes diagnostics to stderr and omits ANSI colors when redirected or when `NO_COLOR` is set.

## Reading the report

- **SSH failure burst (HIGH)** counts failures from one client IP against one logged server, across usernames. The peak includes both ends of the window. The listed users and failure total cover the whole group.
- **SSH login after repeated failures (CRITICAL)** requires the threshold for the same server, client IP and case-sensitive username in `[login - window, login)`. All failures in the login second are excluded. Only the earliest qualifying login per client and server is shown. Confirm who signed in before drawing conclusions.
- **Web request indicators (HIGH)** match selected URL, User-Agent and header patterns. A matched request counts at most once per category. The 2xx count gives context and never raises severity. A redirect, a custom error page or a successful response alone cannot establish what the server returned.
- **HTTP 404 burst (MEDIUM)** counts responses per client, including repeated requests for the same path. Broken links and legitimate crawlers can cause a burst.

### Time and year boundaries

Classic syslog omits the year and zone. By default logscan uses a fixed year, even if December is followed by January. It warns on that transition. A fixed year can miss cross-year bursts or combine records from different years.

Use `--syslog-year 2025 --syslog-rollover` **only** if each server's first yearless record belongs to 2025, the records are in chronological order, and every year change is visible as December followed by January. The clock is separate for each logged server and continues across files in argument order. Each such transition advances exactly one year. A different backward time step or advancing beyond 9999 stops the run with exit 2 before a report is written.

Valid yearless sshd records, including non-authentication messages and excluded clients, advance the clock. Explicitly dated records and web records do not advance it. A missing server name shares one unnamed group. If rotations are out of order, clocks move back, or the files have gaps, supply explicit dates or split the data by year and server. The program cannot infer missing years, detect every misordered December/January pair or recover a missing time zone.

### Input and limits

- SSH input uses a syslog or ISO-style timestamp followed by an optional server name and `sshd` or `sshd-session`, optionally with a numeric PID. `Failed` and `Accepted` authentication messages need a username of up to 256 bytes and a numeric client IP. Other recognized sshd messages count toward input coverage. A repeated-message summary assigns the summary time to all repetitions.
- Web input targets common and combined access logs with three leading fields, a bracketed timestamp, a quoted request and a three-digit HTTP status from 100 to 599. Web clients can be IPs or ASCII DNS names. IPv4-mapped IPv6 addresses share the IPv4 identity. The tool does no DNS lookups.
- Numeric offsets are normalized. Times without an offset share one assumed time base. Fractional seconds are dropped. Keep unrelated servers and time zones separate, especially for web logs without a server field.
- Input per run is limited to 1 MiB per line excluding LF or CRLF, 64 MiB including delimiters, 200,000 nonempty lines, 200,000 counted SSH failures and 10,000 repetitions per summary. Blank lines still use bytes. Malformed records can be skipped. Exceeding a limit aborts the scan. Overlapping batches may be needed to preserve windows, and overlaps can duplicate findings.

## Report files and privacy

`--json` **no longer overwrites files**. It closes a temporary file in the destination directory before publishing it without replacement. Existing destinations, including aliases of input files, cause exit 2. Choose a trusted directory. On POSIX the directory's filesystem must support hard links. Protect both terminal output and saved reports. Addresses, usernames, server names and path samples can be sensitive.

JSON includes line counts, host count, counted SSH failures, year-boundary information and a `findings` array with `level`, `ip`, `title` and `detail`. The `ip` field can hold a web hostname. Request samples omit query strings and fragments. Display text is bounded and non-printable or non-ASCII bytes may appear as `?`. Use the source logs for exact values.

See [TESTING.md](TESTING.md) for reproducible checks, sample results, screenshots and known limitations.

![Command-line options and return codes](help.png)
