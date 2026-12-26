# Testing logscan

**Precision and recall have not been validated.** The tests below establish parser behavior, arithmetic and reporting for specific inputs. Neither public sample has a verified label for every decision logscan makes. A finding needs review, and zero findings cannot establish safety.

## Reproduce the automated checks

```sh
cmake -S . -B cmake-build -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build --config Release --clean-first
cmake -E chdir cmake-build ctest -C Release -V --output-on-failure
```

On 26 December 2026, a clean Windows x64 Release build with MSVC 19.44.35228 and CMake 3.31.6 completed without compiler warnings. **CTest passed 7/7 groups**. A second Release build using `/WX /fsanitize=address /Zi` and linker flags `/DEBUG /INCREMENTAL:NO` passed the same seven groups and both public sample checks without an AddressSanitizer diagnostic.

Six groups use [tests/test.cpp](tests/test.cpp). The seventh uses [tests/cli.py](tests/cli.py) with Python 3.8+ and the compiled executable. Without Python, CMake registers only the six C++ groups. On the local Windows run, 10 CLI cases passed and one was skipped because Windows denied permission to create symlinks. The hard-link, redirected-input and concurrent-writer cases ran. A simulated file-size write failure runs on POSIX only.

| Group | Examples of checks |
| --- | --- |
| `time` | Leap years including 1900 and 2000, year endpoints, offset equality, fractions, invalid dates and trailing text |
| `rollover` | Fixed-year warning, December to January across files, multiple years, per-server state, invalid records, other time reversals and overflow at 9999 |
| `ssh` | Exact threshold and window, one second outside, earlier and simultaneous logins, other usernames, IPs and servers, IPv6 aliases, repeats and malformed tags |
| `web` | Encoded traversal and markup, comment-separated SQL tokens, benign search text, referrer vs User-Agent, 404 window, malformed statuses, one count per category, 2xx handling and sample length |
| `input` | LF and CRLF, UTF-8 BOM, unterminated lines, read errors, exact and exceeded line, byte and repeat budgets |
| `report` | JSON escaping, terminal control bytes, unique clients across protocols, ordering and state release |
| `cli` | Option ranges, missing inputs, Unicode paths, binary stdin, CLI and JSON output, exit codes, file preservation and a seeded comparison against exhaustive counts for 1,600 shuffled events across 100 IPs |

For the four screenshots, a Windows pseudoterminal ran the Release executable. Playwright captured the output in xterm.js and checked the displayed lines against redirected stdout. Severity colors were present in the interactive reports and absent under `NO_COLOR` and redirection. Help exited 0. The reports contained no ANSI escapes in redirected output or JSON. Reusing each report path exited 2 and preserved the first JSON report.

### Resource checks

A separate Windows run fed synthetic data through binary stdin with stdout discarded. Peak working set was about 23 MiB for 200,000 distinct usernames failing from one IP, and 93 MiB for 200,000 distinct web hosts each requesting `/.env` once with status 200. A comparison run on the same web input before releasing groups during report generation reached about 145 MiB. These are local observations, not memory ceilings. Host cardinality, path lengths, allocator behavior and the number of findings all affect the peak.

## Reproduce the public sample checks

Obtain [OpenSSH_2k.log from Loghub](https://github.com/logpai/loghub/tree/master/OpenSSH) and [NASA_Aug95_100.txt from the August 1995 archive sample](https://github.com/derwei/ScalableML/blob/master/Data/NASA_Aug95_100.txt) separately. The repository contains no input logs. From the project root, use paths to the local files.

```bat
python tests\check_samples.py cmake-build\Release\logscan.exe OpenSSH_2k.log NASA_Aug95_100.txt
```

[tests/check_samples.py](tests/check_samples.py) runs both files with default settings and fresh temporary JSON destinations. It checks exit status, JSON, CLI totals and the absence of ANSI escapes. It uses its own parsing and counting logic. It expects these specific fixtures and does not download anything.

| Input | Nonempty lines | sshd | Web | Unrecognized | Clients | Findings | Exit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic `--demo` | 40 | 11 | 29 | 0 | 5 | 5 | 1 |
| OpenSSH 2k | 2,000 | 2,000 | 0 | 0 | 25 | 11 | 1 |
| NASA August 1995 | 100 | 0 | 100 | 0 | 19 | 0 | 0 |

SHA-256 of the local inputs, including their original line endings

```text
1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f  OpenSSH_2k.log
84398ad87b763591006ece35c9b52cb9cfbe1cc5ab413fac08af4ce6af1e6eb0  NASA_Aug95_100.txt
```

### OpenSSH laboratory server

The 2,000 records contain 522 direct failure lines and two summaries of five failures each. The independent check expanded these to 532 failures. It enumerated every 300-second window starting at a failure and matched all 11 reported IPs, totals and peaks. For example, `103.99.0.122` had 46 failures with a peak of 30, and `183.62.140.253` had 286 with a peak of 147. The one accepted login did not meet the same-user threshold. The sample covers one December date, so the year-boundary tests use synthetic input.

![Complete report for the public OpenSSH sample](openssh-test.png)

### NASA HTTP access log

An independent parser counted 19 distinct first fields, 83 responses with status 200, one with 302 and 16 with 304. There were no 404 responses. The analyzer returned an empty findings array. These 100 lines do not exercise the full range of modern URLs, agents or server configurations.

![Report for the public NASA HTTP sample](nasa-test.png)

## Interpretation limits

- The synthetic demo intentionally includes a matching login. It exercises a rule and gives no estimate of the probability of compromise.
- Shared IPs, legitimate automation, scanners operated by the site owner and broken links can produce findings. Distributed activity, unsupported log formats and obfuscation can go undetected. URL normalization performs at most two percent-decoding passes.
- Repeated-message summaries have one timestamp. A missing year or zone, merged servers, clock changes and overlapping input files can distort counts. Review the [time assumptions and input limits](README.md#time-and-year-boundaries) before interpreting results.
- Estimating precision and recall would require a representative, independently labeled corpus with agreed event definitions and a separate evaluation set.
