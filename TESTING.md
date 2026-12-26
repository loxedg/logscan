# Testing logscan

## Automated checks
Windows, MSVC and CMake, Release configuration. The test suite in `tests/test.cpp` covers timestamp validation and zones, SSH correlation, CLI, JSON escaping, read errors, and the line-size boundary. It also checks selected syslog years, cumulative input limits and repeat expansion limits.

MSVC emits C4996 warnings for `sscanf` and `getenv`. These checks do not establish detection accuracy.

On 26 December 2026, the Release build succeeded and CTest passed 1/1 registered test (0 failures). The sample totals below were reproduced after the limit changes; JSON and redirected-output checks were from an earlier run.

## Public log samples
[OpenSSH 2k](https://github.com/logpai/loghub/tree/master/OpenSSH): the source describes a lab server collected over more than 28 days. The 2000-line sample is not the built-in demo.

Run: `logscan OpenSSH_2k.log --json openssh-report.json`. Result: 2,000 lines, 2,000 sshd, 0 web, 0 unrecognized, 25 hosts and 11 findings. An independent `findstr` count found 46 "Failed password" lines for 103.99.0.122, matching the first finding. The JSON parsed and the redirected output contained no ANSI escape bytes. A finding is an indicator, not proof of compromise.

[NASA August 1995 sample](https://github.com/derwei/ScalableML/blob/master/Data/NASA_Aug95_100.txt): 100 historical HTTP access-log lines from the Kennedy Space Center archive. Run: `logscan NASA_Aug95_100.txt --json nasa-report.json`. Result: 100 web lines, 0 sshd, 0 unrecognized, 19 hosts and 0 findings. Independent counts matched the lines and unique first fields; JSON parsed with 0 findings.

These limited checks exercise real formats and selected counts, not detection precision or recall. Zero findings does not establish that no threats were present.

## Practical run screenshots

OpenSSH 2k sample:

![Complete OpenSSH sample report](openssh-test.png)

NASA HTTP access-log sample:

![NASA sample report](nasa-test.png)
