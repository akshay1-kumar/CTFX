# Security review

A self-review on 2026-12-23, not an independent audit.

| Protection | Tested by |
|---|---|
| Permissions are decided in the runner; automatic mode cannot get around them | full mode under `approval` and `deny` runs nothing |
| No answer is never a yes | runs without a terminal are refused; only `True` counts |
| No network, hidden home folder, read-only system | a script that tries each of them |
| Time, memory, output and temporary folders are limited | programs that exceed each limit |
| Evidence is checked before every run | changed, missing and linked files are refused |
| File names cannot become options or commands | hostile names |
| Links made by a tool are not followed | link to a system file |
| Reports are safe to open | HTML, Markdown and terminal codes in names and findings |
| Slow input | 16 MB of hostile text scans in under 2 seconds |
| AI output cannot be confirmed as a finding | database check |
| Network is shared only for URL-target tools, and only to an allowed host | loopback checked before the run; remote needs allow_remote; action needs approval |

## Known limits

- The sandbox shares the kernel. Do not use it for live malware.
- Tools can read files outside the home folder that your account can read.
- `sandbox: false` removes the protection. It is never set automatically.
- Tool results are only as reliable as the tools; findings start as unverified.
