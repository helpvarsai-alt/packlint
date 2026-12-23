# packlint benchmark results

- Generated: 2026-12-23 16:04 UTC
- Tool: packlint 0.1.0
- Machine: Linux 4.19.0-gvisor x86_64, 2 logical CPUs
- Commands: `packlint check --preset generic --format json`, `packlint stats --json`, and `unzip -t` (same archives)
- Peak RSS measured by `scripts/measure.c`, a tiny fork/exec launcher (Linux `ru_maxrss`, KiB; macOS bytes)
- Runs per command: 3; table shows the median

| Archive | Compressed (MiB) | Uncompressed (MiB) | Entries | Command | Wall time (s) | Peak RSS (MiB) | Exit |
|---|---:|---:|---:|---|---:|---:|---:|
| small | 1.4 | 2.0 | 157 | check | 0.028 | 7.8 | 0 |
| small | 1.4 | 2.0 | 157 | stats | 0.019 | 7.5 | 0 |
| small | 1.4 | 2.0 | 157 | unzip -t | 0.032 | 8.7 | 0 |
| medium | 16.4 | 23.9 | 1207 | check | 0.228 | 8.4 | 0 |
| medium | 16.4 | 23.9 | 1207 | stats | 0.109 | 8.5 | 0 |
| medium | 16.4 | 23.9 | 1207 | unzip -t | 0.218 | 7.9 | 0 |
| large | 87.5 | 123.9 | 5007 | check | 0.824 | 13.7 | 0 |
| large | 87.5 | 123.9 | 5007 | stats | 0.645 | 10.0 | 0 |
| large | 87.5 | 123.9 | 5007 | unzip -t | 1.324 | 7.6 | 0 |
