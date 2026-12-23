# Tool integrations

"Verified" means the real tool was run on a sample with a known answer, inside the sandbox. All of
all but the two web tools only read the file, use the `local_analysis` permission and have no
network; `whatweb` and `ffuf` act on a URL over the network and ask for approval.

| Tool | Operations | Verified with |
|---|---|---|
| file | identify | PNG, ELF, JPEG |
| strings | ascii, utf16 | text in both encodings |
| exiftool | metadata | PNG with trailing data, JPEG |
| readelf | headers | four programs built with different protections |
| binwalk | scan (never extracts) | PNG inside a data file |
| foremost | carve | the same PNG, copied out intact |
| pdfid | triage | PDF with JavaScript |
| pdf-parser | stats, javascript | the same PDF |
| yara | match, needs `--rules` | matching, changed, broken and unsafe rules |
| sleuthkit | partitions (mmls), files (fls) | disk image with a deleted file |
| zsteg | scan | message in the lowest bits of a PNG |
| tshark | protocols, dns, http, http-objects, tls | captures made for the test, including a real TLS client greeting |
| radare2 | info (rabin2) | program built with GCC, compared with readelf; one Windows program by hand |
| ROPgadget | gadgets (never runs the program) | GCC-built non-PIE program; `ret` and other key gadgets found |
| one_gadget | magic | parser checked on recorded output; needs a libc to run |
| john | crack | a known MD5 recovered from a small wordlist, in the sandbox |
| volatility3 | run (needs --plugin) | argument order and JSON parser checked; clean failure confirmed in the sandbox; not run on a real image |
| whatweb | identify | server, title and technologies read from a local test server |
| ffuf | discover (needs --wordlist) | known paths found on a local test server; missing ones not reported |
| nikto | scan | server banner and findings read from a local test server |
| sqlmap | test | ran against a local URL with a parameter; parser checked on recorded output |
| openssl | public-key, private-key, certificate | keys made for the test; a locked key fails without waiting |

22 of the 124 tools in the catalogue have an adapter. The other 102 are only detected.

YARA rules are copied into the run folder before use. Compiled rules, `include` lines, special files
and files over 5 MB are refused.
