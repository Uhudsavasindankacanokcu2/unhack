# Security Policy

`unhack` is a defensive, local-first verification tool. HTTP checks refuse non-loopback / non-RFC1918 targets unless `--allow-external` is explicitly set.

If you discover a vulnerability in `unhack` (for example, a parser panic, SSRF guard bypass, or command-injection bug), please open a private GitHub Security Advisory on this repository rather than a public issue.
