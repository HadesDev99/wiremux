# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub Security Advisories ("Report a vulnerability" in the repository Security tab) so we can investigate and publish a fix before disclosure.

## Security Design Guarantees

* **Authentication**: Strong proxy authentication is required for both HTTP (`407`) and SOCKS5 (`RFC 1929`) using constant-time credential verification and OS CSPRNG (`/dev/urandom`) generated secrets stored with `0600` permissions.
* **Post-DNS SSRF Protection**: Every outbound connection validates resolved IPv4 addresses against loopback (`127.0.0.0/8`), RFC 1918 private ranges, CGNAT (`100.64.0.0/10`), link-local/cloud metadata (`169.254.0.0/16`), multicast, and reserved ranges before dialing.
* **Header Hygiene**: Plain HTTP proxy requests strip `Proxy-Authorization`, `Proxy-Connection`, and hop-by-hop headers before forwarding upstream.
* **Privilege Isolation**: Only Linux tunnel orchestration (`wiremux up/down/install/uninstall`) runs as `root`. The listening proxy daemon (`wiremux serve`) runs under the unprivileged `wiremux` system user with `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, and `PrivateTmp=true`. In userspace mode (`wiremux run`, `--mode userspace`, and Desktop), zero root/Admin privileges and zero OS TUN devices are required.
* **Web UI & Desktop Hardening**: The embedded Web UI binds to loopback (`127.0.0.1`) by default, authenticates every request with either a per-launch CSPRNG session token (Desktop/`--web-token`, `HttpOnly; SameSite=Strict` cookie) or constant-time HTTP Basic Auth plus `--allow-ip` CIDR checks, requires a custom `X-Wiremux-Action: 1` header on all `POST` requests to block cross-site form CSRF, enforces strict basename-only `.conf` validation with a 64 KB upload cap, and runs read-only when attached to Linux systemd daemon mode (`wiremux serve`).
* **Key Handling**: Temporary WireGuard configuration files for `wg setconf`/`syncconf` are written atomically with mode `0600` inside `/run/wiremux` (RAM tmpfs) and deleted immediately after loading. Private keys are never returned by the Web UI JSON API.
