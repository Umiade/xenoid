# Security policy

## Boundaries in scope

- **Android control plane.** Daemon control requests require authentication. The public transport check exposes only readiness. Privileged operations pass through token-gated, loopback-only `rootd`; the daemon credential must not escape its app-private storage and bounded, authenticated control path.
- **Remote control plane.** `xenoid-service` enforces bearer authentication, instance and scope grants, and Host/Origin policy. Non-loopback listeners require TLS by default. The explicit insecure HTTP test mode retains authentication but does not provide transport confidentiality.
- **Proxy.** An enabled proxy must keep egress quarantined until the current runtime and desired-state generation pass data-plane verification. Desired state v2 is encrypted with an app-private AES-256-GCM key independent of KeyMint. Unreadable state must not silently disable quarantine or release direct traffic.
- **Engine-host protection.** The kmod and eBPF deployment is shared on the Docker engine host. Its enforcement must remain confined to registered runtime scopes, with instance state kept separate. Missing enforcement hooks must not be reported as ready.
- **Redaction.** Exposure of credentials, keybox material, proxy sources, private paths, or other private state in logs, diagnostic archives from `bugreport`, or MCP responses is in scope.

See [Architecture](docs/architecture.md) and [Remote service](docs/remote-service.md) for the boundary contracts.

## Non-goals

KeyMint executes in software. Its reported TEE metadata does not establish TEE key custody, Play Integrity, or Google device certification. Do not rely on it to protect sensitive keys.

Frida and the System CA overlay are opt-in inspection features. They weaken process isolation or certificate trust while active and are not part of normal startup. Clean up inspection and restart the runtime before production acceptance; see [Operations](docs/operations.md#frida).

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/Umiade/xenoid/security/advisories/new) to open a private Security Advisory. Never open a public issue or Discussion for an exploitable or suspected vulnerability. If the private form is unavailable, ask the maintainers for a private channel without posting any vulnerability details.

Include the affected Xenoid version or commit, the host and Android runtime versions, the boundary crossed, the prerequisites and minimum reproduction steps, and the observed impact. Use sanitized examples. Never attach raw keyboxes, private keys, proxy credentials, access tokens, or unredacted logs, even to a private advisory.

Expect acknowledgement in the advisory thread and requests for additional redacted evidence if needed. Use that thread to coordinate remediation and disclosure before making details public. For non-security bugs, follow [Known issues](KNOWN-ISSUES.md#read-this-before-reporting).
