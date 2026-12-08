# Security policy

## Supported versions

Security fixes target the current `main` branch and the Ghidra security baseline documented in the README. Older commits, Ghidra releases below that baseline, and unmodified third-party components are outside the supported scope.

## Report a vulnerability

Do not disclose exploitable details, credentials, or sensitive binaries in public issues, discussions, logs, or test fixtures.

Use GitHub Private Vulnerability Reporting through the repository Security page and include:

- the affected version or Git commit;
- minimal reproduction steps and actual impact;
- redacted logs or sample characteristics when necessary;
- known mitigations.

If **Report a vulnerability** is not available, do not create a public issue or upload malicious samples, credentials, exploit details, or third-party data. First request a private reporting channel through the repository owner's GitHub profile.

## Deployment boundaries

- The service runs only as Streamable HTTP; stdio was removed. It requires a random Bearer token of at least 32 UTF-8 bytes.
- File bytes move over plain HTTP on `/files/{file_id}`, never through MCP. A transfer ticket is a random 256-bit token issued by an MCP tool, bound to one file and one direction (upload or download), and held in memory only as a SHA-256 hash. It expires after `GHIDRA_MCP_TRANSFER_TTL_SECONDS` (default 900), is reusable until then so a failed transfer can be retried, and is lost on restart. Treat it as a bearer secret: anyone holding it can transfer that one file until expiry, so use HTTPS and avoid logging request headers. The MCP token is not accepted on transfer routes. Uploads are size-capped, verified, and published atomically; a slot accepts one successful upload. Stored files are never garbage-collected automatically; delete them with `file_delete`.
- Non-loopback access must use HTTPS through a trusted reverse proxy; the service rejects non-loopback `http://` public URLs. An `https://` public URL is declarative and does not enable TLS on the backend listener, so restrict that port to the trusted proxy network and never expose it directly to the public Internet.
- If you set `GHIDRA_MCP_INPUT_ROOT`, mount only the analysis input directory there as read-only and never expose sensitive host directories. Uploaded files live under the storage root and are treated as untrusted input.
- Run Ghidra in a non-root, resource-limited container with minimal network access because it parses untrusted binaries.
- Treat the Bearer token as a deployment credential, not user-level authorization. Rotate it and restart the service after exposure.
- Back up the persistent project volume as sensitive data, restrict access, and verify restoration.

See the [operations runbook](https://github.com/xjoker/ghidra-mcp/wiki/Operations) for deployment, backup, recovery, and troubleshooting procedures.
