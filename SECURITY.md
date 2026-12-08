# Security Policy

## Reporting a Vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
for this repository ("Report a vulnerability" under the Security tab). Do not
open a public issue for a vulnerability.

Include what you found, how to reproduce it, and the impact you expect. We will
acknowledge the report, keep you informed while we fix it, and credit you in
the advisory unless you prefer otherwise.

## Scope

`river` stores short-lived, revocable `rvcli_` session tokens under
`~/.config/river/credentials.toml` (`0600`) bound to their River Console
origin, reads `RIVER_API_KEY` from the environment for read-only reporting
commands when no session is configured, and downloads checkpoints and usage
exports from signed object-storage URLs. Reports about credential leakage,
cross-origin token exfiltration, path traversal during downloads, or release
artifact integrity are all in scope.
