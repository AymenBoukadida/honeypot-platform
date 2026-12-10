# Security policy

## Supported versions

Only the latest release receives security fixes. Older releases do not.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1.0 | No |

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately through GitHub: repository **Security** tab,
**Report a vulnerability**. Include affected version, impact, and steps to
reproduce. You will get an acknowledgement, and a fix or a reasoned response
before public disclosure.

Please do not test exploits against deployments you do not own.

## Scope notes for reporters

- This is a honeypot. Attacker traffic, bogus credentials, and upload
  attempts against the decoys are the intended input, not findings.
- The admin UI must only be reachable through the documented SSH tunnel.
  A report that `/admin` answers on the public edge is in scope.
- Leaked webhook secrets, tokens, or passwords from a public deployment
  are operator incidents, not product vulnerabilities, unless the product
  caused the leak.
