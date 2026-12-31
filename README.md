# jwt-audit-cli

[![CI](https://github.com/JangYS0/jwt-audit-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/JangYS0/jwt-audit-cli/actions/workflows/ci.yml) ![Node >=18](https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square) ![Zero Dependencies](https://img.shields.io/badge/dependencies-0-0f172a?style=flat-square) ![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

Zero-dependency offline Node.js (`>=18`) CLI and module to inspect JWTs locally and flag common authentication footguns without ever pasting production tokens into remote web decoders.

## What It Checks

- `alg: "none"` or missing algorithm headers
- Suspicious `kid` header traversal/injection characters and remote `jku`/`x5u` URLs
- Missing or expired `exp`, missing `iss` / `aud` claims
- Sensitive keys (`password`, `secret`, `api_key`) stored in unencrypted JWT payloads
- Oversized tokens (>4 KB) that break reverse proxy header buffers

## Quick Start

```bash
node cli.mjs "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
npm test
```

## Interactive Browser Tools (0B Upload)

- **JWT Decoder (client-side only):** https://global-utils.com/en/jwt-decoder
- **JWK / PEM Key Inspector:** https://global-utils.com/en/jwk-inspector

## License

MIT

## Specification & Interactive Browser Companion

- **Engineering Benchmark & CLI Guide:** [OIDC JWKS Key Rotation, JWT Claim Auditing & WebAuthn Security Guide](https://jangys0.github.io/guides/zero-trust-har-env-mcp-security/)
- **100% Client-Side Browser Tool:** [NerdKit JWT Decoder & JWK Thumbprint Inspector](https://global-utils.com/en/jwt-decoder)
- **All Systems Lab Manuals:** [jangys0.github.io](https://jangys0.github.io/)
