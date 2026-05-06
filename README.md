# FTS — File Transfer Server (Secure Coding Training Platform)

A **C language training platform** for secure coding education. FTS is a realistic TCP-based file transfer server that intentionally embeds 12 types of security vulnerabilities, designed to teach developers how to identify, fix, and prevent common security bugs.

## Quick Start

```bash
# Build the safe version
make build
./build/fts_server

# Build the vulnerable version (for training)
make vulnerable
./build/fts_server_vuln

# Run tests
make test

# Run CodeQL scan (requires CodeQL CLI)
make scan
```

## Project Structure

```
├── include/           # Public headers (fts.h, protocol.h, auth.h, utils.h, server.h)
├── src/               # Safe reference implementation (passes CodeQL)
├── vulnerable/        # Training targets — 12 deliberate vulnerabilities
├── fixed/             # Answer key — fixed versions of vulnerable modules
├── tests/             # Unit tests and security test cases
├── .github/           # CI/CD — CodeQL workflow + suppression audit
├── codeql/            # Custom CodeQL queries (future)
├── docs/              # Vulnerability catalog, training path, standards mapping
└── Makefile           # Build targets: build, vulnerable, fixed, fuzz, test, scan
```

## Embedded Vulnerabilities (12 types)

| # | CWE | Vulnerability | Location |
|---|-----|---------------|----------|
| 1 | CWE-120 | Buffer Overflow | `vulnerable/v_protocol.c` |
| 2 | CWE-134 | Format String | `vulnerable/v_protocol.c` |
| 3 | CWE-416 | Use-After-Free | `vulnerable/v_auth.c` |
| 4 | CWE-415 | Double Free | `vulnerable/v_auth.c` |
| 5 | CWE-190 | Integer Overflow | `vulnerable/v_file_handler.c` |
| 6 | CWE-78 | Command Injection | `vulnerable/v_command_parser.c` |
| 7 | CWE-22 | Path Traversal | `vulnerable/v_file_handler.c` |
| 8 | CWE-798 | Hardcoded Credentials | `vulnerable/v_auth.c` |
| 9 | CWE-338 | Insecure Random | `vulnerable/v_auth.c` |
| 10 | CWE-20 | Improper Input Validation | `vulnerable/v_command_parser.c` |
| 11 | CWE-476 | NULL Pointer Dereference | `vulnerable/v_auth.c` |
| 12 | CWE-367 | TOCTOU Race Condition | `vulnerable/v_file_handler.c` |

See [docs/VULNERABILITY_CATALOG.md](docs/VULNERABILITY_CATALOG.md) for detailed explanations, attack payloads, and fixes.

## Training Path

3 levels, progressive difficulty:

1. **Level 1 — Identify**: Find and annotate vulnerabilities in `vulnerable/`
2. **Level 2 — Fix**: Fix vulnerabilities, write tests, pass CodeQL
3. **Level 3 — Build Securely**: Write new secure code from scratch, configure CI

See [docs/TRAINING_PATH.md](docs/TRAINING_PATH.md) for full instructions.

## CI/CD Security Gate

The project uses **GitHub Actions + CodeQL** as a quality gate:

- **Blocking**: CWE-120, CWE-78, CWE-798, CWE-416, CWE-415 → **fail pipeline**
- **Warning**: CWE-134, CWE-190, CWE-22, CWE-338, CWE-367 → **manual review**
- **Note**: CWE-20, CWE-476 → **report only**

See [.github/workflows/](.github/workflows/) for the full CI configuration.

## Security Standards

Mapped to:
- [CWE Top 25 (2024)](docs/SECURITY_STANDARDS.md#cwe-top-25-2024-mapping)
- [OWASP Top 10 (2021)](docs/SECURITY_STANDARDS.md#owasp-top-10-2021-mapping)
- [CERT C Secure Coding Standard](docs/SECURITY_STANDARDS.md#cert-c-secure-coding-standard)

## Requirements

- GCC 9+ or Clang 12+
- GNU Make
- CodeQL CLI (optional, for local scanning)

## License

This project is for educational and security training purposes.
