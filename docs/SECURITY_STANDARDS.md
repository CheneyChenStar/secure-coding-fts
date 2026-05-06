# Security Standards Mapping — FTS Project

## CWE Top 25 (2024) Mapping

| CWE Rank | CWE ID | Vulnerability | FTS Location | CodeQL Query |
|----------|--------|---------------|--------------|--------------|
| #1 | CWE-20 | Improper Input Validation | `v_command_parser.c:35` | `cpp/unvalidated-input` |
| #3 | CWE-78 | OS Command Injection | `v_command_parser.c:15` | `cpp/command-line-injection` |
| #4 | CWE-416 | Use After Free | `v_auth.c:108` | `cpp/use-after-free` |
| #9 | CWE-22 | Path Traversal | `v_file_handler.c:23` | `cpp/path-injection` |
| #13 | CWE-190 | Integer Overflow | `v_file_handler.c:14` | `cpp/integer-overflow` |
| #14 | CWE-476 | NULL Pointer Dereference | `v_auth.c:72` | `cpp/null-pointer-dereference` |
| #18 | CWE-798 | Hardcoded Credentials | `v_auth.c:17` | `cpp/hardcoded-credentials` |
| #20 | CWE-120 | Buffer Overflow | `v_protocol.c:25` | `cpp/potential-buffer-overflow` |
| #23 | CWE-367 | TOCTOU Race Condition | `v_file_handler.c:41` | `cpp/toctou-race-condition` |
| #28 | CWE-134 | Format String | `v_protocol.c:29` | `cpp/format-string` |
| #29 | CWE-338 | Weak PRNG | `v_auth.c:34` | `cpp/weak-cryptographic-algorithm` |
| #31 | CWE-415 | Double Free | `v_auth.c:117` | `cpp/double-free` |

## OWASP Top 10 (2021) Mapping

| OWASP Category | CWE(s) | FTS Vulnerabilities |
|----------------|--------|---------------------|
| **A01:2021 — Broken Access Control** | CWE-22, CWE-367 | Path Traversal, TOCTOU |
| **A02:2021 — Cryptographic Failures** | CWE-338 | Insecure Random (token generation) |
| **A03:2021 — Injection** | CWE-78, CWE-134, CWE-20 | Command Injection, Format String, Input Validation |
| **A06:2021 — Vulnerable Components** | CWE-120, CWE-190, CWE-416, CWE-415, CWE-476 | Buffer Overflow, Integer Overflow, UAF, Double Free, NULL Deref |
| **A07:2021 — Authentication Failures** | CWE-798 | Hardcoded Credentials |

## CERT C Secure Coding Standard

| CERT Rule | Description | FTS Vulnerability |
|-----------|-------------|-------------------|
| **STR31-C** | Guarantee storage for strings has sufficient space | Buffer Overflow (CWE-120) |
| **STR32-C** | Null-terminate byte strings | Buffer Overflow (CWE-120) |
| **STR03-C** | Sanitize data passed to complex subsystems | Input Validation (CWE-20) |
| **FIO30-C** | Exclude user input from format strings | Format String (CWE-134) |
| **FIO01-C** | Use atomic operations for file access | TOCTOU (CWE-367) |
| **FIO02-C** | Canonicalize path names | Path Traversal (CWE-22) |
| **MEM30-C** | Free memory, then don't reference it | Use-After-Free (CWE-416) |
| **MEM31-C** | Free memory once | Double Free (CWE-415) |
| **INT30-C** | Ensure unsigned integer operations don't wrap | Integer Overflow (CWE-190) |
| **INT32-C** | Ensure signed integer operations don't overflow | Integer Overflow (CWE-190) |
| **MSC30-C** | Use a cryptographically strong PRNG | Insecure Random (CWE-338) |
| **MSC41-C** | Never hardcode sensitive information | Hardcoded Keys (CWE-798) |
| **ENV03-C** | Sanitize environment when invoking programs | Command Injection (CWE-78) |
| **EXP34-C** | Do not dereference null pointers | NULL Dereference (CWE-476) |

## CodeQL Severity Classification

| Severity | CodeQL Level | CI Action | Vulnerability Types |
|----------|-------------|-----------|---------------------|
| **Critical** | error | **Block pipeline** | CWE-120, CWE-78, CWE-798, CWE-416, CWE-415 |
| **High** | warning | **Manual review required** | CWE-134, CWE-190, CWE-22, CWE-338, CWE-367 |
| **Medium** | note | Report only | CWE-20, CWE-476 |
