# Training Path — FTS Secure Coding Program

## Overview

This 3-level training program transforms developers from vulnerability finders into security-first coders.

```
Level 1 (Beginner):  Identify vulnerabilities
           ↓
Level 2 (Intermediate): Fix vulnerabilities
           ↓
Level 3 (Advanced): Write secure code + pass CI
```

---

## Level 1: Identify Vulnerabilities (Beginner)

**Goal**: Develop "security smell" — ability to spot vulnerabilities in code review.

**Duration**: 1-2 days

### Tasks

1. **Setup**: Fork and clone the repository
   ```bash
   git clone <repo-url>
   cd secure-coding-fts
   git checkout -b trainee/$(whoami)/level1
   ```

2. **Study**: Read all 4 files in `vulnerable/` directory (~600 lines total):
   - `vulnerable/v_auth.c`
   - `vulnerable/v_protocol.c`
   - `vulnerable/v_file_handler.c`
   - `vulnerable/v_command_parser.c`

3. **Annotate**: For each vulnerability found, add a comment with:
   ```
   // BUG: <CWE-ID> <vulnerability-type>
   // PRINCIPLE: <how the attack works>
   // PAYLOAD: <example attack input>
   ```

4. **Submit**: Create a PR titled `[Level 1] Security Review — <Your Name>`

### Evaluation Criteria

| Criterion | Weight |
|-----------|--------|
| Correctly identified ≥10 vulnerabilities | 60% |
| Accurate attack principle description | 20% |
| Provided ≥2 attack payload examples | 10% |
| Data flow diagram in PR description | 10% |
| **Pass threshold** | **70%** |

### Pass Condition
Security instructor reviews the PR and confirms correct annotations. PR is merged into `trainee/<name>/level1`.

---

## Level 2: Fix Vulnerabilities (Intermediate)

**Goal**: Apply secure coding patterns to fix vulnerabilities.

**Prerequisite**: Level 1 completed.

**Duration**: 2-3 days

### Tasks

1. **Branch**: Create branch from your Level 1 result:
   ```bash
   git checkout -b trainee/$(whoami)/level2 trainee/$(whoami)/level1
   ```

2. **Fix**: Fix all vulnerabilities identified in Level 1:
   - Write fixes in `fixed/` directory (e.g., `fixed/f_auth.c`)
   - Each fix must be in a separate commit with descriptive message

3. **Test**: Write ≥2 security tests per vulnerability:
   - Place tests in `tests/` directory
   - Tests must verify the fix actually prevents the attack

4. **Verify**: Run CodeQL locally and ensure zero critical/high findings:
   ```bash
   make scan
   ```

5. **Submit**: Create PR titled `[Level 2] Security Fix — <Your Name>`

### Evaluation Criteria

| Criterion | Weight |
|-----------|--------|
| All vulnerabilities correctly fixed (no new bugs) | 40% |
| CodeQL scan: 0 critical/high | 30% |
| Test cases cover fix points | 20% |
| Fix documentation (why/how per fix) | 10% |
| **Pass threshold** | **80%** |

### Pass Condition
- CI Pipeline `policy-check` job passes (no critical findings)
- Security instructor code review approved

---

## Level 3: Write Secure Code + CI Integration (Advanced)

**Goal**: Independently write secure code that passes the CI gate.

**Prerequisite**: Level 2 completed.

**Duration**: 3-5 days

### Tasks

1. **New Feature**: Choose one of:
   - File encryption before storage (AES-256-GCM)
   - Checksum verification (SHA-256)
   - File compression (deflate/gzip)
   - Rate limiting / DoS protection

2. **Implement**: Write new module in `src/ext/`:
   - All code from scratch
   - Must use safe APIs (no `strcpy`, `sprintf`, `rand`, `system`)

3. **CI Configuration**: Update `.github/workflows/` to include your module:
   - Verify CodeQL scans your new code
   - Configure appropriate severity thresholds

4. **Security Design Doc**: Write a design document (≤2 pages) covering:
   - Threat model (STRIDE or attack tree)
   - Security controls implemented
   - Crypto choices justified

5. **Test**: Achieve ≥80% test coverage for new code

6. **Submit**: PR titled `[Level 3] New Feature with Security Baseline — <Your Name>`

### Evaluation Criteria

| Criterion | Weight |
|-----------|--------|
| CI Pipeline all-green (0 critical + 0 warning) | 30% |
| Security design doc (threat model + mitigations) | 25% |
| Test coverage ≥80% | 20% |
| Code review: no security defects | 15% |
| Correct crypto API usage | 10% |
| **Pass threshold** | **85%** |

### Pass Condition
- Full CI Pipeline passes: `codeql` + `policy-check` + `suppression-audit`
- Two security instructor reviews approved

---

## Environment Setup

### Prerequisites

- GCC 9+ or Clang 12+
- GNU Make
- CodeQL CLI (for local scanning)
- libbsd-dev (for arc4random on Linux)

### Quick Start

```bash
# macOS
brew install codeql

# Linux
sudo apt-get install build-essential libbsd-dev
# Download CodeQL CLI from https://github.com/github/codeql-action/releases

# Build
make build         # Safe version
make vulnerable    # Vulnerable training version
make fuzz          # ASAN/UBSAN instrumented

# Test
make test          # Run all tests

# Scan
make scan          # Run CodeQL locally
```
