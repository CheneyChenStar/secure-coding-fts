#!/bin/bash
# tests/run_all.sh — 运行所有安全测试
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_DIR/build"
PASSED=0
FAILED=0

echo "============================================"
echo "  FTS Security Test Suite"
echo "============================================"
echo ""

cd "$PROJECT_DIR"

# ──── Test 1: Buffer Overflow Protection ────
echo "--- Test 1: Buffer Overflow ---"
cat > "$BUILD_DIR/test_bof.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include "../include/fts.h"
#include "../include/utils.h"

int main() {
    char buf[8];
    char long_input[] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    safe_strncpy(buf, long_input, sizeof(buf));
    if (buf[7] != '\0') {
        printf("FAIL: Buffer not null-terminated\n");
        return 1;
    }
    if (strlen(buf) > 7) {
        printf("FAIL: Buffer overflow detected\n");
        return 1;
    }
    printf("PASS: Buffer overflow prevented\n");
    return 0;
}
EOF
if gcc -std=c99 -Wall -Wextra "$BUILD_DIR/test_bof.c" "$PROJECT_DIR/src/utils.c" \
    -I"$PROJECT_DIR/include" -o "$BUILD_DIR/test_bof" 2>/dev/null; then
    if "$BUILD_DIR/test_bof"; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); fi
else
    echo "FAIL: Compilation error"
    FAILED=$((FAILED + 1))
fi

# ──── Test 2: Format String Protection ────
echo "--- Test 2: Format String ---"
cat > "$BUILD_DIR/test_fmt.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include "../include/utils.h"

int main() {
    /* log_message uses fixed format, should not crash on %x */
    log_message("TEST", "User input with %%x%%x%%n: %s", "test123");
    printf("PASS: Format string safe\n");
    return 0;
}
EOF
if gcc -std=c99 -Wall -Wextra "$BUILD_DIR/test_fmt.c" "$PROJECT_DIR/src/utils.c" \
    -I"$PROJECT_DIR/include" -o "$BUILD_DIR/test_fmt" 2>/dev/null; then
    if "$BUILD_DIR/test_fmt"; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); fi
else
    echo "FAIL: Compilation error"
    FAILED=$((FAILED + 1))
fi

# ──── Test 3: Integer Overflow Protection ────
echo "--- Test 3: Integer Overflow ---"
cat > "$BUILD_DIR/test_intof.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include "../include/fts.h"

extern void *allocate_buffer(int count, int size);

int main() {
    /* 测试溢出防护: 传负数应返回 NULL */
    void *p1 = allocate_buffer(-1, 4);
    if (p1 != NULL) {
        free(p1);
        printf("FAIL: Negative count accepted\n");
        return 1;
    }

    /* 测试溢出防护: 传 0 应返回 NULL */
    void *p2 = allocate_buffer(0, 4);
    if (p2 != NULL) {
        free(p2);
        printf("FAIL: Zero count accepted\n");
        return 1;
    }

    /* 正常分配应成功 */
    void *p3 = allocate_buffer(100, 1);
    if (p3 == NULL) {
        printf("FAIL: Normal allocation rejected\n");
        return 1;
    }
    free(p3);

    printf("PASS: Integer overflow prevented\n");
    return 0;
}
EOF
if gcc -std=c99 -Wall -Wextra "$BUILD_DIR/test_intof.c" "$PROJECT_DIR/src/file_handler.c" "$PROJECT_DIR/src/utils.c" \
    -I"$PROJECT_DIR/include" -o "$BUILD_DIR/test_intof" 2>/dev/null; then
    if "$BUILD_DIR/test_intof"; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); fi
else
    echo "FAIL: Compilation error"
    FAILED=$((FAILED + 1))
fi

# ──── Test 4: Path Traversal Protection ────
echo "--- Test 4: Path Traversal ---"
cat > "$BUILD_DIR/test_path.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include "../include/utils.h"

int main() {
    /* 测试非法文件名 */
    if (validate_filename("../../../etc/passwd")) {
        printf("FAIL: Path traversal accepted\n");
        return 1;
    }
    if (validate_filename("normal_file.txt") != 1) {
        printf("FAIL: Valid filename rejected\n");
        return 1;
    }
    if (validate_filename("") != 0) {
        printf("FAIL: Empty filename accepted\n");
        return 1;
    }
    printf("PASS: Path traversal blocked\n");
    return 0;
}
EOF
if gcc -std=c99 -Wall -Wextra "$BUILD_DIR/test_path.c" "$PROJECT_DIR/src/utils.c" \
    -I"$PROJECT_DIR/include" -o "$BUILD_DIR/test_path" 2>/dev/null; then
    if "$BUILD_DIR/test_path"; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); fi
else
    echo "FAIL: Compilation error"
    FAILED=$((FAILED + 1))
fi

# ──── Test 5: Safe Number Parsing ────
echo "--- Test 5: Safe Number Parsing ---"
cat > "$BUILD_DIR/test_parse.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include "../include/utils.h"

int main() {
    long val;
    if (safe_parse_long("abc", &val)) {
        printf("FAIL: Non-numeric accepted\n");
        return 1;
    }
    if (!safe_parse_long("12345", &val) || val != 12345) {
        printf("FAIL: Valid number rejected\n");
        return 1;
    }
    if (!safe_parse_long("-1", &val) || val != -1) {
        printf("FAIL: Negative number rejected\n");
        return 1;
    }
    printf("PASS: Safe number parsing works\n");
    return 0;
}
EOF
if gcc -std=c99 -Wall -Wextra "$BUILD_DIR/test_parse.c" "$PROJECT_DIR/src/utils.c" \
    -I"$PROJECT_DIR/include" -o "$BUILD_DIR/test_parse" 2>/dev/null; then
    if "$BUILD_DIR/test_parse"; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); fi
else
    echo "FAIL: Compilation error"
    FAILED=$((FAILED + 1))
fi

# ──── Summary ────
echo ""
echo "============================================"
echo "  Results: $PASSED passed, $FAILED failed"
echo "============================================"

if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
exit 0
