/**
 * tests/test_file_handler.c — 文件处理安全测试
 *
 * 依赖: file_handler 模块中的路径校验函数
 */

#include "fts.h"
#include "utils.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST %d: %s ... ", tests_run, name); \
} while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_filename_validation(void)
{
    TEST("validate_filename — valid names");
    if (!validate_filename("test.txt"))    { FAIL("test.txt"); return; }
    if (!validate_filename("data_001.bin")) { FAIL("data_001.bin"); return; }
    if (!validate_filename("README"))      { FAIL("README"); return; }
    if (!validate_filename("a.b.c"))       { FAIL("a.b.c"); return; }
    PASS();
}

static void test_filename_validation_rejects(void)
{
    TEST("validate_filename — rejects");
    if (validate_filename(""))             { FAIL("empty"); return; }
    if (validate_filename("../../../etc")) { FAIL("path traversal"); return; }
    if (validate_filename("test;rm -rf /")) { FAIL("command injection"); return; }
    if (validate_filename(NULL))           { FAIL("NULL"); return; }
    PASS();
}

static void test_integer_overflow_prevention(void)
{
    TEST("allocate_buffer — overflow prevention");
    extern void *allocate_buffer(int count, int size);

    /* 正常情况 */
    void *p = allocate_buffer(100, 1);
    if (!p) { FAIL("normal allocation failed"); return; }
    free(p);

    /* 溢出情况 */
    p = allocate_buffer(0x7fffffff, 4);
    if (p) { FAIL("overflow should return NULL"); free(p); return; }

    /* 负数 */
    p = allocate_buffer(-1, 4);
    if (p) { FAIL("negative count should return NULL"); free(p); return; }

    PASS();
}

static void test_safe_parse(void)
{
    TEST("safe_parse_long");
    long val;

    if (safe_parse_long("abc", &val))          { FAIL("abc should fail"); return; }
    if (safe_parse_long("12abc", &val))         { FAIL("12abc should fail"); return; }
    if (!safe_parse_long("123", &val))          { FAIL("123 should pass"); return; }
    if (val != 123)                             { FAIL("wrong value"); return; }
    if (!safe_parse_long("0", &val) || val != 0) { FAIL("0 should pass"); return; }

    PASS();
}

static void test_safe_strncpy(void)
{
    TEST("safe_strncpy — truncation");
    char buf[8];
    safe_strncpy(buf, "Hello World!", sizeof(buf));
    if (buf[7] != '\0')      { FAIL("not null-terminated"); return; }
    if (strlen(buf) > 7)     { FAIL("overflow"); return; }
    if (strcmp(buf, "Hello W") != 0) { FAIL("wrong content"); return; }

    PASS();
}

int main(void)
{
    printf("╔══════════════════════════════════════╗\n");
    printf("║   FTS File Handler — Security Tests ║\n");
    printf("╚══════════════════════════════════════╝\n\n");

    test_filename_validation();
    test_filename_validation_rejects();
    test_integer_overflow_prevention();
    test_safe_parse();
    test_safe_strncpy();

    printf("\n────────────────────────────────────────\n");
    printf("  Results: %d/%d passed\n", tests_passed, tests_run);
    printf("────────────────────────────────────────\n");

    return tests_passed == tests_run ? 0 : 1;
}
