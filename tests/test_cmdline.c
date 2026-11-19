#include <stdio.h>
#include "cmdline.h"

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%s:%d] %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static void test_basic(void)
{
    CHECK(cmdline_has_flag("looder.exe --verbose", "--verbose") == 1,
          "flag at end");
    CHECK(cmdline_has_flag("looder.exe --verbose --help", "--verbose") == 1,
          "flag in middle");
    CHECK(cmdline_has_flag("looder.exe --verbose --help", "--help") == 1,
          "flag at end of two");
    CHECK(cmdline_has_flag("looder.exe", "--verbose") == 0,
          "flag not present");
    CHECK(cmdline_has_flag("", "--verbose") == 0,
          "empty cmdline");
    CHECK(cmdline_has_flag("looder.exe --verbose", "") == 0,
          "empty flag");
}

static void test_no_partial_match(void)
{
    /* "--verbosefoo" should NOT match "--verbose" */
    CHECK(cmdline_has_flag("looder.exe --verbosefoo", "--verbose") == 0,
          "no match on prefix of longer token");
    /* "--verb" should NOT match "--verbose" */
    CHECK(cmdline_has_flag("looder.exe --verb", "--verbose") == 0,
          "no match on shorter token");
    /* embedded: "foo--verbose" should NOT match "--verbose" */
    CHECK(cmdline_has_flag("looder.exe foo--verbose", "--verbose") == 0,
          "no match embedded in word");
}

static void test_case_sensitivity(void)
{
    /* Flags are case-sensitive */
    CHECK(cmdline_has_flag("looder.exe --Verbose", "--verbose") == 0,
          "case-sensitive: capital V does not match");
    CHECK(cmdline_has_flag("looder.exe --VERBOSE", "--verbose") == 0,
          "case-sensitive: all caps does not match");
    CHECK(cmdline_has_flag("looder.exe --verbose", "--Verbose") == 0,
          "case-sensitive: query capitalised, cmdline lower");
}

static void test_repeated(void)
{
    CHECK(cmdline_has_flag("looder.exe --verbose --verbose", "--verbose") == 1,
          "repeated flag still matches");
}

static void test_null(void)
{
    CHECK(cmdline_has_flag(0, "--verbose") == 0, "NULL cmdline");
    CHECK(cmdline_has_flag("looder.exe", 0)  == 0, "NULL flag");
}

static void test_first_token(void)
{
    /* Flag is the entire string (no preceding space) */
    CHECK(cmdline_has_flag("--verbose", "--verbose") == 1,
          "flag is entire cmdline");
    /* Flag starts at position 0 of a multi-token string */
    CHECK(cmdline_has_flag("--verbose --help", "--verbose") == 1,
          "flag at start, followed by space");
}

static void test_path_with_spaces(void)
{
    /* A quoted path containing a flag substring should not match */
    CHECK(cmdline_has_flag("\"C:\\Program Files\\looder.exe\" --verbose", "--verbose") == 1,
          "flag after quoted path");
    /* The quoted path itself does not contain a matching word boundary */
    CHECK(cmdline_has_flag("\"C:\\--verbose\\looder.exe\"", "--verbose") == 0,
          "flag inside quoted path: no word boundary before");
}

void run_cmdline_tests(int *pass, int *fail)
{
    test_basic();
    test_no_partial_match();
    test_case_sensitivity();
    test_repeated();
    test_null();
    test_first_token();
    test_path_with_spaces();
    *pass += g_pass;
    *fail += g_fail;
}
