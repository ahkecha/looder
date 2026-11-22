#include <stdio.h>
#include <stdlib.h>

void run_pe_tests(int *pass, int *fail);
void run_cmdline_tests(int *pass, int *fail);
void run_gate_tests(int *pass, int *fail);
void run_pe_map_tests(int *pass, int *fail);

int main(void)
{
    int pass = 0, fail = 0;

    printf("=== pe tests ===\n");
    run_pe_tests(&pass, &fail);

    printf("=== gate tests ===\n");
    run_gate_tests(&pass, &fail);

    printf("=== cmdline tests ===\n");
    run_cmdline_tests(&pass, &fail);

    printf("=== pe map tests ===\n");
    run_pe_map_tests(&pass, &fail);

    printf("\n%d passed, %d failed\n", pass, fail);
    return fail ? EXIT_FAILURE : EXIT_SUCCESS;
}
