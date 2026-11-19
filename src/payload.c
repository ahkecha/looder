/*
 * Default payload stub.
 *
 * Replace this file with the .c produced by tools/encrypt_shellcode.py:
 *
 *   python3 tools/encrypt_shellcode.py shellcode.bin -o src/payload.c
 *
 * When encrypted_shellcode_len is 0 the harness prints a size warning and
 * skips execution.
 */
unsigned char encrypted_shellcode[] = {0};
unsigned long encrypted_shellcode_len = 0;
