#include "cmdline.h"

int cmdline_has_flag(const char *cmdline, const char *flag)
{
    const char *p;
    const char *f;

    if (!cmdline || !flag || !*flag) return 0;

    for (p = cmdline; *p; p++) {
        /* Require word boundary before the match */
        if (p != cmdline && *(p - 1) != ' ') continue;

        /* Try to match the flag at position p */
        for (f = flag; *f; f++, p++) {
            if (*p != *f) {
                p -= (f - flag); /* reset position */
                break;
            }
        }
        if (!*f) {
            /* Matched all of flag; require word boundary after */
            if (*p == '\0' || *p == ' ') return 1;
        }
    }
    return 0;
}
