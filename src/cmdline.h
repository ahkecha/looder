#ifndef LOODER_CMDLINE_H
#define LOODER_CMDLINE_H

/*
 * Command-line flag detection.
 *
 * cmdline_has_flag(cmdline, flag) returns 1 if `flag` appears as a
 * complete word in `cmdline`.  "Complete word" means the match is
 * preceded by a space or the start of the string, and followed by
 * a space, NUL, or end of string.
 *
 * Both arguments are ordinary NUL-terminated ANSI strings.
 * GetCommandLineA() on Windows returns ANSI — this function consumes
 * that result directly.
 *
 * The comparison is case-sensitive.
 */
int cmdline_has_flag(const char *cmdline, const char *flag);

#endif /* LOODER_CMDLINE_H */
