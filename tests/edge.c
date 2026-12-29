#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
__attribute__((noipa)) long big(long v) { volatile long x = v; for (volatile int i = 0; i < 2; i++) x += 0; return x; }
#ifdef SLOW
__attribute__((constructor)) static void slow(void) { sleep(7); }
#endif
static sigjmp_buf jb;
static void onsegv(int n) { siglongjmp(jb, 1); }
int main(int c, char **v) {
    char *m = c > 1 ? v[1] : "";
    if (!strcmp(m, "chain"))
        for (int d = 1; d <= 6; d++) { pid_t p = fork(); if (p) { waitpid(p, 0, 0); _exit(0); } close(open("/etc/hostname", 0)); printf("d%d\n", d); fflush(stdout); }
    if (!strcmp(m, "crash")) { open("/etc/LASTFILE", 0); *(volatile int *)0 = 1; }
    if (!strcmp(m, "ret")) { big(0x1FFFFFFFF); big(0x7f00fffff800); big(-5000000000); big(-7); big(42); fopen("/nope", "r"); }
    if (!strcmp(m, "altstack")) {
        stack_t st = {.ss_sp = malloc(8192), .ss_size = 8192};
        sigaltstack(&st, 0);
        struct sigaction a = {.sa_handler = onsegv, .sa_flags = SA_ONSTACK};
        sigaction(SIGSEGV, &a, 0);
        volatile int n = 0;
        while (n < 200) if (!sigsetjmp(jb, 1)) *(volatile int *)0 = 1; else n++;
        printf("handled %d\n", n);
    }
    puts("end"); return 0;
}
