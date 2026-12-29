#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
volatile int sink;
char secret[] = "hunter2-in-memory";
__attribute__((noipa)) int add(int a, int b) { for (volatile int i = 0; i < b; i++) a++; return a; }
__attribute__((noipa)) int tiny(int a) { return a; }
__attribute__((noinline)) static int check(const char *s) { __asm__ volatile(""); return strcmp(s, secret); }
static void work(void) {
    int f = open("/etc/hostname", O_RDONLY); char b[64];
    if (f >= 0) { read(f, b, sizeof b); close(f); }
    open("/nonexistent", O_RDONLY);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(5353), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    connect(s, (void *)&a, sizeof a); send(s, "ping", 4, 0); close(s);
    syscall(SYS_getpid); sink = tiny(1) + add(2, 3) + check("guess");
}
int main(int c, char **v) {
    const char *mode = c > 1 ? v[1] : "once";
    if (!strcmp(mode, "loop")) { mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); for (;;) { work(); usleep(50000); } }
    if (!strcmp(mode, "fork")) { if (!fork()) { execl(v[0], v[0], "once", NULL); _exit(1); } wait(0); }
    if (!strcmp(mode, "forkloop")) { if (!fork()) for (;;) { work(); usleep(50000); } wait(0); }
    if (!strcmp(mode, "system")) system("echo from-shell");
    if (!strcmp(mode, "cat")) { char l[64]; if (fgets(l, 64, stdin)) printf("got %s", l); }
    work(); printf("done %s\n", mode); return 0;
}
