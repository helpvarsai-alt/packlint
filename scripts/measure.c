/*
 * Tiny launcher for benchmark runs: prints "wall_seconds peak_rss_mib exit_code"
 * for one child. A small parent matters: on Linux the fork/exec child inherits
 * the parent's resident memory as its RSS high-water mark until exec, so a big
 * parent (like a Python interpreter) hides the child's real peak RSS.
 *
 * Usage: measure <stderr-file> <command> [args...]
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: measure <stderr-file> <command> [args...]\n");
        return 2;
    }
    const char *err_path = argv[1];
    struct timeval start, end;
    gettimeofday(&start, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        int err = open(err_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (err >= 0) {
            dup2(err, STDERR_FILENO);
            close(err);
        }
        execvp(argv[2], &argv[2]);
        _exit(127);
    }

    int status = 0;
    struct rusage ru;
    if (wait4(pid, &status, 0, &ru) < 0) {
        perror("wait4");
        return 2;
    }
    gettimeofday(&end, NULL);
    double wall = (double)(end.tv_sec - start.tv_sec) +
                  (double)(end.tv_usec - start.tv_usec) / 1e6;
#ifdef __APPLE__
    double rss_mib = (double)ru.ru_maxrss / (1024.0 * 1024.0);
#else
    double rss_mib = (double)ru.ru_maxrss / 1024.0;
#endif
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    printf("%.6f %.1f %d\n", wall, rss_mib, code);
    return 0;
}
