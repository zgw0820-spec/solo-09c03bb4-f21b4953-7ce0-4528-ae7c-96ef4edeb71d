#ifndef PATROL_COMMON_H
#define PATROL_COMMON_H

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * 读取本进程启动时间(/proc/self/stat 第 22 字段, 单位 jiffies)。
 * 与 boot_id 一起构成"进程启动标识", 供诊断 API 核验进程身份(防 PID 复用)。
 */
static unsigned long patrol_start_time(void) {
    char buf[4096];
    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    char *rp = strrchr(buf, ')');
    if (!rp) {
        return 0;
    }
    int field = 3; /* ')' 之后第一个字段是第 3 字段(state) */
    char *save = NULL;
    for (char *tok = strtok_r(rp + 2, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        if (field == 22) {
            return strtoul(tok, NULL, 10);
        }
        field++;
    }
    return 0;
}

static void patrol_boot_id(char *out, size_t n) {
    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!f) {
        out[0] = '\0';
        return;
    }
    if (!fgets(out, (int)n, f)) {
        out[0] = '\0';
    }
    fclose(f);
    out[strcspn(out, "\n")] = '\0';
}

/* 打印一行可直接用于 POST /v1/samples 的进程身份信息。 */
static void patrol_print_identity(int version) {
    char boot_id[64];
    patrol_boot_id(boot_id, sizeof(boot_id));
    printf("IDENTITY {\"pid\":%d,\"start_time\":%lu,\"boot_id\":\"%s\",\"version\":%d}\n",
           getpid(), patrol_start_time(), boot_id, version);
    fflush(stdout);
}

#endif /* PATROL_COMMON_H */
