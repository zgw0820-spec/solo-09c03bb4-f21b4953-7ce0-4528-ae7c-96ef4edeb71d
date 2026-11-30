#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

#include "patrol_common.h"

#define PATROL_VERSION 1

__attribute__((noinline))
static void check_disk(char *out, size_t n) {
    snprintf(out, n, "disk: ok");
}

__attribute__((noinline))
static void check_memory(char *out, size_t n) {
    snprintf(out, n, "memory: ok");
}

/* 模拟一轮巡检: 上报若干指令地址(函数入口), 供诊断 API 定位源码。 */
static void patrol_once(void) {
    char report[128];
    check_disk(report, sizeof(report));
    check_memory(report, sizeof(report));
    printf("REPORT version=%d check_disk=%p check_memory=%p patrol_once=%p libc_printf=%p\n",
           PATROL_VERSION,
           (void *)check_disk, (void *)check_memory,
           (void *)patrol_once, (void *)printf);
    fflush(stdout);
}

int main(void) {
    printf("PATROL v%d up\n", PATROL_VERSION);
    patrol_print_identity(PATROL_VERSION);
    for (;;) {
        patrol_once();
        sleep(5);
    }
    return 0;
}
