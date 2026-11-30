#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

#include "patrol_common.h"

#define PATROL_VERSION 2

/*
 * v2 变更说明:
 *   1. 新增 check_network 巡检项(位于 check_disk 之前, 会改变后续函数的
 *      源码行号与指令地址);
 *   2. 本注释块故意占多行, 进一步拉开两版之间同一函数的行号差距。
 *
 * 以上差异用于验证: 发布目录换版后, 诊断 API 仍按进程实际运行的版本
 * (采样自 /proc/<pid>/exe 的旧版 ELF)解析旧进程报出的地址,
 * 而不是按磁盘上的新版文件解析。
 */

__attribute__((noinline))
static void check_network(char *out, size_t n) {
    snprintf(out, n, "network: ok");
}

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
    check_network(report, sizeof(report));
    printf("REPORT version=%d check_disk=%p check_memory=%p check_network=%p patrol_once=%p libc_printf=%p\n",
           PATROL_VERSION,
           (void *)check_disk, (void *)check_memory, (void *)check_network,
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
