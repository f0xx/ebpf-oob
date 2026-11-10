/*
 * Filter plugin ABI v1.
 *
 * SPEC-005 is the behavioral contract. This header is the layout contract.
 * Fields may be appended only by bumping OOB_FILTER_ABI_V1.
 * Discriminants must match SPEC-003 and ebpf-oob-core.
 *
 * kind execve = 1
 * kind open = 2
 * kind connect = 3
 * kind ptrace = 4
 * kind memfd_create = 5
 * kind mmap = 6
 * kind mprotect = 7
 * kind setuid = 8
 * kind exit = 9
 * kind bpf = 10
 * kind module_load = 11
 * kind ld_preload = 12
 * kind oom = 13
 * kind crash = 14
 * kind external = 15
 * kind xfrm = 16
 * kind lsm_denial = 17
 *
 * action none = 0
 * action suspend = 1
 * action kill = 2
 * action deny = 3
 */

#ifndef OOB_FILTER_H
#define OOB_FILTER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OOB_FILTER_ABI_V1 1

typedef struct oob_event_view {
    uint64_t id;
    uint64_t ts_ns;
    uint32_t kind;
    int32_t pid;
    int32_t tid;
    int32_t ppid;
    uint32_t uid;
    uint32_t gid;
    uint64_t cgroup_id;
    uint32_t runtime;
    const uint8_t *comm;
    uint32_t comm_len;
    const uint8_t *exe;
    uint32_t exe_len;
} oob_event_view;

typedef struct oob_recommendation {
    uint32_t action;
    float confidence;
    uint32_t reason_code;
} oob_recommendation;

typedef struct oob_host_api {
    uint32_t abi;
    void *ctx;
    int (*log)(void *ctx, int level, const char *msg);
    int (*annotate)(void *ctx, const char *key, const uint8_t *val, uint32_t len);
} oob_host_api;

typedef struct oob_filter {
    uint32_t abi;
    const char *name;
    int (*init)(const struct oob_host_api *host, const uint8_t *config, uint32_t config_len);
    int (*on_event)(const struct oob_event_view *event, struct oob_recommendation *out);
    void (*shutdown)(void);
} oob_filter;

/* Shared objects export this symbol: oob_filter_v1 */
#define OOB_FILTER_ENTRY_SYMBOL "oob_filter_v1"

typedef const struct oob_filter *(*oob_filter_entrypoint)(void);

#ifdef __cplusplus
}
#endif

#endif /* OOB_FILTER_H */
