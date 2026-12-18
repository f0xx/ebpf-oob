#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct pt_regs;

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct event {
    __u32 pid;
    __u32 kind;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 262144);
} events SEC(".maps");

static __always_inline int push(__u32 kind)
{
    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    event->pid = id >> 32;
    event->kind = kind;
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("kprobe/__x64_sys_execve")
int kp_execve(struct pt_regs *ctx)
{
    (void)ctx;
    return push(1);
}

SEC("kprobe/__x64_sys_ptrace")
int kp_ptrace(struct pt_regs *ctx)
{
    (void)ctx;
    return push(4);
}

SEC("kprobe/__x64_sys_memfd_create")
int kp_memfd(struct pt_regs *ctx)
{
    (void)ctx;
    return push(5);
}
