#include <uapi/linux/ptrace.h>
#include<linux/sched.h>

BPF_HASH(start,u32,u64);
BPF_HASH(cpu_time,u32,u64);

TRACEPOINT_PROBE(sched, sched_switch){
    u64 ts = bpf_ktime_get_ns();
    u32 pre_pid = args->prev_pid;
    u64 *tsp=start.lookup(&pre_pid);
    if(tsp){
        u64 delta=ts-*tsp;
        u64 *total=cpu_time.lookup(&pre_pid);
        if(total){
            *total+=delta;
        }else{
            cpu_time.update(&pre_pid,&delta);
        }
        start.delete(&pre_pid);
    }
    u32 next_pid = args->next_pid;
    start.update(&next_pid,&ts);
    return 0;
}
