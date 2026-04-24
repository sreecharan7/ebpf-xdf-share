#include<stdio.h>
#include<signal.h>
#include<unistd.h>
#include<bpf/bpf.h>
#include "cpu_time.bpf.skel.h"

static volatile int running = 1;

static void signal_handler(int sig){
    running=0;
}

int main(){
    struct cpu_time_bpf *skel;
    int err;
    signal(SIGINT,signal_handler);
    
    skel=cpu_time_bpf__open_and_load();

    if(!skel){
        fprintf(stderr,"failed to open/load skeleton \n");
        return 1;
    }

    err=cpu_time_bpf__attach(skel);
    
    if(err){
        fprintf(stderr,"failed to attacth to tracepoint \n");
        goto cleanup;
    }

    int cpu_map_fd = bpf_map__fd(skel->maps.cpu_time);
    int comms_map_fd=bpf_map__fd(skel->maps.comms);

    int numcpus = libbpf_num_possible_cpus();
    uint64_t  *val;
    val=calloc(numcpus,sizeof(uint64_t));
    if(!val) goto cleanup;
    char comm[16] = {};

    while(running){
        uint32_t  key= 0 ;
        uint32_t  next_key;

        while(bpf_map_get_next_key(cpu_map_fd,&key,&next_key)==0){
            if(bpf_map_lookup_elem(cpu_map_fd,&next_key,val)==0){
                uint64_t sum=0;
                for(int i=0;i<numcpus;i++){
                    sum+=val[i];
                }
                if(bpf_map_lookup_elem(comms_map_fd,&next_key,comm)!=0){
                    snprintf(comm,sizeof(comm),"Unkown");
                }
                printf("%-6u %-16s %.2f \n",next_key,comm,(double)sum/1e6);
            }
            key=next_key;
        }
        printf("---------------\n");
        sleep(2);
    }

cleanup:
    cpu_time_bpf__destroy(skel);
    return 0;
}