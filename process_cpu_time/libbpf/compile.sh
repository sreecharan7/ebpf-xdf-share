#/bin/bash

if [[ ! -f "vmlinux.h" ]]; then
    echo "generating vmlinux...";
    bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h        
fi

clang -O2 -g -target bpf -c cpu_time.bpf.c -o cpu_time.bpf.o   

llvm-strip -g cpu_time.bpf.o

# bpftool gen skeleton cpu_time.bpf.o > cpu_time.bpf.skel.h   

# gcc -O2 -g  cpu_time.c -o cpu_time.out -lbpf  
