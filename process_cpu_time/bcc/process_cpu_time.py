from bcc import BPF
import time


b=BPF(text=open("process_cpu_time_bcc.c").read())


try:
    while True :
        time.sleep(2)
        cpu_map= b.get_table("cpu_time")
        for k,v in b["cpu_time"].items() :
            print(f"{k.value:<6}  {v.value/1e6:.2f}")
except KeyboardInterrupt:
    pass