CLANG ?= clang
CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra
BPF_CFLAGS ?= -O2 -g -target bpf
INCLUDES := -Iinclude
BUILD_DIR := build

.PHONY: all clean

all: $(BUILD_DIR)/xdp_shieldlb_kern.o $(BUILD_DIR)/xdp_shieldlb_user

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/xdp_shieldlb_kern.o: src/xdp_shieldlb_kern.c include/xdp_shieldlb.h | $(BUILD_DIR)
	$(CLANG) $(BPF_CFLAGS) $(INCLUDES) -c $< -o $@

$(BUILD_DIR)/xdp_shieldlb_user: src/xdp_shieldlb_user.c include/xdp_shieldlb.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< -lbpf -lelf -o $@

clean:
	rm -rf $(BUILD_DIR)
