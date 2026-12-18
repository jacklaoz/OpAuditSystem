BINARY := op-audit

# 自动探测 libbpf 头文件目录与 llvm-strip 工具
KVER := $(shell uname -r)
LIBBPF_FALLBACK := /usr/src/linux-headers-$(KVER)/tools/bpf/resolve_btfids/libbpf/include
ifeq ($(wildcard /usr/include/bpf/bpf_helpers.h),)
  ifneq ($(wildcard $(LIBBPF_FALLBACK)/bpf/bpf_helpers.h),)
    export BPF2GO_CFLAGS := -I$(LIBBPF_FALLBACK)
  endif
endif

ifeq ($(shell command -v llvm-strip 2>/dev/null),)
  LLVM_STRIP_FALLBACK := $(lastword $(sort $(wildcard /usr/bin/llvm-strip-*)))
  ifneq ($(LLVM_STRIP_FALLBACK),)
    export BPF2GO_STRIP := $(LLVM_STRIP_FALLBACK)
  endif
endif

.PHONY: all vmlinux generate frontend build docs test clean

all: vmlinux generate frontend build

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

generate:
	go generate .

frontend:
	cd web && (test -d node_modules || npm install) && npm run build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) .

docs:
	python3 docs/build_docs.py

test:
	go test -v ./...

clean:
	rm -f $(BINARY) bpf_bpfel.go bpf_bpfel.o bpf_bpfeb.go bpf_bpfeb.o bpf/vmlinux.h
	rm -rf web/dist
