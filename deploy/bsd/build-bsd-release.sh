#!/bin/sh
# 一键交叉编译 Linux + FreeBSD (amd64/arm64) + OpenBSD (amd64/arm64) + NetBSD (amd64) 全平台静态二进制（Server + Agent 合一）
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "${ROOT_DIR}"

mkdir -p dist

build_one() {
    os="$1"
    arch="$2"
    out="dist/op-audit-${os}-${arch}"
    echo "[BUILD] ${os}/${arch} -> ${out}"
    CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build -trimpath -ldflags="-s -w" -o "${out}" .
}

build_one linux amd64
build_one freebsd amd64
build_one freebsd arm64
build_one openbsd amd64
build_one openbsd arm64
build_one netbsd amd64

(cd dist && sha256sum op-audit-* > SHA256SUMS)
ls -lh dist/
