#!/usr/bin/env bash
# ipsec IKEv2 daemon 编译脚本

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${ROOT}/build"
BUILD_TYPE="${BUILD_TYPE:-Release}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

usage() {
    cat <<EOF
用法: $0 [命令] [选项]

命令:
  (无)            编译 (默认 Release)
  clean           仅清理 build 目录，不编译
  rebuild         清理后重新编译 (等同 clean + build)

选项:
  -h, --help      显示帮助
  -c, --clean     编译前先清理 (与 rebuild 相同)
  -d, --debug     Debug 构建 (默认 Release)
  -j, --jobs N    并行编译任务数 (默认: ${JOBS})
  --install-deps  安装编译依赖 (需 root: apt)

示例:
  $0              # Release 编译
  $0 clean        # 仅清理
  $0 rebuild      # 清理后重编
  $0 -d           # Debug 编译
  $0 -c           # 清理后编译
  $0 -j 8         # 8 线程编译
EOF
}

check_deps() {
    local missing=()
    command -v cmake >/dev/null 2>&1 || missing+=(cmake)
    command -v g++   >/dev/null 2>&1 || missing+=(g++)
    if ! pkg-config --exists openssl 2>/dev/null && \
       ! ldconfig -p 2>/dev/null | grep -q libcrypto; then
        missing+=(libssl-dev)
    fi
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "缺少依赖: ${missing[*]}"
        echo "运行: $0 --install-deps   或   sudo apt install build-essential cmake libssl-dev"
        exit 1
    fi
}

install_deps() {
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update
        sudo apt-get install -y build-essential cmake libssl-dev pkg-config
    else
        echo "请手动安装: cmake g++ libssl-dev"
        exit 1
    fi
}

do_clean() {
    if [[ -d "${BUILD_DIR}" ]]; then
        echo "==> 清理 ${BUILD_DIR}"
        if [[ -f "${BUILD_DIR}/Makefile" ]] && command -v cmake >/dev/null 2>&1; then
            cmake --build "${BUILD_DIR}" --target clean 2>/dev/null || true
        fi
        rm -rf "${BUILD_DIR}"
        echo "清理完成"
    else
        echo "无需清理: ${BUILD_DIR} 不存在"
    fi
}

do_build() {
    check_deps
    mkdir -p "${BUILD_DIR}"

    echo "==> CMake 配置 (${BUILD_TYPE})"
    cmake -S "${ROOT}" -B "${BUILD_DIR}" \
        -DCMAKE_BUILD_TYPE="${BUILD_TYPE}"

    echo "==> 编译 (${JOBS} jobs)"
    cmake --build "${BUILD_DIR}" -j"${JOBS}"

    echo ""
    echo "编译完成: ${BUILD_DIR}/ipsec-daemon"
    echo "运行示例:"
    echo "  ${BUILD_DIR}/ipsec-daemon"
    echo "  ${BUILD_DIR}/ipsec-daemon --initiate"
}

CLEAN=false
INSTALL_DEPS=false
COMMAND="build"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        clean) COMMAND="clean"; shift ;;
        rebuild) COMMAND="rebuild"; shift ;;
        -c|--clean) CLEAN=true; shift ;;
        -d|--debug) BUILD_TYPE=Debug; shift ;;
        -j|--jobs) JOBS="$2"; shift 2 ;;
        --install-deps) INSTALL_DEPS=true; shift ;;
        *) echo "未知参数: $1"; usage; exit 1 ;;
    esac
done

if [[ "${INSTALL_DEPS}" == true ]]; then
    install_deps
    exit 0
fi

case "${COMMAND}" in
    clean)
        do_clean
        exit 0
        ;;
    rebuild)
        do_clean
        do_build
        ;;
    build)
        [[ "${CLEAN}" == true ]] && do_clean
        do_build
        ;;
esac
