cmake_minimum_required(VERSION 3.16)
project(ebpf-oob VERSION 0.0.1 LANGUAGES NONE)

# Cargo builds the Rust workspace. This file generates init scripts and runs
# the host tests. It does not install anything under /etc.

set(PREFIX "/usr/local" CACHE STRING "Prefix recorded in generated init scripts")
set(SYSCONFDIR "/etc" CACHE STRING "Config directory recorded in generated init scripts")

find_program(CARGO cargo REQUIRED)
find_program(PYTHON3 python3 REQUIRED)

set(INIT_DIR ${CMAKE_BINARY_DIR}/init)
file(MAKE_DIRECTORY ${INIT_DIR})
configure_file(${CMAKE_SOURCE_DIR}/init/ebpf-oobd.openrc.in ${INIT_DIR}/ebpf-oobd @ONLY)
configure_file(${CMAKE_SOURCE_DIR}/init/ebpf-oobd.service.in ${INIT_DIR}/ebpf-oobd.service @ONLY)

add_custom_target(ebpf-oob-bins ALL
    COMMAND ${CARGO} build --workspace --manifest-path ${CMAKE_SOURCE_DIR}/Cargo.toml
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    USES_TERMINAL
    VERBATIM)

add_custom_target(check
    COMMAND ${CARGO} test --workspace --manifest-path ${CMAKE_SOURCE_DIR}/Cargo.toml
    COMMAND ${CMAKE_COMMAND} -E env
        PYTHONPATH=${CMAKE_SOURCE_DIR}/clients/tray
        EBPF_OOB_INIT_DIR=${INIT_DIR}
        EBPF_OOB_BIN=${CMAKE_SOURCE_DIR}/target/debug/ebpf-oobd
        ${PYTHON3} -m unittest discover -s ${CMAKE_SOURCE_DIR}/tests -v
    COMMAND ${CMAKE_SOURCE_DIR}/testing/scripts/run.sh local
    DEPENDS ebpf-oob-bins
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    USES_TERMINAL
    VERBATIM)
