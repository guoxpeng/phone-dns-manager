cmake_minimum_required(VERSION 3.16)
project(pdm_v32_control LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# 原核心库：本工程内置 core/（未改动的原核心副本）；也可显式 -DPDM_CORE_DIR=<path>
set(PDM_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/core" CACHE PATH "Untouched pdm core library (contains include/ and src/)")
if(NOT EXISTS "${PDM_CORE_DIR}/include/pdm/core.hpp")
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../原核心库_未改动/include/pdm/core.hpp")
    set(PDM_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../原核心库_未改动")
  else()
    message(FATAL_ERROR "PDM_CORE_DIR 无效：${PDM_CORE_DIR}（需包含 include/pdm/core.hpp）")
  endif()
endif()

find_package(Threads REQUIRED)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  set(PDM_WARN -Wall -Wextra -Wpedantic -Werror)
endif()

# 控制面所需的原核心源（不修改）
add_library(pdm_core STATIC
  ${PDM_CORE_DIR}/src/core.cpp
  ${PDM_CORE_DIR}/src/coordinator.cpp
  ${PDM_CORE_DIR}/src/transaction.cpp
  ${PDM_CORE_DIR}/src/vpn_link.cpp
)
target_include_directories(pdm_core PUBLIC ${PDM_CORE_DIR}/include)
target_link_libraries(pdm_core PUBLIC Threads::Threads)
target_compile_options(pdm_core PRIVATE ${PDM_WARN})

# daemon 是 POSIX 程序（Android/Linux）；Windows 主机只构建单元测试
if(UNIX)
  add_executable(pdm_daemon src/pdm_daemon.cpp)
  target_include_directories(pdm_daemon PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(pdm_daemon PRIVATE pdm_core)
  target_compile_options(pdm_daemon PRIVATE ${PDM_WARN})
endif()

# 协议 / 配置 / CAS / 去重 单元测试（跨平台可运行）
add_executable(pdm_unit_tests tests/unit_tests.cpp)
target_include_directories(pdm_unit_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(pdm_unit_tests PRIVATE pdm_core)
target_compile_options(pdm_unit_tests PRIVATE ${PDM_WARN})

enable_testing()
add_test(NAME pdm_unit_tests COMMAND pdm_unit_tests)

# 可选：原核心 1226 项主机测试（需 POSIX/Linux；原核心未改，直接编译原 tests）
option(PDM_BUILD_CORE_TESTS "Build untouched core host tests (Linux/POSIX)" OFF)
if(PDM_BUILD_CORE_TESTS)
  add_executable(pdm_core_tests
    ${PDM_CORE_DIR}/tests/core_tests.cpp
    ${PDM_CORE_DIR}/src/core.cpp
    ${PDM_CORE_DIR}/src/coordinator.cpp
    ${PDM_CORE_DIR}/src/transaction.cpp
    ${PDM_CORE_DIR}/src/vpn_link.cpp
    ${PDM_CORE_DIR}/src/lease_store.cpp
    ${PDM_CORE_DIR}/src/netlink.cpp
  )
  target_include_directories(pdm_core_tests PRIVATE ${PDM_CORE_DIR}/include)
  target_link_libraries(pdm_core_tests PRIVATE Threads::Threads)
  add_test(NAME pdm_core_tests COMMAND pdm_core_tests)
endif()
