# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.22)
project(ecc_core C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(ECC_ENABLE_ASAN "Enable ASan and UBSan" OFF)
option(ECC_ENABLE_ANALYZER "Enable GCC -fanalyzer" OFF)

add_library(ecc_core STATIC
    src/sha256.c
    src/sha512.c
    src/fe25519.c
    src/sc25519.c
    src/x25519.c
    src/ed25519.c
    src/p256_math.c
    src/ecdsa_p256.c
)

target_include_directories(ecc_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(ecc_core PUBLIC ECC_BUILD_SEED=422713ULL)
target_compile_options(ecc_core PRIVATE -Wall -Wextra -Werror -Wshadow -Wformat=2 -O2 -g)

if(ECC_ENABLE_ANALYZER)
    target_compile_options(ecc_core PRIVATE -fanalyzer)
endif()

if(ECC_ENABLE_ASAN)
    target_compile_options(ecc_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(ecc_core PUBLIC -fsanitize=address,undefined)
endif()

add_executable(test_smoke test_smoke.c)
target_link_libraries(test_smoke PRIVATE ecc_core)
target_compile_options(test_smoke PRIVATE -Wall -Wextra -Werror -Wshadow -Wformat=2 -O2 -g)
