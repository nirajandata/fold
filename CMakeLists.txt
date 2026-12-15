cmake_minimum_required(VERSION 4.5)

project(
    fold
    VERSION 0.1.0
    DESCRIPTION "A C++ linker"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(fold src/main.cpp)
target_sources(fold
    PRIVATE
        FILE_SET CXX_MODULES
        TYPE CXX_MODULES
        FILES src/fold.cppm
    PRIVATE
        src/linker.cpp
)
target_compile_features(fold PRIVATE cxx_std_26)

enable_testing()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    find_program(AS_EXECUTABLE as)
    find_program(AR_EXECUTABLE ar)
    if(AS_EXECUTABLE AND AR_EXECUTABLE)
        add_test(
            NAME linker-smoke
            COMMAND
                ${CMAKE_COMMAND}
                "-DFOLD=$<TARGET_FILE:fold>"
                "-DASSEMBLER=${AS_EXECUTABLE}"
                "-DARCHIVER=${AR_EXECUTABLE}"
                "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/linker-smoke"
                "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/linker_smoke.cmake"
        )
    endif()
endif()
