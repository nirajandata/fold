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

add_library(fold_core INTERFACE)
target_include_directories(fold_core INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

add_executable(fold src/main.cpp)
target_link_libraries(fold PRIVATE fold_core)
target_compile_features(fold PRIVATE cxx_std_26)

enable_testing()
