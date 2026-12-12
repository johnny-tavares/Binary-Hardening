cmake_minimum_required(VERSION 3.20)

project(binary_silhouette LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(LLVM REQUIRED CONFIG)

message(STATUS "LLVM version: ${LLVM_PACKAGE_VERSION}")
message(STATUS "LLVM config: ${LLVM_DIR}")

include_directories(${LLVM_INCLUDE_DIRS})
add_definitions(${LLVM_DEFINITIONS})

add_executable(binary-silhouette
    src/main.cpp
    src/ElfRewrite.cpp
)

llvm_map_components_to_libnames(LLVM_LIBS
    Support
    Object
    MC
    MCDisassembler
    TargetParser
    ARMInfo
    ARMDesc
    ARMDisassembler
)

target_link_libraries(binary-silhouette PRIVATE ${LLVM_LIBS})
