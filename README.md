# fold

A C++26 module-based static ELF linker for x86-64 Linux.

## Build

```sh
cmake --preset debug
cmake --build --preset debug
./cmake-build-debug/fold --help
```

CMake 4.5 or newer is required.

## Current scope

`fold` links x86-64 little-endian ELF relocatable object files into a static
Linux executable. The input objects must provide an `_start` entry point and
resolve all non-weak symbols without shared libraries. Supported relocations are
`R_X86_64_64`, `R_X86_64_PC32`, `R_X86_64_PLT32`, `R_X86_64_32`, and
`R_X86_64_32S`.

```sh
as --64 -o start.o start.s
./cmake-build-debug/fold -o program start.o
./program
```
