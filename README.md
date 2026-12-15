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

`fold` links x86-64 little-endian ELF relocatable object files and static
archives into a static Linux executable. It resolves common symbols, discards
duplicate COMDAT groups, and supports thin archives and archive rescanning
groups. The default entry point is `_start`; select another with `-e SYMBOL` or
`--entry=SYMBOL`.

Supported relocations include `R_X86_64_64`, `PC64`, `32`, `32S`, `PC32`,
`PLT32`, `16`, `PC16`, `8`, `PC8`, `SIZE32`, `SIZE64`, `GOTPCREL`,
`GOTPCRELX`, and `REX_GOTPCRELX`. GOTPCREL relocations are relaxed for supported
`mov` instructions when producing this static executable.

```sh
as --64 -o start.o start.s
./cmake-build-debug/fold -o program start.o
./program
```

Static archives can be passed as input files; members are extracted to satisfy
currently unresolved symbols. Use `--start-group` and `--end-group` when
archives have circular dependencies. Linker scripts currently support only
`ENTRY`, `INPUT`, and `GROUP` directives; `SECTIONS` and full GNU ld script
compatibility are not implemented. Shared libraries, dynamic linking, TLS, and
other x86-64 relocation types are also not supported yet.
