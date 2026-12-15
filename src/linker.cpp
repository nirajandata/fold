module;

#include <elf.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

module fold;

namespace {

using Byte = unsigned char;
using Bytes = std::vector<Byte>;
constexpr std::uint64_t image_base = 0x400000;
constexpr std::uint64_t page_size = 0x1000;

[[noreturn]] void fail(const std::string& message) {
    throw std::runtime_error(message);
}

bool range_fits(std::uint64_t offset, std::uint64_t size, std::uint64_t total) {
    return offset <= total && size <= total - offset;
}

template <typename T>
T read_at(const Bytes& bytes, std::uint64_t offset, std::string_view what) {
    if (!range_fits(offset, sizeof(T), bytes.size())) {
        fail(std::string(what) + " is outside the input file");
    }
    T value{};
    std::memcpy(&value, bytes.data() + offset, sizeof(T));
    return value;
}

Bytes read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        fail("cannot open input file '" + path.string() + "'");
    }
    const auto end = input.tellg();
    if (end < 0) {
        fail("cannot determine size of input file '" + path.string() + "'");
    }
    Bytes bytes(static_cast<std::size_t>(end));
    input.seekg(0);
    if (!bytes.empty() && !input.read(reinterpret_cast<char*>(bytes.data()), end)) {
        fail("cannot read input file '" + path.string() + "'");
    }
    return bytes;
}

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
        fail("ELF section has invalid alignment");
    }
    if (value > std::numeric_limits<std::uint64_t>::max() - (alignment - 1)) {
        fail("ELF layout is too large");
    }
    return (value + alignment - 1) & ~(alignment - 1);
}

struct SymbolTable {
    std::vector<Elf64_Sym> symbols;
    Bytes strings;
};

struct SectionLocation {
    bool mapped = false;
    bool no_bits = false;
    std::uint64_t address = 0;
    std::uint64_t offset = 0;
};

struct InputFile {
    std::filesystem::path path;
    Bytes bytes;
    std::vector<Elf64_Shdr> sections;
    std::vector<SectionLocation> locations;
    std::vector<SymbolTable> symbol_tables;
    std::unordered_map<std::size_t, std::size_t> symbol_table_by_section;

    std::string symbol_name(const SymbolTable& table, const Elf64_Sym& symbol) const {
        if (symbol.st_name >= table.strings.size()) {
            fail(path.string() + ": invalid symbol name");
        }
        const auto* begin = reinterpret_cast<const char*>(table.strings.data() + symbol.st_name);
        const auto remaining = table.strings.size() - symbol.st_name;
        const auto* end = static_cast<const char*>(std::memchr(begin, '\0', remaining));
        if (end == nullptr) {
            fail(path.string() + ": unterminated symbol name");
        }
        return std::string(begin, end);
    }
};

InputFile load_input(const std::filesystem::path& path) {
    InputFile input{.path = path, .bytes = read_file(path)};
    if (input.bytes.size() < sizeof(Elf64_Ehdr)) {
        fail(path.string() + ": not an ELF64 object file");
    }

    const auto header = read_at<Elf64_Ehdr>(input.bytes, 0, "ELF header");
    if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
        header.e_ident[EI_CLASS] != ELFCLASS64 ||
        header.e_ident[EI_DATA] != ELFDATA2LSB ||
        header.e_type != ET_REL || header.e_machine != EM_X86_64 ||
        header.e_version != EV_CURRENT) {
        fail(path.string() + ": expected a little-endian x86-64 ELF relocatable object");
    }
    if (header.e_shentsize != sizeof(Elf64_Shdr) || header.e_shnum == 0 ||
        !range_fits(header.e_shoff,
                    static_cast<std::uint64_t>(header.e_shnum) * sizeof(Elf64_Shdr),
                    input.bytes.size())) {
        fail(path.string() + ": invalid ELF section table");
    }

    input.sections.reserve(header.e_shnum);
    for (std::uint16_t index = 0; index < header.e_shnum; ++index) {
        input.sections.push_back(read_at<Elf64_Shdr>(
            input.bytes, header.e_shoff + static_cast<std::uint64_t>(index) * sizeof(Elf64_Shdr),
            "ELF section header"));
    }
    input.locations.resize(input.sections.size());

    for (std::size_t index = 0; index < input.sections.size(); ++index) {
        const auto& section = input.sections[index];
        if (section.sh_type == SHT_SYMTAB) {
            if (section.sh_link >= input.sections.size() ||
                input.sections[section.sh_link].sh_type != SHT_STRTAB ||
                section.sh_entsize != sizeof(Elf64_Sym) ||
                section.sh_size % sizeof(Elf64_Sym) != 0 ||
                !range_fits(section.sh_offset, section.sh_size, input.bytes.size())) {
                fail(path.string() + ": invalid symbol table");
            }
            const auto& strings_section = input.sections[section.sh_link];
            if (!range_fits(strings_section.sh_offset, strings_section.sh_size, input.bytes.size())) {
                fail(path.string() + ": invalid symbol string table");
            }
            SymbolTable table;
            table.strings.assign(input.bytes.begin() + strings_section.sh_offset,
                                 input.bytes.begin() + strings_section.sh_offset +
                                     strings_section.sh_size);
            const auto count = section.sh_size / sizeof(Elf64_Sym);
            table.symbols.reserve(count);
            for (std::uint64_t symbol = 0; symbol < count; ++symbol) {
                table.symbols.push_back(read_at<Elf64_Sym>(
                    input.bytes, section.sh_offset + symbol * sizeof(Elf64_Sym), "ELF symbol"));
            }
            input.symbol_table_by_section.emplace(index, input.symbol_tables.size());
            input.symbol_tables.push_back(std::move(table));
        } else if (section.sh_type != SHT_NOBITS &&
                   !range_fits(section.sh_offset, section.sh_size, input.bytes.size())) {
            fail(path.string() + ": section extends beyond end of file");
        }
    }
    if (input.symbol_tables.empty()) {
        fail(path.string() + ": object file has no symbol table");
    }
    return input;
}

struct SectionRef {
    std::size_t input;
    std::size_t section;
};

enum class SectionGroup { text, read_only, writable, zero_fill };

struct GlobalSymbol {
    std::uint64_t address = 0;
    bool defined = false;
    bool weak = false;
};

std::uint64_t symbol_address(const InputFile& input, const Elf64_Sym& symbol) {
    if (symbol.st_shndx == SHN_ABS) {
        return symbol.st_value;
    }
    if (symbol.st_shndx == SHN_UNDEF) {
        return 0;
    }
    if (symbol.st_shndx >= SHN_LORESERVE) {
        fail(input.path.string() + ": unsupported special symbol section index");
    }
    if (symbol.st_shndx >= input.locations.size() ||
        !input.locations[symbol.st_shndx].mapped) {
        fail(input.path.string() + ": symbol refers to an unmapped section");
    }
    const auto& section = input.sections[symbol.st_shndx];
    if (symbol.st_value > section.sh_size) {
        fail(input.path.string() + ": symbol value exceeds its section");
    }
    return input.locations[symbol.st_shndx].address + symbol.st_value;
}

void layout_group(const std::vector<SectionRef>& group, std::vector<InputFile>& inputs,
                  std::uint64_t& cursor, SectionGroup kind) {
    for (const auto ref : group) {
        auto& input = inputs[ref.input];
        const auto& section = input.sections[ref.section];
        const auto alignment = std::max<std::uint64_t>(section.sh_addralign, 1);
        cursor = align_up(cursor, alignment);
        auto& location = input.locations[ref.section];
        location.mapped = true;
        location.no_bits = kind == SectionGroup::zero_fill;
        location.offset = cursor;
        location.address = image_base + cursor;
        if (section.sh_size > std::numeric_limits<std::uint64_t>::max() - cursor) {
            fail("ELF layout is too large");
        }
        cursor += section.sh_size;
    }
}

std::uint64_t find_symbol(const std::string& name,
                          const std::unordered_map<std::string, GlobalSymbol>& globals) {
    const auto found = globals.find(name);
    if (found == globals.end() || !found->second.defined) {
        fail("undefined symbol: " + name);
    }
    return found->second.address;
}

void write_value(Bytes& image, std::uint64_t offset, std::uint64_t value,
                 std::size_t width, std::string_view input_name) {
    if (!range_fits(offset, width, image.size())) {
        fail(std::string(input_name) + ": relocation is outside the output image");
    }
    std::memcpy(image.data() + offset, &value, width);
}

void apply_relocations(std::vector<InputFile>& inputs, Bytes& image,
                       const std::unordered_map<std::string, GlobalSymbol>& globals) {
    for (auto& input : inputs) {
        for (const auto& relocation_section : input.sections) {
            if (relocation_section.sh_type != SHT_RELA &&
                relocation_section.sh_type != SHT_REL) {
                continue;
            }
            if (relocation_section.sh_info >= input.sections.size() ||
                relocation_section.sh_link >= input.sections.size()) {
                fail(input.path.string() + ": invalid relocation section");
            }
            const auto target_index = relocation_section.sh_info;
            const auto& target = input.sections[target_index];
            const auto& location = input.locations[target_index];
            if ((target.sh_flags & SHF_ALLOC) == 0) {
                continue;
            }
            if (!location.mapped || location.no_bits) {
                fail(input.path.string() + ": relocation targets an unsupported section");
            }
            const auto table_it = input.symbol_table_by_section.find(relocation_section.sh_link);
            if (table_it == input.symbol_table_by_section.end()) {
                fail(input.path.string() + ": relocation refers to an invalid symbol table");
            }
            const auto& table = input.symbol_tables[table_it->second];
            const bool rela = relocation_section.sh_type == SHT_RELA;
            const auto entry_size = rela ? sizeof(Elf64_Rela) : sizeof(Elf64_Rel);
            if (relocation_section.sh_entsize != entry_size ||
                relocation_section.sh_size % entry_size != 0 ||
                !range_fits(relocation_section.sh_offset, relocation_section.sh_size,
                            input.bytes.size())) {
                fail(input.path.string() + ": invalid relocation entries");
            }
            const auto count = relocation_section.sh_size / entry_size;
            for (std::uint64_t index = 0; index < count; ++index) {
                std::uint64_t offset;
                std::uint64_t info;
                std::int64_t addend;
                if (rela) {
                    const auto rel = read_at<Elf64_Rela>(
                        input.bytes, relocation_section.sh_offset + index * entry_size,
                        "ELF relocation");
                    offset = rel.r_offset;
                    info = rel.r_info;
                    addend = rel.r_addend;
                } else {
                    const auto rel = read_at<Elf64_Rel>(
                        input.bytes, relocation_section.sh_offset + index * entry_size,
                        "ELF relocation");
                    offset = rel.r_offset;
                    info = rel.r_info;
                    addend = 0;
                }
                const auto type = ELF64_R_TYPE(info);
                const auto symbol_index = ELF64_R_SYM(info);
                if (type == R_X86_64_NONE) {
                    continue;
                }
                if (symbol_index >= table.symbols.size()) {
                    fail(input.path.string() + ": relocation has an invalid symbol index");
                }
                const auto& symbol = table.symbols[symbol_index];
                std::uint64_t symbol_value = 0;
                if (symbol.st_shndx == SHN_UNDEF) {
                    const auto name = input.symbol_name(table, symbol);
                    if (ELF64_ST_BIND(symbol.st_info) == STB_WEAK) {
                        symbol_value = 0;
                    } else {
                        symbol_value = find_symbol(name, globals);
                    }
                } else if (ELF64_ST_BIND(symbol.st_info) == STB_LOCAL) {
                    symbol_value = symbol_address(input, symbol);
                } else {
                    symbol_value = find_symbol(input.symbol_name(table, symbol), globals);
                }

                std::size_t width;
                switch (type) {
                    case R_X86_64_64: width = 8; break;
                    case R_X86_64_PC32:
                    case R_X86_64_PLT32:
                    case R_X86_64_32:
                    case R_X86_64_32S: width = 4; break;
                    default:
                        fail(input.path.string() + ": unsupported x86-64 relocation type " +
                             std::to_string(type));
                }
                if (offset > target.sh_size || width > target.sh_size - offset) {
                    fail(input.path.string() + ": relocation exceeds its target section");
                }

                if (!rela) {
                    if (width == 8) {
                        addend = static_cast<std::int64_t>(
                            read_at<std::uint64_t>(image, location.offset + offset,
                                                   "relocation addend"));
                    } else {
                        addend = read_at<std::int32_t>(image, location.offset + offset,
                                                       "relocation addend");
                    }
                }

                const auto place = location.address + offset;
                __int128 value = static_cast<__int128>(symbol_value) + addend;
                if (type == R_X86_64_PC32 || type == R_X86_64_PLT32) {
                    value -= place;
                    if (value < std::numeric_limits<std::int32_t>::min() ||
                        value > std::numeric_limits<std::int32_t>::max()) {
                        fail(input.path.string() + ": PC-relative relocation is out of range");
                    }
                    write_value(image, location.offset + offset,
                                static_cast<std::uint32_t>(static_cast<std::int32_t>(value)),
                                width, input.path.string());
                } else if (type == R_X86_64_32) {
                    if (value < 0 || value > std::numeric_limits<std::uint32_t>::max()) {
                        fail(input.path.string() + ": 32-bit relocation is out of range");
                    }
                    write_value(image, location.offset + offset,
                                static_cast<std::uint32_t>(value), width, input.path.string());
                } else if (type == R_X86_64_32S) {
                    if (value < std::numeric_limits<std::int32_t>::min() ||
                        value > std::numeric_limits<std::int32_t>::max()) {
                        fail(input.path.string() + ": signed 32-bit relocation is out of range");
                    }
                    write_value(image, location.offset + offset,
                                static_cast<std::uint32_t>(static_cast<std::int32_t>(value)),
                                width, input.path.string());
                } else {
                    if (value < 0 ||
                        value > static_cast<__int128>(std::numeric_limits<std::uint64_t>::max())) {
                        fail(input.path.string() + ": 64-bit relocation is out of range");
                    }
                    write_value(image, location.offset + offset,
                                static_cast<std::uint64_t>(value), width, input.path.string());
                }
            }
        }
    }
}

void copy_allocated_sections(const std::vector<InputFile>& inputs, Bytes& image) {
    for (const auto& input : inputs) {
        for (std::size_t index = 0; index < input.sections.size(); ++index) {
            const auto& section = input.sections[index];
            const auto& location = input.locations[index];
            if (!location.mapped || location.no_bits || section.sh_size == 0) {
                continue;
            }
            std::memcpy(image.data() + location.offset, input.bytes.data() + section.sh_offset,
                        section.sh_size);
        }
    }
}

Bytes link_objects(std::vector<InputFile>& inputs) {
    std::vector<SectionRef> text;
    std::vector<SectionRef> read_only;
    std::vector<SectionRef> writable;
    std::vector<SectionRef> zero_fill;

    for (std::size_t input_index = 0; input_index < inputs.size(); ++input_index) {
        auto& input = inputs[input_index];
        for (std::size_t section_index = 0; section_index < input.sections.size();
             ++section_index) {
            const auto& section = input.sections[section_index];
            if ((section.sh_flags & SHF_ALLOC) == 0 || section.sh_size == 0) {
                continue;
            }
            if (section.sh_type == SHT_NOBITS) {
                zero_fill.push_back({input_index, section_index});
            } else if (section.sh_type == SHT_NOTE) {
                read_only.push_back({input_index, section_index});
            } else if (section.sh_type != SHT_PROGBITS) {
                fail(input.path.string() + ": unsupported allocated section type");
            } else if ((section.sh_flags & SHF_EXECINSTR) != 0) {
                text.push_back({input_index, section_index});
            } else if ((section.sh_flags & SHF_WRITE) != 0) {
                writable.push_back({input_index, section_index});
            } else {
                read_only.push_back({input_index, section_index});
            }
        }
    }

    constexpr std::uint64_t program_header_count = 4;
    std::uint64_t cursor = sizeof(Elf64_Ehdr) +
                           program_header_count * sizeof(Elf64_Phdr);
    cursor = align_up(cursor, 16);
    layout_group(text, inputs, cursor, SectionGroup::text);
    const auto text_end = cursor;

    const auto read_only_start = align_up(text_end, page_size);
    cursor = read_only_start;
    layout_group(read_only, inputs, cursor, SectionGroup::read_only);
    const auto read_only_end = cursor;

    const auto writable_start = align_up(read_only_end, page_size);
    cursor = writable_start;
    layout_group(writable, inputs, cursor, SectionGroup::writable);
    const auto writable_file_end = cursor;
    layout_group(zero_fill, inputs, cursor, SectionGroup::zero_fill);
    const auto writable_memory_end = cursor;

    std::unordered_map<std::string, GlobalSymbol> globals;
    for (const auto& input : inputs) {
        for (const auto& table : input.symbol_tables) {
            for (const auto& symbol : table.symbols) {
                const auto binding = ELF64_ST_BIND(symbol.st_info);
                if (binding != STB_GLOBAL && binding != STB_WEAK) {
                    continue;
                }
                const auto name = input.symbol_name(table, symbol);
                if (name.empty() || symbol.st_shndx == SHN_UNDEF) {
                    continue;
                }
                const bool weak = binding == STB_WEAK;
                const GlobalSymbol candidate{symbol_address(input, symbol), true, weak};
                const auto [it, inserted] = globals.emplace(name, candidate);
                if (!inserted) {
                    if (it->second.defined && !it->second.weak && !weak) {
                        fail("duplicate symbol: " + name);
                    }
                    if (it->second.weak && !weak) {
                        it->second = candidate;
                    }
                }
            }
        }
    }

    const auto entry = globals.find("_start");
    if (entry == globals.end() || !entry->second.defined) {
        fail("entry symbol '_start' was not found");
    }

    Bytes image(static_cast<std::size_t>(writable_file_end), 0);
    copy_allocated_sections(inputs, image);
    apply_relocations(inputs, image, globals);

    Elf64_Ehdr header{};
    std::memcpy(header.e_ident, ELFMAG, SELFMAG);
    header.e_ident[EI_CLASS] = ELFCLASS64;
    header.e_ident[EI_DATA] = ELFDATA2LSB;
    header.e_ident[EI_VERSION] = EV_CURRENT;
    header.e_ident[EI_OSABI] = ELFOSABI_SYSV;
    header.e_type = ET_EXEC;
    header.e_machine = EM_X86_64;
    header.e_version = EV_CURRENT;
    header.e_entry = entry->second.address;
    header.e_phoff = sizeof(Elf64_Ehdr);
    header.e_ehsize = sizeof(Elf64_Ehdr);
    header.e_phentsize = sizeof(Elf64_Phdr);
    header.e_phnum = program_header_count;
    std::memcpy(image.data(), &header, sizeof(header));

    const Elf64_Phdr program_headers[] = {
        {.p_type = PT_LOAD,
         .p_flags = PF_R | PF_X,
         .p_offset = 0,
         .p_vaddr = image_base,
         .p_paddr = image_base,
         .p_filesz = text_end,
         .p_memsz = text_end,
         .p_align = page_size},
        {.p_type = PT_LOAD,
         .p_flags = PF_R,
         .p_offset = read_only_start,
         .p_vaddr = image_base + read_only_start,
         .p_paddr = image_base + read_only_start,
         .p_filesz = read_only_end - read_only_start,
         .p_memsz = read_only_end - read_only_start,
         .p_align = page_size},
        {.p_type = PT_LOAD,
         .p_flags = PF_R | PF_W,
         .p_offset = writable_start,
         .p_vaddr = image_base + writable_start,
         .p_paddr = image_base + writable_start,
         .p_filesz = writable_file_end - writable_start,
         .p_memsz = writable_memory_end - writable_start,
         .p_align = page_size},
        {.p_type = PT_GNU_STACK,
         .p_flags = PF_R | PF_W,
         .p_align = 16},
    };
    std::memcpy(image.data() + header.e_phoff, program_headers, sizeof(program_headers));
    return image;
}

void print_usage(std::string_view executable) {
    std::cout << "Usage: " << executable << " [OPTIONS] FILE...\n\n"
              << "Link static x86-64 ELF executables from relocatable object files.\n\n"
              << "Options:\n"
              << "  -o, --output FILE  Write output to FILE (default: a.out)\n"
              << "  -h, --help         Show this help message\n"
              << "  -v, --version      Show the version\n";
}

int run_linker(const std::filesystem::path& output,
               const std::vector<std::filesystem::path>& paths) {
    std::vector<InputFile> inputs;
    inputs.reserve(paths.size());
    for (const auto& path : paths) {
        inputs.push_back(load_input(path));
    }
    auto image = link_objects(inputs);

    std::ofstream file(output, std::ios::binary | std::ios::trunc);
    if (!file) {
        fail("cannot open output file '" + output.string() + "'");
    }
    file.write(reinterpret_cast<const char*>(image.data()),
               static_cast<std::streamsize>(image.size()));
    file.close();
    if (!file) {
        fail("failed writing output file '" + output.string() + "'");
    }
    std::filesystem::permissions(
        output, std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
                    std::filesystem::perms::group_exec | std::filesystem::perms::others_read |
                    std::filesystem::perms::others_exec,
        std::filesystem::perm_options::replace);
    return 0;
}

} // namespace

int fold::run(int argc, char** argv) {
    std::filesystem::path output = "a.out";
    std::vector<std::filesystem::path> inputs;
    bool positional_only = false;

    try {
        for (int index = 1; index < argc; ++index) {
            const std::string_view argument = argv[index];
            if (!positional_only && argument == "--") {
                positional_only = true;
            } else if (!positional_only && (argument == "-h" || argument == "--help")) {
                print_usage(argv[0]);
                return 0;
            } else if (!positional_only && (argument == "-v" || argument == "--version")) {
                std::cout << project_name << ' ' << project_version << '\n';
                return 0;
            } else if (!positional_only && (argument == "-o" || argument == "--output")) {
                if (++index >= argc) {
                    fail("missing argument for " + std::string(argument));
                }
                output = argv[index];
            } else if (!positional_only && argument.starts_with("--output=")) {
                output = argument.substr(std::string_view("--output=").size());
                if (output.empty()) {
                    fail("missing output file name");
                }
            } else if (!positional_only && argument.starts_with('-')) {
                fail("unknown option: " + std::string(argument));
            } else {
                inputs.emplace_back(argument);
            }
        }
        if (inputs.empty()) {
            print_usage(argv[0]);
            return 1;
        }
        return run_linker(output, inputs);
    } catch (const std::exception& error) {
        std::cerr << "fold: " << error.what() << '\n';
        return 1;
    }
}
