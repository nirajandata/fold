#include "fold/version.hpp"

#include <print>
#include <string_view>

namespace {

void print_usage(std::string_view executable) {
    std::println("Usage: {} [OPTIONS]", executable);
    std::println();
    std::println("Options:");
    std::println("  -h, --help     Show this help message");
    std::println("  -v, --version  Show the version");
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc == 1) {
        print_usage(argv[0]);
        return 0;
    }

    for (int index = 1; index < argc; ++index) {
        const std::string_view argument = argv[index];
        if (argument == "-h" || argument == "--help") {
            print_usage(argv[0]);
            return 0;
        }
        if (argument == "-v" || argument == "--version") {
            std::println("{} {}", fold::project_name, fold::project_version);
            return 0;
        }

        std::println(stderr, "fold: unknown option: {}", argument);
        print_usage(argv[0]);
        return 1;
    }

    return 0;
}
