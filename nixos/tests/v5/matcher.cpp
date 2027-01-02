// Synthetic inventory only. Exercise the agent parser and manager comparator
// at both sides of a fictional advisory's exclusive upper bound.
#include <unordered_map>
#include <variant>
#include "packages/packageLinuxNixParserHelper.h"
#include "versionMatcher.hpp"

decltype(Log::GLOBAL_LOG_FUNCTION) Log::GLOBAL_LOG_FUNCTION{};

int main() {
    const PackageLinuxHelper::NixCpeMap map {{"lab-widget", {"lab", "widget"}}};
    const std::string prefix = "/nix/store/61r7fpwz7hk9v7yn1h6jvrn0d5d7fl5c-lab-widget-";
    for (const auto& [version, expected] : std::map<std::string, VersionComparisonResult>{
             {"1.9.9", VersionComparisonResult::A_LESS_THAN_B},
             {"1.10.0", VersionComparisonResult::A_EQUAL_B},
             {"1.10.1", VersionComparisonResult::A_GREATER_THAN_B}}) {
        const auto row = PackageLinuxHelper::parseNixStorePath(prefix + version, "x86_64", map);
        if (row.at("vendor") != "lab" || row.at("name") != "widget" || row.at("format") != "nix")
            return 1;
        if (VersionMatcher::compareVersions(row.at("version").get<std::string>(), "1.10.0",
                                            VersionMatcherStrategy::Unspecified) != expected)
            return 2;
    }
}
