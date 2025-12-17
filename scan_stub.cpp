#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

extern "C" int scanFile(const char* filename, int rank) {
    std::vector<std::string> patterns = {
        "MALWARE_SIG_001",
        "TROJAN_PATTERN",
        "VIRUS_HEADER_X",
        "EXPLOIT_CODE",
        "BACKDOOR_KEY"
    };

    std::ifstream in(filename, std::ios::binary);
    if (!in) {
        std::printf("[Rank %d] Error opening file %s\n", rank, filename);
        return 0;
    }

    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    int detections = 0;
    for (const auto &pat : patterns) {
        size_t pos = content.find(pat);
        while (pos != std::string::npos) {
            detections++;
            pos = content.find(pat, pos + 1);
        }
    }

    std::printf("[Rank %d] Scanned %s: %d threats detected\n", rank, filename, detections);
    return detections;
}
