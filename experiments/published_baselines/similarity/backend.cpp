// Thin stdin/stdout adapter to the authors' unmodified TLSH and ssdeep APIs.
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "tlsh.h"
#include "fuzzy.h"

int main() {
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream input(line);
        std::string cmd, a, b;
        input >> cmd >> a >> b;
        if (cmd == "hash") {
            if (a.size() % 2 != 0) return 1;
            std::vector<unsigned char> bytes;
            for (size_t i = 0; i < a.size(); i += 2)
                bytes.push_back(static_cast<unsigned char>(std::stoul(a.substr(i, 2), nullptr, 16)));
            Tlsh digest;
            digest.final(bytes.data(), bytes.size());
            std::string tlsh = digest.getHash(1);
            char ssdeep[FUZZY_MAX_RESULT];
            if (fuzzy_hash_buf(bytes.data(), bytes.size(), ssdeep) != 0) return 2;
            std::cout << (tlsh.empty() ? "TNULL" : tlsh) << '\t' << ssdeep << '\n';
        } else if (cmd == "TLSH") {
            Tlsh left, right;
            if (left.fromTlshStr(a.c_str()) || right.fromTlshStr(b.c_str())) return 3;
            std::cout << left.totalDiff(&right, true) << '\n';
        } else if (cmd == "ssdeep") {
            int score = fuzzy_compare(a.c_str(), b.c_str());
            if (score < 0) return 4;
            std::cout << score << '\n';
        } else return 5;
    }
}
