// g++ -O2 -std=c++17 entropy.cpp -o entropy
#include <array>
#include <cmath>
#include <cstdio>
#include <fstream>

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    std::ifstream f(argv[1], std::ios::binary);
    if (!f) return 1;
    std::array<unsigned long long,256> c{};
    unsigned long long n = 0;
    for (char ch; f.get(ch); ++n) ++c[(unsigned char)ch];
    if (!n) { std::puts("0.00"); return 0; }
    double h = 0.0;
    for (auto x : c) if (x) {
        double p = double(x)/double(n);
        h -= p * std::log2(p);
    }
    std::printf("%.2f\n", h);
}