// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// SSE2 intrinsics held across call boundaries -- the shape every game's math
// library has, and one the corpus had no example of at all.
//
// Why it is the hard case: on Win64, XMM6-XMM15 are callee-saved, so a function
// that keeps several __m128 values live across a call must spill them in its
// prologue, and MSVC describes that with UWOP_SAVE_XMM128 unwind codes. Those
// codes carry a *stack offset*, so a copy of the body at a different address is
// still described correctly -- but only if the obfuscator reproduces the body
// exactly and gives the copy its own RUNTIME_FUNCTION. Get either wrong and the
// first exception to cross one of these frames restores sixteen bytes of
// garbage into an XMM register.
//
// Everything here is SSE2, which is baseline for x86-64, so no CPU dispatch and
// no runtime feature check -- the binary runs the same code everywhere.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <vector>

namespace {

struct alignas(16) Mat4 {
    __m128 row[4];
};

struct alignas(16) Vec4 {
    __m128 v;
};

// Deliberately not inlinable into one block: the caller must keep its own
// __m128 accumulators live across this call, which is what forces the spill.
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

NOINLINE Vec4 transform(const Mat4& m, Vec4 p) {
    const __m128 x = _mm_shuffle_ps(p.v, p.v, _MM_SHUFFLE(0, 0, 0, 0));
    const __m128 y = _mm_shuffle_ps(p.v, p.v, _MM_SHUFFLE(1, 1, 1, 1));
    const __m128 z = _mm_shuffle_ps(p.v, p.v, _MM_SHUFFLE(2, 2, 2, 2));
    const __m128 w = _mm_shuffle_ps(p.v, p.v, _MM_SHUFFLE(3, 3, 3, 3));
    __m128 acc = _mm_mul_ps(x, m.row[0]);
    acc = _mm_add_ps(acc, _mm_mul_ps(y, m.row[1]));
    acc = _mm_add_ps(acc, _mm_mul_ps(z, m.row[2]));
    acc = _mm_add_ps(acc, _mm_mul_ps(w, m.row[3]));
    return Vec4{acc};
}

NOINLINE Mat4 multiply(const Mat4& a, const Mat4& b) {
    Mat4 out;
    for (int i = 0; i < 4; ++i)
        out.row[i] = transform(b, Vec4{a.row[i]}).v;
    return out;
}

NOINLINE float horizontal_sum(__m128 v) {
    const __m128 shuf = _mm_shuffle_ps(v, v, _MM_SHUFFLE(2, 3, 0, 1));
    const __m128 sums = _mm_add_ps(v, shuf);
    const __m128 hi = _mm_shuffle_ps(sums, sums, _MM_SHUFFLE(1, 0, 3, 2));
    return _mm_cvtss_f32(_mm_add_ss(sums, hi));
}

// Eight accumulators live across every call in the loop: more than the four
// volatile XMM registers, so the callee-saved ones must be used and saved.
NOINLINE float accumulate(const std::vector<Vec4>& points, const Mat4& m) {
    __m128 a0 = _mm_setzero_ps(), a1 = _mm_setzero_ps();
    __m128 a2 = _mm_setzero_ps(), a3 = _mm_setzero_ps();
    __m128 a4 = _mm_setzero_ps(), a5 = _mm_setzero_ps();
    __m128 a6 = _mm_setzero_ps(), a7 = _mm_setzero_ps();

    for (std::size_t i = 0; i < points.size(); ++i) {
        const __m128 t = transform(m, points[i]).v;
        switch (i & 7) {
        case 0: a0 = _mm_add_ps(a0, t); break;
        case 1: a1 = _mm_add_ps(a1, _mm_mul_ps(t, t)); break;
        case 2: a2 = _mm_add_ps(a2, _mm_sub_ps(t, a0)); break;
        case 3: a3 = _mm_add_ps(a3, _mm_min_ps(t, a1)); break;
        case 4: a4 = _mm_add_ps(a4, _mm_max_ps(t, a2)); break;
        case 5: a5 = _mm_add_ps(a5, _mm_and_ps(t, a3)); break;
        case 6: a6 = _mm_add_ps(a6, _mm_or_ps(t, a4)); break;
        default: a7 = _mm_add_ps(a7, _mm_xor_ps(t, a5)); break;
        }
    }

    const __m128 lo = _mm_add_ps(_mm_add_ps(a0, a1), _mm_add_ps(a2, a3));
    const __m128 hi = _mm_add_ps(_mm_add_ps(a4, a5), _mm_add_ps(a6, a7));
    return horizontal_sum(_mm_add_ps(lo, hi));
}

Mat4 make_matrix(uint32_t seed) {
    Mat4 m;
    alignas(16) float cell[4];
    for (int r = 0; r < 4; ++r) {
        for (int c = 0; c < 4; ++c) {
            seed = seed * 1664525u + 1013904223u;
            // /1024 keeps every value a small dyadic rational, so the sums are
            // exact in binary floating point and the printed digits are stable.
            cell[c] = static_cast<float>(static_cast<int32_t>(seed >> 22) - 512) / 1024.0f;
        }
        m.row[r] = _mm_load_ps(cell);
    }
    return m;
}

} // namespace

int main() {
    std::vector<Vec4> points;
    points.reserve(4096);
    uint32_t seed = 0x1234567u;
    alignas(16) float cell[4];
    for (int i = 0; i < 4096; ++i) {
        for (int c = 0; c < 4; ++c) {
            seed = seed * 1664525u + 1013904223u;
            cell[c] = static_cast<float>(static_cast<int32_t>(seed >> 23) - 256) / 256.0f;
        }
        points.push_back(Vec4{_mm_load_ps(cell)});
    }

    Mat4 m = make_matrix(0xC0FFEEu);
    for (int i = 0; i < 24; ++i)
        m = multiply(m, make_matrix(static_cast<uint32_t>(0xC0FFEEu + i * 7)));

    const float total = accumulate(points, m);

    // The bit pattern, not just the decimal rendering: a one-ulp difference is
    // a defect here and %f would hide it.
    uint32_t bits = 0;
    std::memcpy(&bits, &total, sizeof(bits));
    std::printf("points      %zu\n", points.size());
    std::printf("total bits  %08x\n", bits);

    alignas(16) float row0[4];
    _mm_store_ps(row0, m.row[0]);
    uint32_t rowbits[4];
    std::memcpy(rowbits, row0, sizeof(rowbits));
    std::printf("row0        %08x %08x %08x %08x\n",
                rowbits[0], rowbits[1], rowbits[2], rowbits[3]);
    return 0;
}
