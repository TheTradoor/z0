/*
 * z0 fork, GPU PQ (compiled only with -DZ0_PQ128, i.e. cuda-backend feature `pq128`).
 *
 * FpExt = BabyBear^10 = F_p[X] / (X^10 - 11), the extension field of the PQ inner configuration
 * `Pq128InnerConfig` (identical to Plonky3 `BinomialExtensionField<BabyBear, 10>` of the vendored
 * p3-baby-bear with feature `z0-pq-ext`: W = 11, DTH_ROOT = 11^((p-1)/10) = 1403701133).
 *
 * Same interface as the quartic FpExt of fpext.h, so every kernel templated on FpExt compiles
 * unchanged; kernels index coefficients up to FPEXT_DEGREE.
 *
 * Memory layout: 10 Montgomery-form BabyBear words (40 bytes, align 4), exactly the layout of the
 * Rust `BinomialExtensionField<BabyBear, 10>` (repr(transparent) over [MontyField31; 10]).
 *
 * Multiplication: one delayed-reduction Montgomery dot product per output coefficient.
 *   c_k = sum_{i+j=k} a_i b_j + sum_{i+j=k+10} a_i (11 b_j)
 * The 9 values 11*b_j (j>=1) are formed once (Montgomery multiplications by 11); each c_k is then a
 * 10-term dot product of raw Montgomery words accumulated in 64 bits. Every product is < p^2;
 * invariant acc < p*2^32 is restored by one conditional subtraction of p*2^32 after every second
 * product (p*2^32 + 2p^2 < 2^64), and a single Montgomery reduction (valid for x < p*2^32) ends
 * the coefficient. 100 wide multiplies + 10 reductions + 9 small multiplications per product,
 * against 100 full modular multiplications for the schoolbook form.
 *
 * Inverse: a^{-1} = a^{r-1} / N(a) with r - 1 = p + p^2 + ... + p^9, the product of the Frobenius
 * images phi^1..phi^9 computed with 4 multiplications by the doubling chain
 * f1 = phi(a), f2 = f1 phi(f1), f4 = f2 phi^2(f2), f8 = f4 phi^4(f4), f9 = f8 phi^9(a);
 * N(a) = (a f9)_0 is in F_p (only the constant coefficient is computed), then one base inversion.
 * phi^k(a)_i = a_i z^{ik mod 10} with z = DTH_ROOT.
 */

#pragma once

#include "fp.h"

#define FPEXT_DEGREE 10

namespace bb10 {

// z^j for j = 0..9, z = 11^((p-1)/10) (canonical values; Fp(int) converts to Montgomery form).
static __device__ __constant__ Fp FROB_Z[10] = {
    Fp(1u),          Fp(1403701133u), Fp(645581151u),  Fp(1198229788u), Fp(1956349769u),
    Fp(2013265920u), Fp(609564788u),  Fp(1367684770u), Fp(815036133u),  Fp(56916152u),
};

static constexpr uint64_t P_SHL32 = uint64_t(Fp::P) << 32;

/// Montgomery reduction x -> x / 2^32 mod p for x < p * 2^32 (Plonky3 monty-31 `monty_reduce`).
__device__ __forceinline__ uint32_t monty_reduce(uint64_t x) {
    uint64_t t = (x * uint64_t(Fp::M)) & uint64_t(Fp::MONTY_MASK);
    uint64_t u = t * uint64_t(Fp::P);
    uint64_t x_sub_u = x - u;
    bool overflow = x < u;
    uint32_t x_sub_u_hi = uint32_t(x_sub_u >> Fp::MONTY_BITS);
    return x_sub_u_hi + (overflow ? Fp::P : 0u);
}

__device__ __forceinline__ uint64_t csub_p_shl32(uint64_t acc) {
    return acc >= P_SHL32 ? acc - P_SHL32 : acc;
}

/// out = a * b in F_p[X]/(X^10 - 11). `out` may alias `a` or `b`.
__device__ __forceinline__ void mul(const Fp *a, const Fp *b, Fp *out) {
    const Fp ELEVEN = Fp(11u);
    uint32_t A[10], B[10], B11[10];
#pragma unroll
    for (int j = 0; j < 10; j++) {
        A[j] = a[j].asRaw();
        B[j] = b[j].asRaw();
    }
    B11[0] = 0; // unused
#pragma unroll
    for (int j = 1; j < 10; j++) {
        B11[j] = Fp(b[j] * ELEVEN).asRaw();
    }
    uint32_t C[10];
#pragma unroll
    for (int k = 0; k < 10; k++) {
        uint64_t acc = 0;
#pragma unroll
        for (int t = 0; t < 10; t++) {
            // term t: i = t; j = k - i (direct) or k + 10 - i (wrapped, times 11)
            const int i = t;
            const uint32_t bj = (i <= k) ? B[k - i] : B11[k + 10 - i];
            acc += uint64_t(A[i]) * uint64_t(bj);
            if (t & 1) {
                acc = csub_p_shl32(acc);
            }
        }
        C[k] = monty_reduce(acc);
    }
#pragma unroll
    for (int k = 0; k < 10; k++) {
        out[k] = Fp::fromRaw(C[k]);
    }
}

/// Constant coefficient of a * b only (used for the norm).
__device__ __forceinline__ Fp mul_coeff0(const Fp *a, const Fp *b) {
    const Fp ELEVEN = Fp(11u);
    uint64_t acc = uint64_t(a[0].asRaw()) * uint64_t(b[0].asRaw());
#pragma unroll
    for (int i = 1; i < 10; i++) {
        acc += uint64_t(a[i].asRaw()) * uint64_t(Fp(b[10 - i] * ELEVEN).asRaw());
        if (i & 1) {
            acc = csub_p_shl32(acc);
        }
    }
    acc = csub_p_shl32(acc);
    return Fp::fromRaw(monty_reduce(acc));
}

/// out = phi^k(a): out_i = a_i * z^{(i k) mod 10}.
__device__ __forceinline__ void frobenius(const Fp *a, int k, Fp *out) {
#pragma unroll
    for (int i = 0; i < 10; i++) {
        out[i] = a[i] * FROB_Z[(i * k) % 10];
    }
}

} // namespace bb10

struct FpExt {
    /// elems[0] + elems[1] X + ... + elems[9] X^9
    Fp elems[FPEXT_DEGREE];

    __device__ FpExt() {
#pragma unroll
        for (int i = 0; i < FPEXT_DEGREE; i++)
            elems[i] = Fp::zero();
    }

    __device__ explicit FpExt(uint32_t x) {
        elems[0] = Fp(x);
#pragma unroll
        for (int i = 1; i < FPEXT_DEGREE; i++)
            elems[i] = Fp::zero();
    }

    __device__ explicit FpExt(Fp x) {
        elems[0] = x;
#pragma unroll
        for (int i = 1; i < FPEXT_DEGREE; i++)
            elems[i] = Fp::zero();
    }

    __device__ FpExt operator+=(FpExt rhs) {
#pragma unroll
        for (int i = 0; i < FPEXT_DEGREE; i++)
            elems[i] += rhs.elems[i];
        return *this;
    }

    __device__ FpExt operator-=(FpExt rhs) {
#pragma unroll
        for (int i = 0; i < FPEXT_DEGREE; i++)
            elems[i] -= rhs.elems[i];
        return *this;
    }

    __device__ FpExt operator+(FpExt rhs) const {
        FpExt result = *this;
        result += rhs;
        return result;
    }

    __device__ FpExt operator-(FpExt rhs) const {
        FpExt result = *this;
        result -= rhs;
        return result;
    }

    __device__ FpExt operator-(Fp rhs) const {
        FpExt result = *this;
        result.elems[0] -= rhs;
        return result;
    }

    __device__ FpExt operator-() const { return FpExt() - *this; }

    __device__ FpExt operator*=(Fp rhs) {
#pragma unroll
        for (int i = 0; i < FPEXT_DEGREE; i++)
            elems[i] *= rhs;
        return *this;
    }

    __device__ FpExt operator*(Fp rhs) const {
        FpExt result = *this;
        result *= rhs;
        return result;
    }

    __device__ FpExt operator*=(FpExt rhs) {
        bb10::mul(elems, rhs.elems, elems);
        return *this;
    }

    __device__ FpExt operator*(FpExt rhs) const {
        FpExt result;
        bb10::mul(elems, rhs.elems, result.elems);
        return result;
    }

    __device__ bool operator==(FpExt rhs) const {
        bool eq = true;
#pragma unroll
        for (int i = 0; i < FPEXT_DEGREE; i++)
            eq &= (elems[i] == rhs.elems[i]);
        return eq;
    }
    __device__ bool operator!=(FpExt rhs) const { return !(*this == rhs); }

    __device__ Fp constPart() const { return elems[0]; }
};

__device__ inline FpExt operator*(Fp a, FpExt b) { return b * a; }

/// Raise an FpExt to a power (square and multiply).
__device__ inline FpExt pow(FpExt x, uint32_t n) {
    FpExt r(Fp::one());
    while (n != 0) {
        if (n & 1)
            r *= x;
        n >>= 1;
        if (n != 0)
            x *= x;
    }
    return r;
}

template <class I, std::enable_if_t<std::is_integral_v<I>, int> = 0>
__device__ inline FpExt pow(FpExt x, I n) {
    return pow(x, static_cast<uint32_t>(n));
}

/// Multiplicative inverse (0 maps to 0, as for the quartic FpExt).
__device__ inline FpExt inv(FpExt a) {
    FpExt f1, t, f2, f4, f8, f9;
    bb10::frobenius(a.elems, 1, f1.elems);
    bb10::frobenius(f1.elems, 1, t.elems);
    f2 = f1 * t; // phi1 phi2
    bb10::frobenius(f2.elems, 2, t.elems);
    f4 = f2 * t; // phi1..phi4
    bb10::frobenius(f4.elems, 4, t.elems);
    f8 = f4 * t; // phi1..phi8
    bb10::frobenius(a.elems, 9, t.elems);
    f9 = f8 * t; // phi1..phi9 = a^(r-1)
    Fp norm = bb10::mul_coeff0(a.elems, f9.elems);
    return f9 * inv(norm);
}

static_assert(sizeof(FpExt) == 40, "BabyBear^10 FpExt must be 40 bytes");
static_assert(alignof(FpExt) == 4, "BabyBear^10 FpExt must be 4-byte aligned");
