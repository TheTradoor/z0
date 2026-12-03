/*
 * Source: https://github.com/scroll-tech/plonky3-gpu (private repo)
 * Status: BASED ON plonky3-gpu/gpu-backend/src/cuda/kernels/poseidon2.cu
 * Imported: 2025-01-25 by @gaxiom
 */

#pragma once

#include "fp.h"
#include <sys/types.h>

namespace poseidon2 {

// z0 fork, GPU PQ: with -DZ0_PQ128 (cuda-backend feature `pq128`) the permutation is
// Poseidon2-BabyBear-24 (Plonky3 `default_babybear_poseidon2_24`: 8 full + 21 partial rounds,
// Horizen Labs constants) and the sponge macros become rate 8 / capacity 16 / 16-element digests
// (`Pq128InnerConfig`). Without the macro this file is unchanged (width 16).
#ifndef Z0_PQ128

static __device__ __constant__ Fp INITIAL_ROUND_CONSTANTS[64] = {
    1774958255, 1185780729, 1621102414, 1796380621, 588815102,  1932426223, 1925334750, 747903232,
    89648862,   360728943,  977184635,  1425273457, 256487465,  1200041953, 572403254,  448208942,
    1215789478, 944884184,  953948096,  547326025,  646827752,  889997530,  1536873262, 86189867,
    1065944411, 32019634,   333311454,  456061748,  1963448500, 1827584334, 1391160226, 1348741381,
    88424255,   104111868,  1763866748, 79691676,   1988915530, 1050669594, 359890076,  573163527,
    222820492,  159256268,  669703072,  763177444,  889367200,  256335831,  704371273,  25886717,
    51754520,   1833211857, 454499742,  1384520381, 777848065,  1053320300, 1851729162, 344647910,
    401996362,  1046925956, 5351995,    1212119315, 754867989,  36972490,   751272725,  506915399
};
static __device__ __constant__ Fp TERMINAL_ROUND_CONSTANTS[64] = {
    1922082829, 1870549801, 1502529704, 1990744480, 1700391016, 1702593455, 321330495,  528965731,
    183414327,  1886297254, 1178602734, 1923111974, 744004766,  549271463,  1781349648, 542259047,
    1536158148, 715456982,  503426110,  340311124,  1558555932, 1226350925, 742828095,  1338992758,
    1641600456, 1843351545, 301835475,  43203215,   386838401,  1520185679, 1235297680, 904680097,
    1491801617, 1581784677, 913384905,  247083962,  532844013,  107190701,  213827818,  1979521776,
    1358282574, 1681743681, 1867507480, 1530706910, 507181886,  695185447,  1172395131, 1250800299,
    1503161625, 817684387,  498481458,  494676004,  1404253825, 108246855,  59414691,   744214112,
    890862029,  1342765939, 1417398904, 1897591937, 1066647396, 1682806907, 1015795079, 1619482808
};
static __device__ __constant__ Fp INTERNAL_ROUND_CONSTANTS[13] = {
    1518359488,
    1765533241,
    945325693,
    422793067,
    311365592,
    1311448267,
    1629555936,
    1009879353,
    190525218,
    786108885,
    557776863,
    212616710,
    605745517
};

static __device__ __constant__ Fp internal_diag16[16] = {
    2013265919, // -2
    1,
    2,
    1006632961, // 1/2
    3,
    4,
    1006632960, // -1/2
    2013265918, // -3
    2013265917, // -4
    2005401601, // 1/2^8
    1509949441, // 1/4
    1761607681, // 1/8
    2013265906, // 1/2^27
    7864320,    // -1/2^8
    125829120,  // -1/16
    15          // -1/2^27
};

#define CELLS 16
#define CELLS_RATE 8
#define CELLS_OUT 8

#define ROUNDS_FULL 8
#define ROUNDS_HALF_FULL (ROUNDS_FULL / 2)
#define ROUNDS_PARTIAL 13

#else // Z0_PQ128: Poseidon2-BabyBear-24 (BABYBEAR_RC24_* of Plonky3 0.4.3 p3-baby-bear)

static __device__ __constant__ Fp INITIAL_ROUND_CONSTANTS[96] = {
    0x0fa20c37u, 0x0795bb97u, 0x12c60b9cu, 0x0eabd88eu, 0x096485cau, 0x07093527u,
    0x1b1d4e50u, 0x30a01aceu, 0x3bd86f5au, 0x69af7c28u, 0x3f94775fu, 0x731560e8u,
    0x465a0ecdu, 0x574ef807u, 0x62fd4870u, 0x52ccfe44u, 0x14772b14u, 0x4dedf371u,
    0x260acd7cu, 0x1f51dc58u, 0x75125532u, 0x686a4d7bu, 0x54bac179u, 0x31947706u,
    0x29799d3bu, 0x6e01ae90u, 0x203a7a64u, 0x4f7e25beu, 0x72503f77u, 0x45bd3b69u,
    0x769bd6b4u, 0x5a867f08u, 0x4fdba082u, 0x251c4318u, 0x28f06201u, 0x6788c43au,
    0x4c6d6a99u, 0x357784a8u, 0x2abaf051u, 0x770f7de6u, 0x1794b784u, 0x4796c57au,
    0x724b7a10u, 0x449989a7u, 0x64935cf1u, 0x59e14aacu, 0x0e620bb8u, 0x3af5a33bu,
    0x4465cc0eu, 0x019df68fu, 0x4af8d068u, 0x08784f82u, 0x0cefdeaeu, 0x6337a467u,
    0x32fa7a16u, 0x486f62d6u, 0x386a7480u, 0x20f17c4au, 0x54e50da8u, 0x2012cf03u,
    0x5fe52950u, 0x09afb6cdu, 0x2523044eu, 0x5c54d0efu, 0x71c01f3cu, 0x60b2c4fbu,
    0x4050b379u, 0x5e6a70a5u, 0x418543f5u, 0x71debe56u, 0x1aad2994u, 0x3368a483u,
    0x07a86f3au, 0x5ea43ff1u, 0x2443780eu, 0x4ce444f7u, 0x146f9882u, 0x3132b089u,
    0x197ea856u, 0x667030c3u, 0x2317d5dcu, 0x0c2c48a7u, 0x56b2df66u, 0x67bd81e9u,
    0x4fcdfb19u, 0x4baaef32u, 0x0328d30au, 0x6235760du, 0x12432912u, 0x0a49e258u,
    0x030e1b70u, 0x48caeb03u, 0x49e4d9e9u, 0x1051b5c6u, 0x6a36dbbeu, 0x4cff27a5u,
};
static __device__ __constant__ Fp TERMINAL_ROUND_CONSTANTS[96] = {
    0x032959adu, 0x2b18af6au, 0x55d3dc8cu, 0x43bd26c8u, 0x0c41595fu, 0x7048d2e2u,
    0x00db8983u, 0x2af563d7u, 0x6e84758fu, 0x611d64e1u, 0x1f9977e2u, 0x64163a0au,
    0x5c5fc27bu, 0x02e22561u, 0x3a2d75dbu, 0x1ba7b71au, 0x34343f64u, 0x7406b35du,
    0x19df8299u, 0x6ff4480au, 0x514a81c8u, 0x57ab52ceu, 0x6ad69f52u, 0x3e0c0e0du,
    0x48126114u, 0x2a9d62ccu, 0x17441f23u, 0x485762bbu, 0x2f218674u, 0x06fdc64au,
    0x0861b7f2u, 0x3b36eee6u, 0x70a11040u, 0x04b31737u, 0x3722a872u, 0x2a351c63u,
    0x623560dcu, 0x62584ab2u, 0x382c7c04u, 0x3bf9edc7u, 0x0e38fe51u, 0x376f3b10u,
    0x5381e178u, 0x3afc61c7u, 0x5c1bcb4du, 0x6643ce1fu, 0x2d0af1c1u, 0x08f583ccu,
    0x5d6ff60fu, 0x6324c1e5u, 0x74412fb7u, 0x70c0192eu, 0x0b72f141u, 0x4067a111u,
    0x57388c4fu, 0x351009ecu, 0x0974c159u, 0x539a58b3u, 0x038c0cffu, 0x476c0392u,
    0x3f7bc15fu, 0x4491dd2cu, 0x4d1fef55u, 0x04936ae3u, 0x58214dd4u, 0x683c6aadu,
    0x1b42f16bu, 0x6dc79135u, 0x2d4e71ecu, 0x3e2946eau, 0x59dce8dbu, 0x6cee892au,
    0x47f07350u, 0x7106ce93u, 0x3bd4a7a9u, 0x2bfe636au, 0x430011e9u, 0x001cd66au,
    0x307faf5bu, 0x0d9ef3feu, 0x6d40043au, 0x2e8f470cu, 0x1b6865e8u, 0x0c0e6c01u,
    0x4d41981fu, 0x423b9d3du, 0x410408ccu, 0x263f0884u, 0x5311bbd0u, 0x4dae58d8u,
    0x30401ceau, 0x09afa575u, 0x4b3d5b42u, 0x63ac0b37u, 0x5fe5bb14u, 0x5244e9d4u,
};
static __device__ __constant__ Fp INTERNAL_ROUND_CONSTANTS[21] = {
    0x1da78ec2u, 0x730b0924u, 0x3eb56cf3u, 0x5bd93073u, 0x37204c97u, 0x51642d89u,
    0x66e943e8u, 0x1a3e72deu, 0x70beb1e9u, 0x30ff3b3fu, 0x4240d1c4u, 0x12647b8du,
    0x65d86965u, 0x49ef4d7cu, 0x47785697u, 0x46b3969fu, 0x5c7b7a0eu, 0x7078fc60u,
    0x4f22d482u, 0x482a9aeeu, 0x6beb839du,
};

#define CELLS 24
#define CELLS_RATE 8
#define CELLS_OUT 16
// Domain tags in the last capacity element (P24Sponge::LEAF_TAG / NODE_TAG).
#define P24_LEAF_TAG 0u
#define P24_NODE_TAG 1u

#define ROUNDS_FULL 8
#define ROUNDS_HALF_FULL (ROUNDS_FULL / 2)
#define ROUNDS_PARTIAL 21

#endif // Z0_PQ128

static __device__ Fp sbox_d7(Fp x) {
    Fp x2 = x * x;
    Fp x4 = x2 * x2;
    Fp x6 = x4 * x2;
    return x6 * x;
}

static __device__ void do_full_sboxes(Fp *cells) {
    for (uint i = 0; i < CELLS; i++) {
        cells[i] = sbox_d7(cells[i]);
    }
}

static __device__ void do_partial_sboxes(Fp *cells) { cells[0] = sbox_d7(cells[0]); }

// Plonky3 version
// Multiply a 4-element vector x by:
// [ 2 3 1 1 ]
// [ 1 2 3 1 ]
// [ 1 1 2 3 ]
// [ 3 1 1 2 ].
static __device__ void multiply_by_4x4_circulant(Fp *x) {
    Fp t01 = x[0] + x[1];
    Fp t23 = x[2] + x[3];
    Fp t0123 = t01 + t23;
    Fp t01123 = t0123 + x[1];
    Fp t01233 = t0123 + x[3];

    x[3] = t01233 + x[0].doubled();
    x[1] = t01123 + x[2].doubled();
    x[0] = t01123 + t01;
    x[2] = t01233 + t23;
}

static __device__ void multiply_by_m_ext(Fp *old_cells) {
    // Optimized method for multiplication by M_EXT.
    // See appendix B of Poseidon2 paper for additional details.
    Fp tmp_sums[4];
    for (uint i = 0; i < 4; i++) {
        tmp_sums[i] = 0;
    }
    for (uint i = 0; i < CELLS / 4; i++) {
        multiply_by_4x4_circulant(old_cells + i * 4);
        for (uint j = 0; j < 4; j++) {
            tmp_sums[j] += old_cells[i * 4 + j];
        }
    }
    for (uint i = 0; i < CELLS; i++) {
        old_cells[i] += tmp_sums[i % 4];
    }
}

static __device__ void add_round_constants_full(
    const Fp *ROUND_CONSTANTS_PLONKY3,
    Fp *cells,
    uint round
) {
    for (uint i = 0; i < CELLS; i++) {
        cells[i] += ROUND_CONSTANTS_PLONKY3[round * CELLS + i];
    }
}

static __device__ void add_round_constants_partial(
    const Fp *PARTIAL_ROUND_CONSTANTS_PLONKY3,
    Fp *cells,
    uint round
) {
    cells[0] += PARTIAL_ROUND_CONSTANTS_PLONKY3[round];
}

#ifndef Z0_PQ128
static __device__ __forceinline__ void internal_layer_mat_mul(Fp *cells) {
    Fp part_sum = cells[1];
    for (uint i = 2; i < CELLS; i++) {
        part_sum += cells[i];
    }
    // https://github.com/Plonky3/Plonky3/blob/ecc66909d17f37a4d626d4601dc1420742571630/baby-bear/src/poseidon2.rs#L219
    Fp sum = part_sum + cells[0];
    cells[0] = part_sum - cells[0];                    // -2
    cells[1] += sum;                                   // 1
    cells[2] = sum + cells[2].doubled();               // 2
    cells[3] = sum + cells[3].halve();                 // 1/2
    cells[4] = sum + cells[4].doubled() + cells[4];    // 3
    cells[5] = sum + cells[5].doubled().doubled();     // 4
    cells[6] = sum - cells[6].halve();                 // -1/2
    cells[7] = sum - (cells[7].doubled() + cells[7]);  // -3
    cells[8] = sum - cells[8].doubled().doubled();     // -4
    cells[9] = sum + cells[9] * internal_diag16[9];    // 1/2^8
    cells[10] = sum + cells[10].halve().halve();       // 1/4
    cells[11] = sum + cells[11] * internal_diag16[11]; // 1/8
    cells[12] = sum + cells[12] * internal_diag16[12]; // 1/2^27
    cells[13] = sum + cells[13] * internal_diag16[13]; // -1/2^8
    cells[14] = sum + cells[14] * internal_diag16[14]; // -1/16
    cells[15] = sum + cells[15] * internal_diag16[15]; // -1/2^27
}
#else  // Z0_PQ128
// Width 24: V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/4, 1/8, 1/16, 1/2^7, 1/2^9, 1/2^27,
//                -1/2^8, -1/4, -1/8, -1/16, -1/32, -1/64, -1/2^7, -1/2^27]
// (Plonky3 0.4.3 p3-baby-bear `InternalLayerBaseParameters<_, 24>::internal_layer_mat_mul`).
static __device__ __forceinline__ void internal_layer_mat_mul(Fp *cells) {
    Fp part_sum = cells[1];
#pragma unroll
    for (uint i = 2; i < CELLS; i++) {
        part_sum += cells[i];
    }
    Fp sum = part_sum + cells[0];
    cells[0] = part_sum - cells[0];                   // -2
    cells[1] += sum;                                  // 1
    cells[2] = sum + cells[2].doubled();              // 2
    cells[3] = sum + cells[3].halve();                // 1/2
    cells[4] = sum + cells[4].doubled() + cells[4];   // 3
    cells[5] = sum + cells[5].doubled().doubled();    // 4
    cells[6] = sum - cells[6].halve();                // -1/2
    cells[7] = sum - (cells[7].doubled() + cells[7]); // -3
    cells[8] = sum - cells[8].doubled().doubled();    // -4
    cells[9] = sum + cells[9].mul_2exp_neg_n(8);      // 1/2^8
    cells[10] = sum + cells[10].mul_2exp_neg_n(2);    // 1/4
    cells[11] = sum + cells[11].mul_2exp_neg_n(3);    // 1/8
    cells[12] = sum + cells[12].mul_2exp_neg_n(4);    // 1/16
    cells[13] = sum + cells[13].mul_2exp_neg_n(7);    // 1/2^7
    cells[14] = sum + cells[14].mul_2exp_neg_n(9);    // 1/2^9
    cells[15] = sum + cells[15].mul_2exp_neg_n(27);   // 1/2^27
    cells[16] = sum - cells[16].mul_2exp_neg_n(8);    // -1/2^8
    cells[17] = sum - cells[17].mul_2exp_neg_n(2);    // -1/4
    cells[18] = sum - cells[18].mul_2exp_neg_n(3);    // -1/8
    cells[19] = sum - cells[19].mul_2exp_neg_n(4);    // -1/16
    cells[20] = sum - cells[20].mul_2exp_neg_n(5);    // -1/32
    cells[21] = sum - cells[21].mul_2exp_neg_n(6);    // -1/64
    cells[22] = sum - cells[22].mul_2exp_neg_n(7);    // -1/2^7
    cells[23] = sum - cells[23].mul_2exp_neg_n(27);   // -1/2^27
}
#endif // Z0_PQ128

static __device__ void full_round_half(const Fp *ROUND_CONSTANTS, Fp *cells, uint round) {
    add_round_constants_full(ROUND_CONSTANTS, cells, round);
    do_full_sboxes(cells);
    multiply_by_m_ext(cells);
}

static __device__ void partial_round(const Fp *PARTIAL_ROUND_CONSTANTS, Fp *cells, uint round) {
    add_round_constants_partial(PARTIAL_ROUND_CONSTANTS, cells, round);
    do_partial_sboxes(cells);
    internal_layer_mat_mul(cells);
}

static __device__ void poseidon2_mix(Fp *cells) {
    // First linear layer.
    multiply_by_m_ext(cells);

    // perform initial full rounds (external)
    for (uint i = 0; i < ROUNDS_HALF_FULL; i++) {
        full_round_half(INITIAL_ROUND_CONSTANTS, cells, i);
    }

    // perform partial rounds (internal)
    for (uint i = 0; i < ROUNDS_PARTIAL; i++) {
        partial_round(INTERNAL_ROUND_CONSTANTS, cells, i);
    }

    // perform terminal full rounds (external)
    for (uint r = 0; r < ROUNDS_HALF_FULL; r++) {
        full_round_half(TERMINAL_ROUND_CONSTANTS, cells, r);
    }
}
} // namespace poseidon2
