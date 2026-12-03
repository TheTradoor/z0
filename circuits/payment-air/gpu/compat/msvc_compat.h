// Local Windows/MSVC compatibility shim for building stark-backend v2.1.0 CUDA kernels
// (they assume a GCC host compiler and glibc). Injected with nvcc --pre-include; does not modify
// any upstream file.
#pragma once
typedef unsigned int uint;
#if defined(_MSC_VER) && !defined(__CUDA_ARCH__)
#include <intrin.h>
static __inline int z0_msvc_clz(unsigned int x) { return (int)__lzcnt(x); }
static __inline int z0_msvc_ctz(unsigned int x) { unsigned long i; _BitScanForward(&i, x); return (int)i; }
#define __builtin_clz(x) z0_msvc_clz((unsigned int)(x))
#define __builtin_ctz(x) z0_msvc_ctz((unsigned int)(x))
#endif
