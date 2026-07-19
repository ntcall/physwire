#include "main.h"

PVOID PoolAlloc(SIZE_T size, ULONG tag)
{
    return ExAllocatePoolWithTag(NonPagedPool, size, tag);
}

void PoolFree(PVOID p, ULONG tag)
{
    if (p) ExFreePoolWithTag(p, tag);
}

PVOID LookasideAlloc(ULONG64 size, ULONG64* actualSize, PULONG tier)
{
    PVOID p = NULL;

    ObfDispatch();
    if (g_LookasideInit) {
        ObfDispatch();
        if (size > LOOKASIDE_SIZE_0) {
            if (size > LOOKASIDE_SIZE_1) {
                if (size > LOOKASIDE_SIZE_2) {
                    p = ExAllocatePoolWithTag(NonPagedPool, (SIZE_T)size, TAG_GENERIC);
                    if (actualSize) *actualSize = size;
                    if (tier) *tier = 3;
                } else {
                    p = ExAllocateFromNPagedLookasideList(&g_Lookaside4M);
                    if (p) {
                        if (actualSize) *actualSize = LOOKASIDE_SIZE_2;
                        if (tier) *tier = 2;
                        RtlZeroMemory(p, (SIZE_T)size);
                    }
                }
            } else {
                p = ExAllocateFromNPagedLookasideList(&g_Lookaside1M);
                if (p) {
                    if (actualSize) *actualSize = LOOKASIDE_SIZE_1;
                    if (tier) *tier = 1;
                    RtlZeroMemory(p, (SIZE_T)size);
                }
            }
        } else {
            p = ExAllocateFromNPagedLookasideList(&g_Lookaside64K);
            if (p) {
                if (actualSize) *actualSize = LOOKASIDE_SIZE_0;
                if (tier) *tier = 0;
                RtlZeroMemory(p, (SIZE_T)size);
            }
        }
    } else {
        p = ExAllocatePoolWithTag(NonPagedPool, (SIZE_T)size, TAG_GENERIC);
        if (actualSize) *actualSize = size;
        if (tier) *tier = 3;
    }
    return p;
}

void LookasideFree(PVOID p, ULONG tier)
{
    ObfDispatch();
    if (!p) return;
    if (!g_LookasideInit || tier == 3) {
        ExFreePoolWithTag(p, TAG_GENERIC);
        return;
    }
    ObfDispatch();
    if      (tier == 0) ExFreeToNPagedLookasideList(&g_Lookaside64K, p);
    else if (tier == 1) ExFreeToNPagedLookasideList(&g_Lookaside1M,  p);
    else if (tier == 2) ExFreeToNPagedLookasideList(&g_Lookaside4M,  p);
    else                ExFreePoolWithTag(p, TAG_GENERIC);
}

void InitLookasideLists(void)
{
    ObfDispatch();
    ExInitializeNPagedLookasideList(&g_Lookaside64K, NULL, NULL, 0,
        LOOKASIDE_SIZE_0, (ULONG)0x4E52575Au, 0);
    ExInitializeNPagedLookasideList(&g_Lookaside1M,  NULL, NULL, 0,
        LOOKASIDE_SIZE_1, (ULONG)0x54594E43u, 0);
    ExInitializeNPagedLookasideList(&g_Lookaside4M,  NULL, NULL, 0,
        LOOKASIDE_SIZE_2, (ULONG)0x4251455Au, 0);
    g_LookasideInit = 1;
}

void DestroyLookasideLists(void)
{
    ObfDispatch();
    if (g_LookasideInit) {
        ExDeleteNPagedLookasideList(&g_Lookaside64K);
        ExDeleteNPagedLookasideList(&g_Lookaside1M);
        ExDeleteNPagedLookasideList(&g_Lookaside4M);
        g_LookasideInit = 0;
    }
}


