#include "main.h"
#include <intrin.h>

#ifndef SystemModuleInformation
#define SystemModuleInformation 11
#endif

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG  SystemInformationClass,
    PVOID  SystemInformation,
    ULONG  SystemInformationLength,
    PULONG ReturnLength);

static ULONG64 VirtToPhysPte(ULONG64 va, CHAR** pteOut)
{
    ULONG64          cr3;
    CHAR            *pml4v, *pml4e, *pdptv, *pdpte, *pdv, *pde, *ptv, *pte;
    PHYSICAL_ADDRESS pa;

    ObfDispatch();
    if (pteOut) *pteOut = NULL;
    if (!va || !pteOut) return 1;

    ObfDispatch();
    cr3 = __readcr3();
    if (!cr3) return 1;

    pa.QuadPart = (LONGLONG)(((cr3 >> 12) & 0xFFFFFFFFFFULL) << 12);
    pml4v = (CHAR*)MmGetVirtualForPhysical(pa);
    if (!pml4v) return 1;

    pml4e = pml4v + 8 * ((va >> 39) & 0x1FF);
    ObfDispatch();
    if (!(*(ULONG64*)pml4e & 1)) goto fail;

    pa.QuadPart = (LONGLONG)(((*(ULONG64*)pml4e >> 12) & 0xFFFFFFFFFFULL) << 12);
    pdptv = (CHAR*)MmGetVirtualForPhysical(pa);
    ObfDispatch();
    if (!pdptv) return 1;

    pdpte = pdptv + 8 * ((va >> 30) & 0x1FF);
    ObfDispatch();
    if (!(*(ULONG64*)pdpte & 1))  goto fail;
    if ((*(ULONG64*)pdpte >> 7) & 1) goto fail;

    pa.QuadPart = (LONGLONG)(((*(ULONG64*)pdpte >> 12) & 0xFFFFFFFFFFULL) << 12);
    pdv = (CHAR*)MmGetVirtualForPhysical(pa);
    if (!pdv) return 1;

    pde = pdv + 8 * ((va >> 21) & 0x1FF);
    ObfDispatch();
    if (!(*(ULONG64*)pde & 1)) goto fail;

    if ((*(ULONG64*)pde >> 7) & 1) { *pteOut = pde; return 0; }

    pa.QuadPart = (LONGLONG)(((*(ULONG64*)pde >> 12) & 0xFFFFFFFFFFULL) << 12);
    ptv = (CHAR*)MmGetVirtualForPhysical(pa);
    if (!ptv) return 1;

    pte = ptv + 8 * ((va >> 12) & 0x1FF);
    if (pte && (*(ULONG64*)pte & 1)) { *pteOut = pte; return 0; }

fail:
    ObfDispatch();
    return 1;
}

static ULONG64 RelayRemap(RELAY_CTX* ctx, ULONG64 physBase)
{
    ULONG64 pteVal, pfn;

    ObfDispatch();
    if (!physBase || !ctx || !ctx->Pte) return 1;

    ObfDispatch();
    ctx->PageOffset = (ULONG)(physBase & 0xFFF);

    pteVal = *(ULONG64*)ctx->Pte;
    pfn    = (physBase & ~0xFFFULL) >> 12;
    *(ULONG64*)ctx->Pte =
        (pteVal & 0xFFF0000000000FFFull) | (pfn << 12);

    __invlpg((PVOID)(ULONG_PTR)ctx->RelayVa);
    return 0;
}

static BOOLEAN RelayUnmap(RELAY_CTX* ctx)
{
    ObfDispatch();
    if (!ctx || !ctx->Valid) return TRUE;
    if (ctx->PhysBase)
        RelayRemap(ctx, ctx->PhysBase);
    ctx->Valid = 0;
    return TRUE;
}

static BOOLEAN RelayMap(RELAY_CTX* ctx, ULONG64 physBase)
{
    ObfDispatch();
    if (!ctx || !physBase) return FALSE;

    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->RelayVa = (ULONG64)(ULONG_PTR)g_RelayPage;
    ctx->Valid   = 0;

    ObfDispatch();
    if (ctx->RelayVa & 0xFFF) return FALSE;

    if (VirtToPhysPte(ctx->RelayVa, &ctx->Pte)) return FALSE;

    ctx->PhysBase = ((*(ULONG64*)ctx->Pte >> 12) & 0xFFFFFFFFFFULL) << 12;
    *(ULONG64*)ctx->Pte |= 0x10ULL;
    ObfDispatch();
    __invlpg((PVOID)(ULONG_PTR)ctx->RelayVa);

    if (RelayRemap(ctx, physBase & ~0xFFFULL)) {
        ObfDispatch();
        RelayUnmap(ctx);
        ctx->Valid = 0;
        return FALSE;
    }

    ctx->PageOffset = (ULONG)(physBase & 0xFFF);
    ctx->Valid      = 1;
    return TRUE;
}

static NTSTATUS PhysReadPage(RELAY_CTX* ctx, ULONG64 dst,
                              ULONG64 len, ULONG64* read)
{
    ULONG   available;
    ULONG64 toCopy;
    ULONG64 srcp;

    ObfDispatch();
    if (!ctx || !dst || !len || !read) return STATUS_INVALID_PARAMETER;
    *read = 0;

    available = 4096 - ctx->PageOffset;
    toCopy    = (len >= (ULONG64)available) ? (ULONG64)available : len;
    if (!toCopy) return (NTSTATUS)-1073741823;

    srcp = ctx->RelayVa + ctx->PageOffset;
    RtlCopyMemory((PVOID)(ULONG_PTR)dst,
                  (PVOID)(ULONG_PTR)srcp, (SIZE_T)toCopy);
    *read = toCopy;
    return STATUS_SUCCESS;
}

NTSTATUS PhysRead(ULONG64 physBase, ULONG64 dst,
                   ULONG64 len, ULONG64* totalRead)
{
    RELAY_CTX ctx;
    ULONG64   done     = 0;
    ULONG64   curPhys  = physBase;
    ULONG64   curDst   = dst;
    NTSTATUS  status   = STATUS_INVALID_PARAMETER;
    ULONG64   read;

    ObfDispatch();
    if (!physBase || !dst || !totalRead || !len) return STATUS_INVALID_PARAMETER;

    while (done < len) {
        RtlZeroMemory(&ctx, sizeof(ctx));
        read = 0;

        if (!RelayMap(&ctx, curPhys & ~0xFFFULL)) {
            status = STATUS_UNSUCCESSFUL;
            break;
        }
        ctx.PageOffset = (ULONG)(curPhys & 0xFFF);

        status = PhysReadPage(&ctx, curDst, len - done, &read);
        RelayUnmap(&ctx);

        if (status < 0 || !read) break;
        done    += read;
        curDst  += read;
        curPhys += read;
    }
    *totalRead = done;
    return done ? STATUS_SUCCESS : status;
}

void CpuKpcrScan(ULONG64 buf)
{
    KAFFINITY mask;
    ULONG64   i;

    ObfDispatch();
    mask = KeQueryActiveProcessors();
    ObfDispatch();

    RtlZeroMemory((PVOID)(ULONG_PTR)(buf + 40), 512);
    for (i = 0; i < 64; i++) {
        if ((1ULL << i) & mask) {
            KeSetSystemAffinityThread((KAFFINITY)(1ULL << i));
            *(ULONG64*)(ULONG_PTR)(buf + 40 + 8*i) = (ULONG64)(ULONG_PTR)KeGetPcr();
        }
    }
    KeRevertToUserAffinityThread();
}

static NTSTATUS SysInfoSetDefaultRanges(ULONG64 buf)
{
    ObfDispatch();
    *(ULONG64*)(ULONG_PTR)(buf + 568)  = 1;
    *(ULONG64*)(ULONG_PTR)(buf + 2624) = 0;
    *(ULONG64*)(ULONG_PTR)(buf + 2632) = 0x100000000ULL;
    return STATUS_SUCCESS;
}

NTSTATUS SysInfoBuild(ULONG64 buf)
{
    PPHYSICAL_MEMORY_RANGE ranges;
    int                    count = 0;

    ObfDispatch();
    ranges = MmGetPhysicalMemoryRanges();
    if (!ranges) return SysInfoSetDefaultRanges(buf);

    while (ranges[count].BaseAddress.QuadPart ||
           ranges[count].NumberOfBytes.QuadPart)
        count++;

    ObfDispatch();
    if (count > 10) {
        ExFreePoolWithTag(ranges, 0);
        return STATUS_BUFFER_TOO_SMALL;
    }

    *(ULONG64*)(ULONG_PTR)(buf + 568) = (ULONG64)count;
    RtlCopyMemory((PVOID)(ULONG_PTR)(buf + 2624), ranges, (SIZE_T)(16 * count));
    ObfDispatch();
    ExFreePoolWithTag(ranges, 0);
    CpuKpcrScan(buf);
    return STATUS_SUCCESS;
}

ULONG64 NtoskrnlBase(PULONG sizeOut)
{
    UNICODE_STRING name;
    PVOID          addr;
    ULONG          len = 0;
    PVOID          buf;
    NTSTATUS       st;
    ULONG          count, i;
    ULONG64        entry;
    ULONG64        base;
    ULONG          sz;

    if (g_NtBase) {
        if (sizeOut) *sizeOut = g_NtSize;
        return g_NtBase;
    }
    ObfDispatch();

    RtlInitUnicodeString(&name, L"NtOpenFile");
    addr = MmGetSystemRoutineAddress(&name);
    if (!addr) return 0;

    ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &len);
    if (!len) return 0;

    buf = ExAllocatePoolWithTag(NonPagedPool, (SIZE_T)len, (ULONG)0x52575651u);
    if (!buf) return 0;

    RtlZeroMemory(buf, (SIZE_T)len);
    ObfDispatch();
    st = ZwQuerySystemInformation(SystemModuleInformation, buf, len, &len);
    if (st < 0) { ExFreePoolWithTag(buf, (ULONG)0x52575651u); return 0; }

    count = *(ULONG*)buf;
    entry = (ULONG64)(ULONG_PTR)buf + 8;
    for (i = 0; i < count; i++) {
        base = *(ULONG64*)(ULONG_PTR)(entry + 296ULL * i + 16);
        sz   = *(ULONG*)(ULONG_PTR)(entry + 296ULL * i + 24);
        if ((ULONG64)(ULONG_PTR)addr >= base &&
            (ULONG64)(ULONG_PTR)addr < base + sz) {
            g_NtBase = base;
            g_NtSize = sz;
            if (sizeOut) *sizeOut = sz;
            ExFreePoolWithTag(buf, (ULONG)0x52575651u);
            return base;
        }
    }
    ExFreePoolWithTag(buf, (ULONG)0x52575651u);
    return 0;
}


