#include "main.h"
#include <intrin.h>

NTSYSAPI ULONG NTAPI RtlRandomEx(PULONG Seed);

static VOID NTAPI AcceptThread(PVOID startCtx);
static VOID NTAPI WorkerThread(PVOID startCtx);
static VOID NTAPI ServerThread(PVOID ctx);


KSPIN_LOCK            g_SpinLock;
LIST_ENTRY            g_ConnListHead;
LONG                  g_ConnCount;
ULONG64               g_ListenSocket;
PVOID                 g_ListenThreadObj;
ULONG64               g_ServerSocket;
PVOID                 g_ServerThreadObj;
UCHAR                  g_ServerRunning;
USHORT                g_ServerPort;
USHORT                g_ListenPort;
UCHAR                  g_LookasideInit;
ULONG64               g_Cr3;
ULONG64               g_NtBase;
ULONG                 g_NtSize;
ULONG                 g_PrngState;
ULONG                 g_PrngCounter;
NPAGED_LOOKASIDE_LIST g_Lookaside64K;
NPAGED_LOOKASIDE_LIST g_Lookaside1M;
NPAGED_LOOKASIDE_LIST g_Lookaside4M;
UCHAR                  g_DebugBuf[64];

#pragma section(".relay", read, write, nopage)
__declspec(allocate(".relay")) __declspec(align(4096))
CHAR g_RelayPage[4096];

ULONG g_SboxTable[272];
CHAR g_HexChars[] = "0123456789abcdef";
CHAR g_DataRelay[32] = "DataRelay";


static void Obf_Sbox(void)
{
    ULONG v = 0;
    ULONG entry;
    int   i;
    ULONG r;

    for (i = 0; i < 8; i++) {
        entry = g_SboxTable[(UCHAR)((g_PrngState >> (4 * i)) & 0xF)] ^ v;
        v     = (entry >> 29) | (8 * entry);
    }
    r             = (v >> 3) + (g_PrngState << 7) + (v ^ g_PrngState);
    g_PrngState   = (r + g_PrngState) & 0xFFF2FFFFU;
}

static void Obf_Sort(void)
{
    int v8[32];
    int tmp, i, j, k, m, n;

    for (i = 0; i < 16; i++) {
        v8[i+16] = 291 * i + (int)g_PrngState;
        v8[i]    = (int)g_PrngCounter - 1110 * i;
    }
    for (j = 0; j < 8; j++) { tmp=v8[j+16]; v8[j+16]=v8[15-j+16]; v8[15-j+16]=tmp; }
    for (k = 0; k < 16; k++) v8[k] ^= 1188677 * v8[k+16];
    for (m = 0; m < 15; m++)
        for (n = 0; n < 15 - m; n++)
            if ((ULONG)v8[n] % 100u > (ULONG)v8[n+1] % 100u) {
                tmp=v8[n]; v8[n]=v8[n+1]; v8[n+1]=tmp;
            }
}

static void Obf_Arith(void)
{
    ULONG v7 = g_PrngState % 10000u;
    LONG  v6 = (LONG)(g_PrngCounter % 5000u);
    LONG  v3;
    int   v8[8], sum = 0, i;

    v3 = v6 ? (LONG)((v7 << 16) / (ULONG)v6)
            : (LONG)(((ULONG)(g_PrngCounter % 5000u) * v7) >> 16);

    for (i = 0; i < 8; i++) {
        v8[i] = 143941 * i + v3;
        v8[i] = (v8[i] * v8[i]) >> 16;
    }
    for (i = 0; i < 8; i++) sum += v8[i];
    if (sum > 0) g_PrngCounter += (ULONG)((UCHAR)(sum >> 16));
}

static void Obf_BitOps(void)
{
    ULONG v9 = g_PrngState % 100u;
    ULONG i;

    if (v9 < 25) {
        for (i = 0; i < 5; i++) if (2*i > 3) g_PrngCounter += 2*i;
    } else if (v9 < 50) {
        for (i = 0; i < 10; i += g_PrngState % 3u + 1) ++g_PrngCounter;
    } else {
        ULONG r = v9 % 4;
        if      (r == 0) g_PrngState ^= 0x11112111u;
        else if (r == 1) g_PrngState |= 0x23222222u;
        else if (r == 2) g_PrngState &= 0x33233333u;
        else             g_PrngState  = ~g_PrngState;
    }
}

static void Obf_BitShuffle(void)
{
    ULONG v3 = 0, v4 = 0;
    int i;

    for (i = 0; i < 16; i++)
        v3 = (ULONG)(0xAA525AA55ULL >> (i % 16)) ^
             (((g_PrngState >> (2*i)) & 3) | (4 * v3));
    for (i = 0; i < 32; i++)
        v4 = ((g_PrngState >> i) & 1) | (2 * v4);

    if ((v3 & 0xF0F20F0u) <= (ULONG)(v4 & 0x2F0F0F0Fu))
        g_PrngCounter -= v4 % 256u;
    else
        g_PrngCounter += v3 % 256u;
}

static void Obf_Xorshift(void)
{
    ULONG v9[4], v7[4];
    ULONG crc, mask;
    int   i, j, k, m, n;

    v9[0] = g_PrngState; v9[1] = g_PrngCounter;
    v9[2] = 591550072u;  v9[3] = 0xAB90DFB0u;

    for (i = 0; i < 4; i++) {
        v7[i]  = v9[i];
        v7[i] ^= v7[i] << 13;
        v7[i] ^= (unsigned)v7[i] >> 17;
        v7[i] ^= 32 * v7[i];
    }
    for (j = 0; j < 3; j++)
        for (k = 0; k < 4; k++) {
            ULONG t = ((unsigned)v7[(k+3)%4] >> (3*k) + v7[k]) ^ v7[(k+1)%4];
            v7[(k+1)%4] = t;
        }

    crc = 0xFFFF2FFFu ^ 0xFFFF0000u;
    for (m = 0; m < 16; m++) {
        crc ^= ((UCHAR*)v7)[m % 16];
        for (n = 0; n < 8; n++)
            crc = (crc & 1) ? (crc >> 1) ^ 0xDB299320u : crc >> 1;
    }
    mask          = crc & 0xF2FFFFFFu;
    g_PrngState  ^= mask;
}

static void Obf_StringGarbage(void)
{
    ULONG v7 = g_PrngState;
    int   j  = 0;
    const char* pfx = "Garbage_";

    for (; pfx[j] && j < 63; j++) g_DebugBuf[j] = (UCHAR)pfx[j];
    g_DebugBuf[j] = 0;
    (void)v7;
}

static void Obf_Dummy1(void)
{
    int v2[8], i;
    for (i = 0; i < 8; i++) v2[i] = 4608 * i + (int)g_PrngState;
    (void)v2;
}

static void Obf_Dummy2(void)
{
    ULONG v7 = g_PrngState;
    INT   v8 = (74532 * (int)v7) ^ 0x52678;
    INT   v9 = (UCHAR)v7 >> 3;
    ULONG v6 = (ULONG)(10138317 * (v8 + v9));
    int   i;
    for (i = 0; i < 8; i++) {
        v6 = ((unsigned)v6 >> 31) | (2 * v6);
        v6 ^= 0x20F0F0F0u;
    }
    (void)(v6 % 0x12000u);
}

void ObfDispatch(void)
{
}


static void ConnListInit(LIST_ENTRY* head)
{
    head->Flink = head->Blink = head;
}

static void ConnListInsertTail(LIST_ENTRY* head, LIST_ENTRY* entry)
{
    LIST_ENTRY* prev = head->Blink;
    entry->Flink = head;
    entry->Blink = prev;
    prev->Flink  = entry;
    head->Blink  = entry;
}

static BOOLEAN ConnListEmpty(LIST_ENTRY* head)
{
    return (BOOLEAN)(head->Flink == head);
}

static LIST_ENTRY* ConnListRemoveHead(LIST_ENTRY* head)
{
    LIST_ENTRY* entry = head->Flink;
    LIST_ENTRY* next  = entry->Flink;
    head->Flink = next;
    next->Blink = head;
    return entry;
}

static BOOLEAN ConnListRemove(LIST_ENTRY* entry)
{
    LIST_ENTRY* prev = (LIST_ENTRY*)entry->Flink;
    LIST_ENTRY* next = (LIST_ENTRY*)entry->Blink;
    next->Flink = prev;
    prev->Blink = next;
    return (BOOLEAN)(next == prev);
}


static void TeardownServerSocket(void)
{
    ObfDispatch();
    g_ServerRunning = 0;
    if (g_ServerSocket) {
        WskClose(g_ServerSocket);
        g_ServerSocket = 0;
    }
    if (g_ServerThreadObj) {
        KeWaitForSingleObject(g_ServerThreadObj, Executive,
                               KernelMode, FALSE, NULL);
        ObfDereferenceObjectWithTag(g_ServerThreadObj, TAG_THRD);
        g_ServerThreadObj = NULL;
    }
}

static void TeardownListenSocket(void)
{
    LIST_ENTRY  tmpList;
    CONN_CTX   *ctx;
    KLOCK_QUEUE_HANDLE lh, lh2;

    if (g_ListenSocket) {
        WskClose(g_ListenSocket);
        g_ListenSocket = 0;
    }
    ObfDispatch();
    if (g_ListenThreadObj) {
        KeWaitForSingleObject(g_ListenThreadObj, Executive,
                               KernelMode, FALSE, NULL);
        ObfDereferenceObjectWithTag(g_ListenThreadObj, TAG_THRD);
        g_ListenThreadObj = NULL;
    }

    ConnListInit(&tmpList);
    KeAcquireInStackQueuedSpinLock(&g_SpinLock, &lh);
    while (!ConnListEmpty(&g_ConnListHead))
        ConnListInsertTail(&tmpList, ConnListRemoveHead(&g_ConnListHead));
    g_ConnCount = 0;
    KeReleaseInStackQueuedSpinLock(&lh);

    while (!ConnListEmpty(&tmpList)) {
        ctx = CONTAINING_RECORD(
                ConnListRemoveHead(&tmpList), CONN_CTX, ListEntry);
        KeAcquireInStackQueuedSpinLock(&ctx->Lock, &lh2);
        ctx->Shutdown = 1;
        KeReleaseInStackQueuedSpinLock(&lh2);
        CipherKeyReset((ULONG64)&ctx->Key);
        if (ctx->Socket) WskClose(ctx->Socket);
        if (ctx->ThreadObj) {
            KeWaitForSingleObject((PVOID)(ULONG_PTR)ctx->ThreadObj,
                                   Executive, KernelMode, FALSE, NULL);
            ObfDereferenceObjectWithTag((PVOID)(ULONG_PTR)ctx->ThreadObj, TAG_THRD);
        }
        ExFreePoolWithTag(ctx, TAG_CONN);
    }
    WskRelease();
}


static NTSTATUS SetupListenSocket(void)
{
    WSK_PROVIDER_NPI provNpi;
    NTSTATUS         st;
    ULONG            tick;
    USHORT           port;
    PWSK_SOCKET      listenSock = NULL;
    HANDLE           hThread;

    ObfDispatch();
    st = WskRegisterAndCapture(&provNpi);
    if (st < 0) return st;

    ObfDispatch();

    tick = *((volatile ULONG*)(ULONG_PTR)0xFFFFF78000000320ULL);
    port = (USHORT)(tick % 10001u + 10000u);
    g_ListenPort = port;

    st = WskCreateListenSocket(port, &provNpi, &listenSock);
    WskReleaseProviderNPI(&s_WskReg);
    if (st < 0) { WskRelease(); return st; }

    g_ListenSocket = (ULONG64)(ULONG_PTR)listenSock;
    ObfDispatch();

    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL,
                               NULL, AcceptThread, NULL);
    if (st < 0) {
        WskClose(g_ListenSocket); g_ListenSocket = 0;
        WskRelease();
        return st;
    }
    ObfDispatch();
    st = ObReferenceObjectByHandleWithTag(hThread, THREAD_ALL_ACCESS,
             *PsThreadType, KernelMode, TAG_THRD, &g_ListenThreadObj, NULL);
    ZwClose(hThread);
    if (st < 0) {
        WskClose(g_ListenSocket); g_ListenSocket = 0;
        WskRelease();
    }
    return st;
}

static NTSTATUS SetupServerSocket(USHORT port)
{
    WSK_PROVIDER_NPI provNpi;
    NTSTATUS         st;
    PWSK_SOCKET      sock = NULL;
    HANDLE           hThread;

    UNREFERENCED_PARAMETER(port);

    ObfDispatch();
    st = WskCaptureProviderNPI(&s_WskReg, 10000, &provNpi);
    if (st < 0) return st;

    g_ServerPort = 9009;
    st = WskCreateDatagramSocket(9009, &provNpi, &sock);
    WskReleaseProviderNPI(&s_WskReg);
    if (st < 0) return st;

    g_ServerSocket  = (ULONG64)(ULONG_PTR)sock;
    g_ServerRunning = 1;

    ObfDispatch();
    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL,
                               NULL, ServerThread, NULL);
    if (st < 0) {
        g_ServerRunning = 0;
        WskClose(g_ServerSocket); g_ServerSocket = 0;
        return st;
    }
    ObfDispatch();
    st = ObReferenceObjectByHandleWithTag(hThread, THREAD_ALL_ACCESS,
             *PsThreadType, KernelMode, TAG_THRD, &g_ServerThreadObj, NULL);
    ZwClose(hThread);
    if (st < 0) {
        g_ServerRunning = 0;
        WskClose(g_ServerSocket); g_ServerSocket = 0;
    }
    return st;
}


static VOID NTAPI ServerThread(PVOID ctx)
{
    PWSK_SOCKET sock;
    ULONG64     got;
    NTSTATUS    st;
    UCHAR        recv16[16];
    UCHAR        send52[52];
    ULONG       magic;
    UCHAR        version;
    SOCKADDR_IN  remoteAddr;

    UNREFERENCED_PARAMETER(ctx);
    ObfDispatch();

    while (g_ServerRunning && g_ServerSocket) {
        sock = (PWSK_SOCKET)(ULONG_PTR)g_ServerSocket;
        got  = 0;
        RtlZeroMemory(recv16,     sizeof(recv16));
        RtlZeroMemory(&remoteAddr, sizeof(remoteAddr));

        st = WskUdpReceiveFrom(sock, recv16, 16, &remoteAddr, &got);

        if (st >= 0 && got >= 16) {
            magic   = *(ULONG*)recv16;
            version = recv16[5];

            if (magic == HANDSHAKE_MAGIC && version == 1) {
                RtlZeroMemory(send52, sizeof(send52));
                *(ULONG*)&send52[0]   = HANDSHAKE_MAGIC;
                *(USHORT*)&send52[4]  = 0x0201;
                *(USHORT*)&send52[6]  = RtlUshortByteSwap(g_ListenPort);
                *(ULONG*)&send52[8]   = 0;
                RtlCopyMemory(&send52[12], g_DataRelay, 32);
                *(ULONG*)&send52[44]  = 7;
                *(ULONG*)&send52[48]  = 7673525;
                WskUdpSendTo(sock, send52, 52, &remoteAddr, &got);
            }
        } else if (st != STATUS_TIMEOUT && st != (NTSTATUS)-1073741536) {
            break;
        }
    }

    ObfDispatch();
    PsTerminateSystemThread(STATUS_SUCCESS);
}


static VOID NTAPI WorkerThread(PVOID startCtx)
{
    CONN_CTX          *ctx = (CONN_CTX*)startCtx;
    PWSK_SOCKET        sock;
    UCHAR               cmdBuf[256];
    UCHAR               rspBuf[256];
    ULONG              cmd;
    UCHAR               shutdown;
    KLOCK_QUEUE_HANDLE lh;
    ULONG64            got;
    NTSTATUS           st;

    PVOID   infoBuf;

    ULONG64 physAddr;
    ULONG64 readLen;
    ULONG   outTier;
    ULONG64 actualSz;
    PVOID   outBuf;
    PVOID   readBuf;
    MM_COPY_ADDRESS mmAddr;
    SIZE_T  bytesCopied;

    ULONG64 inLen;
    ULONG   inTier;
    ULONG64 inActual;
    PVOID   inBuf;
    ULONG64 bytesRead2;
    ULONG   compOutSize;
    ULONG   compOutTier;
    ULONG64 compOutActual;
    PVOID   compOutBuf;
    ULONG64 compLen;
    ULONG64 sendSize;
    ULONG   hdrTier2;
    ULONG64 hdrActual2;
    PVOID   hdrBuf2;

    ULONG        count;
    ULONG64      reqSize;
    ULONG        reqTier;
    ULONG64      reqActual;
    PVOID        reqBuf;
    VADDR_ENTRY *entries;
    ULONG64      totalSize;
    ULONG        goodCount;
    ULONG        i, j;
    ULONG        rdTier;
    ULONG64      rdActual;
    PVOID        rdBuf;
    ULONG64      offset;
    BOOLEAN      compress;
    PVOID        cBuf;
    ULONG        cTier;
    ULONG64      cActual;
    ULONG64      sendDataSize;
    ULONG64      cSz;
    ULONG        maxOut;
    ULONG64      hdrSize;
    ULONG        hdrTier;
    ULONG64      hdrActual;
    PVOID        hdrBuf;
    ULONG       *hp;

    ULONG   keySpec[11];
    ULONG   resp[5];
    ULONG64 got2;
    NTSTATUS recvSt;

    ObfDispatch();

    while (1) {
        KeAcquireInStackQueuedSpinLock(&ctx->Lock, &lh);
        shutdown = ctx->Shutdown;
        KeReleaseInStackQueuedSpinLock(&lh);
        if (shutdown) break;

        RtlZeroMemory(cmdBuf, sizeof(cmdBuf));
        got  = 0;
        sock = (PWSK_SOCKET)(ULONG_PTR)ctx->Socket;
        st   = WskReceiveMdl(sock, cmdBuf, 24, &got);
        if (st < 0 || got != 24) break;

        ObfDispatch();
        cmd = *(ULONG*)(cmdBuf + 4);
        RtlZeroMemory(rspBuf, sizeof(rspBuf));

        switch (cmd) {

        case CMD_GET_SYSINFO:
            infoBuf = ExAllocatePoolWithTag(NonPagedPool, 2784, TAG_IOMEM);
            if (!infoBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                goto send_error;
            }
            RtlZeroMemory(infoBuf, 2784);
            *(LONG*)(rspBuf + 12) = SysInfoBuild((ULONG64)(ULONG_PTR)infoBuf);
            if (*(LONG*)(rspBuf + 12) < 0) {
                ExFreePoolWithTag(infoBuf, TAG_IOMEM);
                goto send_error;
            }
            *(ULONG64*)infoBuf            = (ULONG64)NtBuildNumber;
            *(ULONG64*)((UCHAR*)infoBuf+8) = g_Cr3;
            *(ULONG64*)((UCHAR*)infoBuf+16)= NtoskrnlBase(NULL);
            *(ULONG64*)((UCHAR*)infoBuf+576)= (ULONG64)NtBuildNumber;
            RtlRandomEx((PULONG)((UCHAR*)infoBuf + 654*4));

            *(ULONG*)(rspBuf + 0)   = (ULONG)0xDEAB2EEF;
            RtlRandomEx((PULONG)(rspBuf + 4));
            *(LONG*)(rspBuf + 12)    = 0;
            *(ULONG64*)(rspBuf+16)  = 2784;

            WskSendMdl(sock, rspBuf, 24, &got);
            WskSendMdl(sock, infoBuf, 2784, &got);
            ExFreePoolWithTag(infoBuf, TAG_IOMEM);
            continue;

        case CMD_READ_PHYS:
            physAddr = *(ULONG64*)(cmdBuf + 8);
            readLen  = *(ULONG64*)(cmdBuf + 16);
            outTier  = 0;
            actualSz = 0;

            if (readLen > 0x400000) {
                *(LONG*)(rspBuf + 12) = STATUS_INVALID_PARAMETER;
                goto send_error;
            }
            outBuf = LookasideAlloc(readLen + 24, &actualSz, &outTier);
            if (!outBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                goto send_error;
            }
            RtlZeroMemory(outBuf, (SIZE_T)(readLen + 24));
            readBuf = (UCHAR*)outBuf + 24;

            mmAddr.PhysicalAddress.QuadPart = (LONGLONG)physAddr;
            bytesCopied = 0;
            st = MmCopyMemory(readBuf, mmAddr, (SIZE_T)readLen,
                               MM_COPY_MEMORY_PHYSICAL, &bytesCopied);

            *(LONG*)((UCHAR*)outBuf + 12)    = st;
            *(ULONG64*)((UCHAR*)outBuf + 16) = (ULONG64)bytesCopied;

            if (st >= 0 && bytesCopied > 0 &&
                CipherKeyActive((ULONG64)&ctx->Key))
                CipherKeyApply((ULONG64)&ctx->Key,
                               (ULONG64)(ULONG_PTR)readBuf,
                               (ULONG64)bytesCopied);

            WskSendMdl(sock, outBuf, (ULONG)(bytesCopied + 24), &got);
            LookasideFree(outBuf, outTier);
            continue;

        case CMD_COMPRESS:
            inLen     = *(ULONG64*)(cmdBuf + 16);
            inTier    = 0;
            inActual  = 0;
            physAddr  = *(ULONG64*)(cmdBuf + 8);

            if (inLen > 0x400000) {
                *(LONG*)(rspBuf + 12) = STATUS_INVALID_PARAMETER;
                goto send_error;
            }
            inBuf = LookasideAlloc(inLen, &inActual, &inTier);
            if (!inBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                goto send_error;
            }

            mmAddr.PhysicalAddress.QuadPart = (LONGLONG)physAddr;
            bytesRead2 = 0;
            bytesCopied = 0;
            st = MmCopyMemory(inBuf, mmAddr, (SIZE_T)inLen,
                               MM_COPY_MEMORY_PHYSICAL, &bytesCopied);
            bytesRead2 = (ULONG64)bytesCopied;

            if (st < 0) {
                *(LONG*)(rspBuf + 12) = st;
                LookasideFree(inBuf, inTier);
                goto send_error;
            }

            compOutSize   = LZ4MaxOutputSize((ULONG)bytesRead2);
            compOutTier   = 0;
            compOutActual = 0;
            compOutBuf    = LookasideAlloc(compOutSize, &compOutActual, &compOutTier);
            if (!compOutBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                LookasideFree(inBuf, inTier);
                goto send_error;
            }

            compLen = LZ4Compress((ULONG64)(ULONG_PTR)inBuf,
                                   (UCHAR*)compOutBuf,
                                   (ULONG)bytesRead2, compOutSize, 1);
            if (compLen == 0) {
                *(LONG*)(rspBuf + 12) = STATUS_UNSUCCESSFUL;
                LookasideFree(inBuf, inTier);
                LookasideFree(compOutBuf, compOutTier);
                goto send_error;
            }

            sendSize   = compLen + 20;
            hdrTier2   = 0;
            hdrActual2 = 0;
            hdrBuf2    = LookasideAlloc(sendSize, &hdrActual2, &hdrTier2);
            if (!hdrBuf2) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                LookasideFree(inBuf, inTier);
                LookasideFree(compOutBuf, compOutTier);
                goto send_error;
            }
            RtlZeroMemory(hdrBuf2, (SIZE_T)sendSize);
            RtlRandomEx((PULONG)hdrBuf2);
            *(ULONG*)((UCHAR*)hdrBuf2 + 8)  = 0;
            *(ULONG*)((UCHAR*)hdrBuf2 + 12) = (ULONG)bytesRead2;
            *(ULONG*)((UCHAR*)hdrBuf2 + 16) = (ULONG)compLen;
            RtlCopyMemory((UCHAR*)hdrBuf2 + 20, compOutBuf, (SIZE_T)compLen);

            if (CipherKeyActive((ULONG64)&ctx->Key) && compLen > 0)
                CipherKeyApply((ULONG64)&ctx->Key,
                               (ULONG64)(ULONG_PTR)((UCHAR*)hdrBuf2+20),
                               compLen);

            WskSendMdl(sock, hdrBuf2, (ULONG)sendSize, &got);
            LookasideFree(inBuf, inTier);
            LookasideFree(compOutBuf, compOutTier);
            LookasideFree(hdrBuf2, hdrTier2);
            continue;

        case CMD_READ_VIRT_PAGES:
        case CMD_READ_VIRT_COMP:
            ObfDispatch();
            compress  = (BOOLEAN)(cmd == CMD_READ_VIRT_COMP);
            count     = *(ULONG*)(cmdBuf + 16);
            reqTier   = 0;
            reqActual = 0;

            if (!count || count > 0x400) {
                *(LONG*)(rspBuf + 12) = STATUS_INVALID_PARAMETER;
                goto send_error;
            }
            reqSize = 16ULL * count;
            reqBuf  = LookasideAlloc(reqSize, &reqActual, &reqTier);
            if (!reqBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                goto send_error;
            }

            st = WskReceiveAll(sock, reqBuf, (ULONG)reqSize);
            if (st < 0) {
                *(LONG*)(rspBuf + 12) = STATUS_UNSUCCESSFUL;
                LookasideFree(reqBuf, reqTier);
                goto send_error;
            }

            entries   = (VADDR_ENTRY*)reqBuf;
            totalSize = 0;
            goodCount = 0;
            for (i = 0; i < count; i++) {
                if (entries[i].Size > 0x1000) entries[i].Size = 4096;
                totalSize += entries[i].Size;
            }
            if (totalSize > 0x1000000) {
                *(LONG*)(rspBuf + 12) = STATUS_INVALID_PARAMETER;
                LookasideFree(reqBuf, reqTier);
                goto send_error;
            }

            rdTier   = 0;
            rdActual = 0;
            rdBuf    = LookasideAlloc(totalSize, &rdActual, &rdTier);
            if (!rdBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                LookasideFree(reqBuf, reqTier);
                goto send_error;
            }

            offset = 0;
            for (j = 0; j < count; j++) {
                bytesCopied = 0;
                mmAddr.PhysicalAddress.QuadPart = (LONGLONG)entries[j].VirtualAddress;
                st = MmCopyMemory((UCHAR*)rdBuf + offset, mmAddr,
                                   entries[j].Size,
                                   MM_COPY_MEMORY_PHYSICAL, &bytesCopied);
                if (st < 0) {
                    entries[j].Status = 0;
                    RtlZeroMemory((UCHAR*)rdBuf + offset, entries[j].Size);
                } else {
                    entries[j].Status = 1;
                    goodCount++;
                }
                offset += entries[j].Size;
            }

            cBuf         = NULL;
            cTier        = 0;
            cActual      = 0;
            sendDataSize = totalSize;
            cSz          = 0;

            if (compress && totalSize > 0x1000) {
                maxOut = LZ4MaxOutputSize((ULONG)totalSize);
                cBuf   = LookasideAlloc(maxOut, &cActual, &cTier);
                if (cBuf) {
                    cSz = LZ4Compress((ULONG64)(ULONG_PTR)rdBuf,
                                       (UCHAR*)cBuf,
                                       (ULONG)totalSize, maxOut, 1);
                    if (!cSz || cSz >= 9 * totalSize / 10) {
                        LookasideFree(cBuf, cTier);
                        cBuf = NULL; cSz = 0;
                    } else {
                        sendDataSize = cSz;
                    }
                }
            }

            hdrSize   = reqSize + sendDataSize + 32;
            hdrTier   = 0;
            hdrActual = 0;
            hdrBuf    = LookasideAlloc(hdrSize, &hdrActual, &hdrTier);
            if (!hdrBuf) {
                *(LONG*)(rspBuf + 12) = STATUS_INSUFFICIENT_RESOURCES;
                LookasideFree(reqBuf, reqTier);
                LookasideFree(rdBuf, rdTier);
                if (cBuf) LookasideFree(cBuf, cTier);
                goto send_error;
            }

            ObfDispatch();
            hp      = (ULONG*)hdrBuf;
            hp[3]   = 0;
            hp[4]   = count;
            hp[2]   = goodCount;
            hp[5]   = (ULONG)totalSize;
            hp[6]   = (ULONG)cSz;
            hp[7]   = (ULONG)totalSize;
            RtlRandomEx(hp);
            ObfDispatch();

            RtlCopyMemory(hp + 8, reqBuf, (SIZE_T)reqSize);
            RtlCopyMemory((UCHAR*)hdrBuf + reqSize + 32,
                          cBuf ? cBuf : rdBuf, (SIZE_T)sendDataSize);

            if (CipherKeyActive((ULONG64)&ctx->Key) && sendDataSize > 0)
                CipherKeyApply((ULONG64)&ctx->Key,
                               (ULONG64)(ULONG_PTR)((UCHAR*)hdrBuf+reqSize+32),
                               sendDataSize);

            WskSendMdl(sock, hdrBuf, (ULONG)hdrSize, &got);
            LookasideFree(reqBuf, reqTier);
            LookasideFree(rdBuf,  rdTier);
            LookasideFree(hdrBuf, hdrTier);
            if (cBuf) LookasideFree(cBuf, cTier);
            continue;

        case CMD_SET_CIPHER_KEY:
            RtlZeroMemory(keySpec, sizeof(keySpec));
            RtlZeroMemory(resp,    sizeof(resp));
            got2    = 0;
            recvSt  = WskReceiveMdl(sock, keySpec, 44, &got2);

            ObfDispatch();
            if (recvSt >= 0 && got2 == 44) {
                ObfDispatch();
                resp[2] = (ULONG)CipherKeyValidate((ULONG64)keySpec);
                RtlRandomEx(resp);

                if ((resp[2] & 0x80000000u) == 0) {
                    if (keySpec[0]) {
                        resp[2] = (ULONG)CipherKeySet(
                            (ULONG64)&ctx->Key,
                            (UCHAR*)keySpec + 8,
                            keySpec[10], keySpec[1]);
                        if ((resp[2] & 0x80000000u) == 0) {
                            CipherKeyActivate((ULONG64)&ctx->Key);
                            resp[3] = keySpec[1];
                            resp[4] = 1;
                        }
                    } else {
                        Km5ClearByte(&ctx->Key.Enabled);
                        resp[2] = 0; resp[3] = 0; resp[4] = 0;
                    }
                }
                ObfDispatch();
                WskSendMdl(sock, resp, 20, &got2);
            } else {
                resp[2] = (ULONG)STATUS_UNSUCCESSFUL;
                resp[3] = 0; resp[4] = 0;
                RtlRandomEx(resp);
                WskSendMdl(sock, resp, 20, &got2);
            }
            continue;

        default:
            *(LONG*)(rspBuf + 12) = STATUS_INVALID_PARAMETER;
        send_error:
            WskSendMdl(sock, rspBuf, 24, &got);
            break;
        }
    }

    ObfDispatch();
    KeAcquireInStackQueuedSpinLock(&g_SpinLock, &lh);
    ConnListRemove(&ctx->ListEntry);
    InterlockedDecrement(&g_ConnCount);
    KeReleaseInStackQueuedSpinLock(&lh);

    ObfDispatch();
    CipherKeyReset((ULONG64)&ctx->Key);
    if (ctx->Socket)    WskClose(ctx->Socket);
    if (ctx->ThreadObj)
        ObfDereferenceObjectWithTag((PVOID)(ULONG_PTR)ctx->ThreadObj, TAG_THRD);
    ExFreePoolWithTag(ctx, TAG_CONN);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID NTAPI AcceptThread(PVOID startCtx)
{
    PWSK_SOCKET  connSock;
    CONN_CTX    *ctx;
    NTSTATUS     st;
    HANDLE       hThread;
    INT          one = 1, sndbuf = 0x1000000, rcvbuf = 0x1000000;
    INT          nodelay = 1, rcvlowat = 1;
    KLOCK_QUEUE_HANDLE lh;
    SOCKADDR_IN  localAddr, remoteAddr;

    UNREFERENCED_PARAMETER(startCtx);
    ObfDispatch();

    RtlZeroMemory(&localAddr,  sizeof(localAddr));
    RtlZeroMemory(&remoteAddr, sizeof(remoteAddr));

    while ((ULONG)g_ConnCount < MAX_CONNECTIONS) {
        if (!g_ListenSocket) break;

        connSock = NULL;
        st = WskAccept((PWSK_SOCKET)(ULONG_PTR)g_ListenSocket,
                        &connSock,
                        (PSOCKADDR)&localAddr,
                        (PSOCKADDR)&remoteAddr);
        if (st < 0) break;

        ObfDispatch();
        WskSetSockOpt(connSock, IPPROTO_TCP, 1,      &nodelay, 4);
        WskSetSockOpt(connSock, SOL_SOCKET,  0x1001, &sndbuf,  4);
        WskSetSockOpt(connSock, SOL_SOCKET,  0x1002, &rcvbuf,  4);
        WskSetSockOpt(connSock, SOL_SOCKET,  8,      &one,     4);
        WskSetSockOpt(connSock, SOL_SOCKET,  3,      &rcvlowat,4);

        ctx = (CONN_CTX*)ExAllocatePoolWithTag(
                  NonPagedPool, sizeof(CONN_CTX), TAG_CONN);
        if (!ctx) {
            WskClose((ULONG64)(ULONG_PTR)connSock);
            continue;
        }
        RtlZeroMemory(ctx, sizeof(*ctx));
        ctx->Socket   = (ULONG64)(ULONG_PTR)connSock;
        KeInitializeSpinLock(&ctx->Lock);
        ctx->Shutdown = 0;
        ConnListInit(&ctx->ListEntry);
        KeInitializeSpinLock(&ctx->Key.Lock);

        ObfDispatch();
        st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS,
                                   NULL, NULL, NULL, WorkerThread, ctx);
        if (st < 0) {
            ExFreePoolWithTag(ctx, TAG_CONN);
            WskClose((ULONG64)(ULONG_PTR)connSock);
            continue;
        }

        ObfDispatch();
        st = ObReferenceObjectByHandleWithTag(
                 hThread, THREAD_ALL_ACCESS, *PsThreadType, KernelMode,
                 TAG_THRD, (PVOID*)&ctx->ThreadObj, NULL);
        ZwClose(hThread);
        if (st < 0) {
            ExFreePoolWithTag(ctx, TAG_CONN);
            WskClose((ULONG64)(ULONG_PTR)connSock);
            continue;
        }

        ObfDispatch();
        KeAcquireInStackQueuedSpinLock(&g_SpinLock, &lh);
        ConnListInsertTail(&g_ConnListHead, &ctx->ListEntry);
        InterlockedIncrement(&g_ConnCount);
        KeReleaseInStackQueuedSpinLock(&lh);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}


VOID NTAPI DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    ObfDispatch();
    TeardownServerSocket();
    TeardownListenSocket();
    DestroyLookasideLists();
}

static VOID NTAPI InitThread(PVOID ctx)
{
    NTSTATUS st;
    UNREFERENCED_PARAMETER(ctx);

    st = SetupListenSocket();
    if (st >= 0) {
        st = SetupServerSocket(g_ListenPort);
        if (st >= 0) {
            g_Cr3 = __readcr3();
        } else {
            TeardownListenSocket();
            DestroyLookasideLists();
        }
    } else {
        DestroyLookasideLists();
    }

    PsTerminateSystemThread(st);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT DriverObject,
                            PUNICODE_STRING RegistryPath)
{
    NTSTATUS st;
    HANDLE   hThread;

    UNREFERENCED_PARAMETER(RegistryPath);

    if (DriverObject)
        DriverObject->DriverUnload = DriverUnload;

    KeInitializeSpinLock(&g_SpinLock);
    ConnListInit(&g_ConnListHead);
    InitLookasideLists();

    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL,
                               NULL, NULL, InitThread, NULL);
    if (st < 0) {
        DestroyLookasideLists();
        return st;
    }
    ZwClose(hThread);

    return STATUS_SUCCESS;
}


