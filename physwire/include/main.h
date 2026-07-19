#pragma once

#ifdef  NTDDI_VERSION
#undef  NTDDI_VERSION
#endif
#define NTDDI_VERSION 0x0A000000   /* NTDDI_WIN10 */

#ifdef  _WIN32_WINNT
#undef  _WIN32_WINNT
#endif
#define _WIN32_WINNT  0x0A00

#ifdef  WINVER
#undef  WINVER
#endif
#define WINVER        0x0A00


#include <ntddk.h>
#include <wdm.h>
#include <wsk.h>


#define CMD_GET_SYSINFO      0
#define CMD_READ_PHYS        1
#define CMD_COMPRESS         3
#define CMD_READ_VIRT_PAGES  4
#define CMD_READ_VIRT_COMP   5
#define CMD_SET_CIPHER_KEY   6
#define TAG_CONN     ((ULONG)0x59515842)
#define TAG_IOMEM    ((ULONG)0x4D454D49)
#define TAG_GENERIC  ((ULONG)0x54455251)
#define TAG_THRD     ((ULONG)0x5A574E51)


#define LOOKASIDE_SIZE_0   ((SIZE_T)0x10000)
#define LOOKASIDE_SIZE_1   ((SIZE_T)0x100000)
#define LOOKASIDE_SIZE_2   ((SIZE_T)0x400000)


#define MAX_CONNECTIONS    100

#define HANDSHAKE_MAGIC    ((ULONG)0x67377B05)

extern ULONG NtBuildNumber;


#pragma pack(push, 1)
typedef struct _PROTO_HEADER {
    ULONG   Magic;
    ULONG   Command;
    ULONG   Reserved;
    ULONG   Status;
    ULONG64 Length;
} PROTO_HEADER;

typedef struct _CIPHER_KEY {
    UCHAR     Enabled;
    UCHAR     Pad1[3];
    ULONG     Algorithm;
    UCHAR     KeyData[32];
    ULONG     KeyLength;
    ULONG     Pad2;
    ULONG64   Counter;
    UCHAR     AlgoData[0x103];
    UCHAR     AlgoData2[0x103];
    UCHAR     LockPad[2];
    KSPIN_LOCK Lock;
} CIPHER_KEY;

typedef struct _CONN_CTX {
    LIST_ENTRY  ListEntry;
    ULONG64     Socket;
    ULONG64     ThreadObj;
    KSPIN_LOCK  Lock;
    UCHAR       Shutdown;
    UCHAR       ShutPad[7];
    CIPHER_KEY  Key;
} CONN_CTX;

typedef struct _VADDR_ENTRY {
    ULONG64 VirtualAddress;
    ULONG   Size;
    ULONG   Status;
} VADDR_ENTRY;

typedef struct _RELAY_CTX {
    UCHAR     Valid;
    UCHAR     Pad[7];
    ULONG64   RelayVa;
    CHAR     *Pte;
    ULONG64   MappedPhys;
    ULONG     PageOffset;
    ULONG     Pad2;
    ULONG64   PhysBase;
} RELAY_CTX;

#pragma pack(pop)


extern KSPIN_LOCK             g_SpinLock;
extern LIST_ENTRY             g_ConnListHead;
extern LONG                   g_ConnCount;
extern ULONG64                g_ListenSocket;
extern PVOID                  g_ListenThreadObj;
extern ULONG64                g_ServerSocket;
extern PVOID                  g_ServerThreadObj;
extern UCHAR                  g_ServerRunning;
extern USHORT                 g_ServerPort;
extern USHORT                 g_ListenPort;
extern UCHAR                  g_LookasideInit;
extern ULONG64                g_Cr3;
extern ULONG64                g_NtBase;
extern ULONG                  g_NtSize;
extern ULONG                  g_PrngState;
extern ULONG                  g_PrngCounter;
extern NPAGED_LOOKASIDE_LIST  g_Lookaside64K;
extern NPAGED_LOOKASIDE_LIST  g_Lookaside1M;
extern NPAGED_LOOKASIDE_LIST  g_Lookaside4M;
extern UCHAR                  g_DebugBuf[64];
extern CHAR                   g_RelayPage[];
extern ULONG                  g_SboxTable[272];
extern CHAR                   g_HexChars[];
extern CHAR                   g_DataRelay[32];

extern WSK_REGISTRATION       s_WskReg;


void     ObfDispatch(void);

UCHAR*   Km5ClearByte(UCHAR* p);
NTSTATUS CipherKeySet(ULONG64 ctx, UCHAR* keyData, ULONG keyLen, ULONG alg);
NTSTATUS CipherKeyValidate(ULONG64 ctx);
void     CipherKeyReset(ULONG64 ctx);
void     CipherKeyActivate(ULONG64 ctx);
BOOLEAN  CipherKeyActive(ULONG64 ctx);
void     CipherKeyApply(ULONG64 ctx, ULONG64 dst, ULONG64 len);

ULONG64  LZ4Compress(ULONG64 src, UCHAR* dst, ULONG srcLen, ULONG dstLen, ULONG accel);
ULONG    LZ4MaxOutputSize(ULONG srcLen);

NTSTATUS PhysRead(ULONG64 physBase, ULONG64 dst, ULONG64 len, ULONG64* totalRead);
NTSTATUS SysInfoBuild(ULONG64 buf);
ULONG64  NtoskrnlBase(PULONG sizeOut);
void     CpuKpcrScan(ULONG64 buf);

PVOID    PoolAlloc(SIZE_T size, ULONG tag);
void     PoolFree(PVOID p, ULONG tag);
PVOID    LookasideAlloc(ULONG64 size, ULONG64* actualSize, PULONG tier);
void     LookasideFree(PVOID p, ULONG tier);
void     InitLookasideLists(void);
void     DestroyLookasideLists(void);

PIRP     AllocIrp(ULONG64 event);
void     FreeIrp(PIRP irp);
NTSTATUS WskRegisterAndCapture(WSK_PROVIDER_NPI* provNpi);
void     WskRelease(void);
NTSTATUS WskReceiveMdl(PWSK_SOCKET socket, PVOID buf, ULONG len, ULONG64* bytesRead);
NTSTATUS WskReceiveAll(PWSK_SOCKET socket, PVOID buf, ULONG len);
NTSTATUS WskSendMdl(PWSK_SOCKET socket, PVOID buf, ULONG len, ULONG64* bytesSent);
NTSTATUS WskAccept(PWSK_SOCKET listenSocket, PWSK_SOCKET* outSocket,
                   PSOCKADDR localAddr, PSOCKADDR remoteAddr);
NTSTATUS WskSetSockOpt(PWSK_SOCKET socket, USHORT level,
                        ULONG optName, PVOID val, ULONG valLen);
NTSTATUS WskClose(ULONG64 rawSocket);
NTSTATUS WskCreateListenSocket(USHORT port, WSK_PROVIDER_NPI* prov, PWSK_SOCKET* out);
NTSTATUS WskCreateDatagramSocket(USHORT port, WSK_PROVIDER_NPI* prov, PWSK_SOCKET* out);
NTSTATUS WskUdpReceiveFrom(PWSK_SOCKET sock, PVOID buf, ULONG len,
                            SOCKADDR_IN* remoteAddrOut, ULONG64* bytesRecv);
NTSTATUS WskUdpSendTo(PWSK_SOCKET sock, PVOID buf, ULONG len,
                       SOCKADDR_IN* remoteAddr, ULONG64* bytesSent);
