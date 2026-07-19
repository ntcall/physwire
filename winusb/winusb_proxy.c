/*
 * winusb_proxy.c - WinUSB Proxy DLL for KM1 Remote Physical Memory Access
 * 
 * This DLL hooks LeechCore APIs and redirects memory read requests to
 * the KM1 driver running on a remote host via TCP/UDP.
 * 
 * Based on reverse engineering of original km1.sys driver.
 * 
 * Protocol Analysis:
 * - UDP Port 9009: Discovery (Magic: 0x67377B05)
 * - TCP Port: Dynamic (10000-20000), returned in discovery response
 * - Commands: 0=GetInfo, 1=Read, 3=ReadLZ4, 4=ScatterRead, 5=ScatterReadLZ4, 6=XorConfig
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winusb.lib")
#pragma comment(lib, "libMinHook.x64.lib")

#include "MinHook.h"
#include "lz4.h"

//=============================================================================
// Configuration
//=============================================================================

#define CONFIG_FILE "physwire.ini"
#define LOG_FILE "km1_debug.log"
#define ENABLE_DETAILED_LOG 0
#define ENABLE_LOGGING 0

//=============================================================================
// Protocol Constants (from reverse engineering)
//=============================================================================

// UDP Discovery
#define UDP_DISCOVER_PORT       9009
#define UDP_DISCOVER_MAGIC      0x67377B05  // from km5.sys
#define UDP_REQUEST_VERSION     0x0101      // Minor=1, Major=1
#define UDP_RESPONSE_VERSION    0x0201      // Minor=1, Major=2
#define UDP_RESPONSE_VERSION_MAJOR 2
#define UDP_RESPONSE_VERSION_MINOR 1
#define UDP_DISCOVER_IDENTIFIER "DataRelay"
#define UDP_DISCOVER_INFO1      7
#define UDP_DISCOVER_INFO2      0x7516B5
#define UDP_DISCOVER_TIMEOUT    3000        // 3 seconds

// TCP Protocol
#define TCP_RESPONSE_MAGIC      0xDEAB2EEF
#define TCP_CONNECT_TIMEOUT     5000
#define TCP_RECV_TIMEOUT        10000

// Commands
#define CMD_GET_SYSTEM_INFO     0
#define CMD_READ_PHYSICAL       1
#define CMD_READ_PHYSICAL_LZ4   3
#define CMD_SCATTER_READ        4
#define CMD_SCATTER_READ_LZ4    5
#define CMD_XOR_CONFIG          6

// Limits
#define MAX_READ_SIZE           0x400000    // 4MB
#define MAX_SCATTER_ENTRIES     256
#define MAX_SCATTER_ENTRY_SIZE  0x1000
#define SYSTEM_INFO_SIZE        2784        // 0xAE0
#define MAX_MEMORY_RANGES       10

//=============================================================================
// Protocol Structures
//=============================================================================

#pragma pack(push, 1)

// UDP Discovery Request (16 bytes)
typedef struct _UDP_DISCOVER_REQUEST {
    DWORD   Magic;          // 0x67377B05
    BYTE    VersionMinor;   // 1
    BYTE    VersionMajor;   // 1
    BYTE    Padding[10];    // Padding to 16 bytes
} UDP_DISCOVER_REQUEST, *PUDP_DISCOVER_REQUEST;

// UDP Discovery Response (52 bytes)
typedef struct _UDP_DISCOVER_RESPONSE {
    DWORD   Magic;              // 0x67377B05
    BYTE    VersionMinor;       // 1
    BYTE    VersionMajor;       // 2
    WORD    TcpPortBE;          // Big-endian TCP port
    DWORD   Reserved1;
    char    Identifier[32];     // "DataRelay"
    DWORD   Info1;              // 7
    DWORD   Info2;              // 0x7516B5
} UDP_DISCOVER_RESPONSE, *PUDP_DISCOVER_RESPONSE;

// TCP Request Header (24 bytes)
typedef struct _TCP_REQUEST_HEADER {
    ULONG   Magic;              // Not validated by driver, can be 0
    ULONG   Command;            // 0, 1, 3, 4, 5, 6
    ULONG64 PhysicalAddress;    // For read commands
    ULONG64 DataSize;           // Size to read
} TCP_REQUEST_HEADER, *PTCP_REQUEST_HEADER;

// TCP Response Header (24 bytes)
typedef struct _TCP_RESPONSE_HEADER {
    ULONG   Magic;              // 0xDEAB2EEF
    ULONG   Random;             // Random value
    ULONG   Reserved;           // Unused
    LONG    Status;             // NTSTATUS
    ULONG64 DataSize;           // Size of following data
} TCP_RESPONSE_HEADER, *PTCP_RESPONSE_HEADER;

// Physical Memory Range (16 bytes)
typedef struct _PHYSICAL_MEMORY_RANGE_INFO {
    ULONG64 Start;
    ULONG64 Length;
} PHYSICAL_MEMORY_RANGE_INFO, *PPHYSICAL_MEMORY_RANGE_INFO;

// System Info Response (2784 bytes = 0xAE0)
typedef struct _SYSTEM_INFO_RESPONSE {
    ULONG64     NtBuildNumber;              // +0x000
    ULONG64     CR3;                        // +0x008
    ULONG64     KernelBase;                 // +0x010
    ULONG64     Reserved_0x18;              // +0x018
    ULONG64     Reserved_0x20;              // +0x020
    ULONG64     PCR[64];                    // +0x028 (512 bytes)
    ULONG64     Reserved_0x228;             // +0x228
    ULONG64     Reserved_0x230;             // +0x230
    ULONG       NumberOfRanges;             // +0x238
    ULONG       Reserved_0x23C;             // +0x23C
    ULONG64     NtBuildNumberPtr;           // +0x240
    UCHAR       Reserved2[0x7F0];           // +0x248 (2032 bytes)
    ULONG       RandomSeed;                 // +0xA38
    ULONG       Reserved_0xA3C;             // +0xA3C
    PHYSICAL_MEMORY_RANGE_INFO Ranges[MAX_MEMORY_RANGES]; // +0xA40 (160 bytes)
} SYSTEM_INFO_RESPONSE, *PSYSTEM_INFO_RESPONSE;

// Read Response Header (24 bytes) - used by CMD 1 reads
typedef struct _READ_RESPONSE_HEADER {
    DWORD   Random;             // +0x00
    DWORD   Reserved1;          // +0x04
    DWORD   Reserved2;          // +0x08
    LONG    Status;             // +0x0C
    ULONG64 BytesRead;          // +0x10
} READ_RESPONSE_HEADER, *PREAD_RESPONSE_HEADER;

// Read LZ4 Response Header (20 bytes) - used by CMD 3 reads
typedef struct _READ_LZ4_RESPONSE_HEADER {
    ULONG   Random;             // +0x00
    ULONG   Reserved1;          // +0x04
    LONG    Status;             // +0x08
    ULONG   UncompressedSize;   // +0x0C
    ULONG   CompressedSize;     // +0x10
} READ_LZ4_RESPONSE_HEADER, *PREAD_LZ4_RESPONSE_HEADER;

// Scatter Read Entry (16 bytes)
typedef struct _SCATTER_ENTRY {
    ULONG64 PhysicalAddress;
    ULONG   Size;
    ULONG   Status;             // Set by driver: 1=success, 0=fail
} SCATTER_ENTRY, *PSCATTER_ENTRY;

// Scatter Response Header (32 bytes)
typedef struct _SCATTER_RESPONSE_HEADER {
    ULONG   Random;             // +0x00
    ULONG   Reserved1;          // +0x04
    ULONG   SuccessCount;       // +0x08
    LONG    Status;             // +0x0C
    ULONG   EntryCount;         // +0x10
    ULONG   TotalSize;          // +0x14 (uncompressed)
    ULONG   CompressedSize;     // +0x18 (0 if not compressed)
    ULONG   UncompressedSize;   // +0x1C (uncompressed)
} SCATTER_RESPONSE_HEADER, *PSCATTER_RESPONSE_HEADER;

// XOR Config Request (44 bytes)
typedef struct _XOR_CONFIG_REQUEST {
    ULONG   Flags;              // LOBYTE used as enable flag
    ULONG   Mode;               // 1..5
    BYTE    Key[32];            // key bytes
    ULONG   KeyLength;          // 0..32
} XOR_CONFIG_REQUEST, *PXOR_CONFIG_REQUEST;

// XOR Config Response (20 bytes)
typedef struct _XOR_CONFIG_RESPONSE {
    ULONG   Random;             // +0x00
    ULONG   Reserved1;          // +0x04
    LONG    Status;             // +0x08
    ULONG   Mode;               // +0x0C
    ULONG   Flags;              // +0x10 (bit0=enabled)
} XOR_CONFIG_RESPONSE, *PXOR_CONFIG_RESPONSE;

#pragma pack(pop)

// Verify structure sizes
C_ASSERT(sizeof(UDP_DISCOVER_REQUEST) == 16);
C_ASSERT(sizeof(UDP_DISCOVER_RESPONSE) == 52);
C_ASSERT(sizeof(TCP_REQUEST_HEADER) == 24);
C_ASSERT(sizeof(TCP_RESPONSE_HEADER) == 24);
C_ASSERT(sizeof(SYSTEM_INFO_RESPONSE) == 0xAE0);
C_ASSERT(sizeof(READ_LZ4_RESPONSE_HEADER) == 20);
C_ASSERT(sizeof(SCATTER_RESPONSE_HEADER) == 32);
C_ASSERT(sizeof(XOR_CONFIG_REQUEST) == 44);
C_ASSERT(sizeof(XOR_CONFIG_RESPONSE) == 20);

//=============================================================================
// LeechCore Types and Definitions
//=============================================================================

#define LC_CONFIG_VERSION       0xc0fd0002
#define LC_CONFIG_ERRORINFO_VERSION 0xc0fe0002

typedef ULONG64 QWORD;
typedef QWORD* PQWORD;

typedef struct tdLC_CONFIG {
    DWORD dwVersion;
    DWORD dwPrintfVerbosity;
    CHAR szDevice[260];
    CHAR szRemote[260];
    QWORD pfnPrintfOpt;
    QWORD paMax;
    BOOLEAN fVolatile;
    BOOLEAN fWritable;
    BOOLEAN fRemote;
    BOOLEAN fRemoteDisableCompress;
    CHAR szDeviceName[260];
} LC_CONFIG, *PLC_CONFIG;

typedef struct tdLC_CONFIG_ERRORINFO {
    DWORD dwVersion;
    DWORD cbStruct;
    DWORD dwUserInputRequest;
    CHAR szUserText[2048];
} LC_CONFIG_ERRORINFO, *PLC_CONFIG_ERRORINFO;

#define MEM_SCATTER_STACK_SIZE 12
typedef struct tdLC_MEM_SCATTER {
    DWORD version;                          // MEM_SCATTER_VERSION
    BOOL  f;                                // TRUE = success
    QWORD qwA;                              // address
    union {
        PBYTE pb;                           // buffer
        QWORD _Filler;
    };
    DWORD cb;                               // size
    DWORD iStack;                           // internal stack pointer
    QWORD vStack[MEM_SCATTER_STACK_SIZE];   // internal stack
} LC_MEM_SCATTER, *PLC_MEM_SCATTER, **PPLC_MEM_SCATTER;

typedef struct _XOR_STATE {
    BOOL Enabled;
    DWORD Mode;
    BYTE Key[32];
    DWORD KeyLength;
    unsigned __int64 Counter;
} XOR_STATE, *PXOR_STATE;

// LeechCore Option IDs
#define LC_OPT_CORE_PRINTF_ENABLE           0x4000000100000000
#define LC_OPT_CORE_VERBOSE                 0x4000000200000000
#define LC_OPT_CORE_VERBOSE_EXTRA           0x4000000300000000
#define LC_OPT_CORE_VERBOSE_EXTRA_TLP       0x4000000400000000
#define LC_OPT_CORE_VERSION_MAJOR           0x4000000500000000
#define LC_OPT_CORE_VERSION_MINOR           0x4000000600000000
#define LC_OPT_CORE_VERSION_REVISION        0x4000000700000000
#define LC_OPT_CORE_ADDR_MAX                0x1000000800000000
#define LC_OPT_MEMORYINFO_VALID             0x0200000100000000
#define LC_OPT_MEMORYINFO_FLAG_32BIT        0x0200000300000000
#define LC_OPT_MEMORYINFO_FLAG_PAE          0x0200000400000000
#define LC_OPT_MEMORYINFO_OS_VERSION_MINOR  0x0200000500000000
#define LC_OPT_MEMORYINFO_OS_VERSION_MAJOR  0x0200000600000000
#define LC_OPT_MEMORYINFO_OS_DTB            0x0200000700000000
#define LC_OPT_MEMORYINFO_OS_PFN            0x0200000800000000
#define LC_OPT_MEMORYINFO_OS_PsLoadedModuleList     0x0200000900000000
#define LC_OPT_MEMORYINFO_OS_PsActiveProcessHead    0x0200000a00000000
#define LC_OPT_MEMORYINFO_OS_MACHINE_IMAGE_TP       0x0200000b00000000
#define LC_OPT_MEMORYINFO_OS_NUM_PROCESSORS         0x0200000c00000000
#define LC_OPT_MEMORYINFO_OS_SYSTEMTIME             0x0200000d00000000
#define LC_OPT_MEMORYINFO_OS_UPTIME                 0x0200000e00000000
#define LC_OPT_MEMORYINFO_OS_KERNELBASE             0x0200000f00000000
#define LC_OPT_MEMORYINFO_OS_KERNELHINT             0x0200001000000000
#define LC_OPT_MEMORYINFO_OS_KdDebuggerDataBlock    0x0200001100000000

//=============================================================================
// Global State
//=============================================================================

static BOOL g_Initialized = FALSE;
static CRITICAL_SECTION g_Lock;
static CRITICAL_SECTION g_TcpLock;
static FILE* g_LogFile = NULL;
static SOCKET g_TcpSocket = INVALID_SOCKET;
static char g_TargetIP[64] = {0};
static USHORT g_TcpPort = 0;
static SYSTEM_INFO_RESPONSE g_SystemInfo = {0};
static BOOL g_SystemInfoValid = FALSE;
static HANDLE g_hLeechCore = NULL;
static DWORD g_ReadCount = 0;
static DWORD g_ScatterCount = 0;
static BOOL g_IgnoreClose = TRUE;
static BOOL g_KeepAliveEnabled = TRUE;
static DWORD g_KeepAliveIntervalMs = 500;
static HANDLE g_KeepAliveThread = NULL;
static volatile LONG g_KeepAliveStop = 0;
static BOOL g_UseLz4Read = TRUE;
static BOOL g_UseScatterCmd = TRUE;
static BOOL g_UseScatterLz4 = TRUE;
static BOOL g_XorEnable = FALSE;
static DWORD g_XorMode = 0;
static BYTE g_XorKey[32] = {0};
static DWORD g_XorKeyLen = 0;
static XOR_STATE g_XorState = {0};

//=============================================================================
// Logging Functions
//=============================================================================

static void LogInit(void)
{
    if (!ENABLE_LOGGING) {
        return;
    }
    char logPath[MAX_PATH];
    char modulePath[MAX_PATH];
    char* lastSlash;
    
    GetModuleFileNameA(NULL, modulePath, MAX_PATH);
    lastSlash = strrchr(modulePath, '\\');
    if (lastSlash) {
        *lastSlash = '\0';
        snprintf(logPath, MAX_PATH, "%s\\%s", modulePath, LOG_FILE);
    } else {
        snprintf(logPath, MAX_PATH, "%s", LOG_FILE);
    }
    
    g_LogFile = fopen(logPath, "w");
    if (g_LogFile) {
        fprintf(g_LogFile, "=== KM1 WinUSB Proxy Log ===\n");
        fprintf(g_LogFile, "Start Time: %s\n", __TIMESTAMP__);
        fprintf(g_LogFile, "Log File: %s\n\n", logPath);
        fflush(g_LogFile);
    }
}

static void Log(const char* level, const char* fmt, ...)
{
    if (!ENABLE_LOGGING) {
        return;
    }
    if (!g_LogFile) return;
    
    SYSTEMTIME st;
    GetLocalTime(&st);
    
    va_list args;
    va_start(args, fmt);
    
    EnterCriticalSection(&g_Lock);
    fprintf(g_LogFile, "[%02d:%02d:%02d.%03d] [%s] ", 
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, level);
    vfprintf(g_LogFile, fmt, args);
    fprintf(g_LogFile, "\n");
    fflush(g_LogFile);
    LeaveCriticalSection(&g_Lock);
    
    va_end(args);
}

#define LOG_INFO(fmt, ...)  Log("INFO ", fmt, ##__VA_ARGS__)
#define LOG_DEBUG(fmt, ...) Log("DEBUG", fmt, ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...) Log("ERROR", fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)  Log("WARN ", fmt, ##__VA_ARGS__)
#define LOG_TRACE(fmt, ...) if(ENABLE_DETAILED_LOG) Log("TRACE", fmt, ##__VA_ARGS__)

static void LogHexDump(const char* prefix, const void* data, size_t len)
{
    if (!ENABLE_LOGGING || !g_LogFile || !ENABLE_DETAILED_LOG) return;
    if (len > 256) len = 256;  // Limit dump size
    
    const BYTE* p = (const BYTE*)data;
    char line[128];
    char* ptr;
    
    EnterCriticalSection(&g_Lock);
    fprintf(g_LogFile, "[HEXDUMP] %s (%zu bytes):\n", prefix, len);
    
    for (size_t i = 0; i < len; i += 16) {
        ptr = line;
        ptr += sprintf(ptr, "  %04zX: ", i);
        
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            ptr += sprintf(ptr, "%02X ", p[i + j]);
        }
        
        fprintf(g_LogFile, "%s\n", line);
    }
    fflush(g_LogFile);
    LeaveCriticalSection(&g_Lock);
}

//=============================================================================
// Helper Functions
//=============================================================================

static int HexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DWORD ParseHexString(const char* str, BYTE* out, DWORD maxLen)
{
    DWORD len = 0;
    int high = -1;

    while (*str && len < maxLen) {
        if (isspace((unsigned char)*str) || *str == ':' || *str == '-') {
            str++;
            continue;
        }
        if (*str == '0' && (str[1] == 'x' || str[1] == 'X')) {
            str += 2;
            continue;
        }
        {
            int v = HexValue(*str++);
            if (v < 0) {
                continue;
            }
            if (high < 0) {
                high = v;
            } else {
                out[len++] = (BYTE)((high << 4) | v);
                high = -1;
            }
        }
    }

    return len;
}

static __forceinline unsigned __int64 Shl64(unsigned __int64 v, unsigned int c)
{
    return v << (c & 63);
}

static __forceinline unsigned __int64 Shr64(unsigned __int64 v, unsigned int c)
{
    return v >> (c & 63);
}

static __forceinline unsigned __int64 Rol64(unsigned __int64 v, unsigned int c)
{
    c &= 63;
    return (v << c) | (v >> ((64 - c) & 63));
}

static __forceinline unsigned __int64 Ror64(unsigned __int64 v, unsigned int c)
{
    c &= 63;
    return (v >> c) | (v << ((64 - c) & 63));
}

static unsigned __int64 XorKeyBlock(const BYTE* key, DWORD keyLen, unsigned __int64 counter, DWORD mode)
{
    unsigned __int64 v = counter;
    unsigned int i;

    switch (mode) {
        case 1:
            for (i = 0; i < keyLen && i < 9; i++) {
                v ^= Shl64((unsigned __int64)key[i], 9 * i);
            }
            {
                unsigned __int64 v16 = Shr64(v, key[9] + 10) ^ v;
                unsigned __int64 t = Shl64(v16, key[10]) ^ v16;
                unsigned __int64 r = Rol64(Shr64(t, key[11] + 10) ^ t, key[12] + 20);
                v = Shr64(counter ^ r, key[13] + 10) ^ counter ^ r;
            }
            break;
        case 2:
            for (i = 0; i < keyLen && i < 10; i++) {
                v ^= Shl64((unsigned __int64)key[i], 10 * i);
            }
            {
                unsigned __int64 v17 = Shl64(v, key[10] + 10) ^ v;
                unsigned __int64 t = Shr64(v17, key[11]) ^ v17;
                unsigned __int64 r = Rol64(Shl64(t, key[12] + 10) ^ t, key[13] + 20);
                v = Shl64(counter ^ r, key[14] + 10) ^ counter ^ r;
            }
            break;
        case 3:
            for (i = 0; i < keyLen && i < 11; i++) {
                v ^= Shl64((unsigned __int64)key[i], 11 * (12 - i));
            }
            {
                unsigned __int64 v18 = Shr64(v, key[11] + 5) ^ v;
                unsigned __int64 v19 = Shl64(v18, key[12] + 5) ^ v18;
                unsigned __int64 r = Rol64(Shr64(v19, key[13] + 5) ^ v19, key[14] + 15);
                v = Shl64(counter ^ r, key[15] + 5) ^ counter ^ r;
            }
            break;
        case 4:
        {
            unsigned __int64 v24 = 0;
            for (i = 0; i < keyLen && i < 8; i++) {
                v24 ^= Shl64((unsigned __int64)key[i], 7 * i);
            }
            {
                unsigned __int64 r = Rol64(v24 ^ v, key[12] + 7);
                unsigned __int64 v20 = Shr64(counter ^ r, key[13] + 12) ^ counter ^ r;
                unsigned __int64 v21 = Shl64(v20, key[14] + 8) ^ v20;
                v = Shr64(v21, key[15] + 12) ^ v21;
            }
            break;
        }
        case 5:
            for (i = 0; i < keyLen && i < 4; i++) {
                v ^= Shl64((unsigned __int64)key[i], 16 * i + 8);
            }
            {
                unsigned __int64 r1 = Rol64(v, key[13] + 10);
                unsigned __int64 v22 = Shl64(counter ^ r1, key[14] + 5) ^ counter ^ r1;
                unsigned __int64 v23 = Shr64(v22, key[15] + 15) ^ v22;
                return Ror64(Shl64(v23, key[16] + 5) ^ v23, key[17] + 15);
            }
        default:
            break;
    }

    return v;
}

static void XorBuffer(void* buffer, size_t len)
{
    BYTE* p = (BYTE*)buffer;
    unsigned __int64 counter;
    size_t i = 0;

    if (!g_XorState.Enabled || g_XorState.KeyLength == 0 || !p || len == 0) {
        return;
    }

    counter = g_XorState.Counter;
    while (i + 8 <= len) {
        unsigned __int64 key = XorKeyBlock(g_XorState.Key, g_XorState.KeyLength, counter++, g_XorState.Mode);
        unsigned __int64 block;
        memcpy(&block, p + i, sizeof(block));
        block ^= key;
        memcpy(p + i, &block, sizeof(block));
        i += 8;
    }

    if (i < len) {
        unsigned __int64 key = XorKeyBlock(g_XorState.Key, g_XorState.KeyLength, counter++, g_XorState.Mode);
        size_t j = 0;
        while (i < len) {
            p[i] ^= ((BYTE*)&key)[j];
            i++;
            j++;
        }
    }

    g_XorState.Counter = counter;
}

//=============================================================================
// Configuration Loading
//=============================================================================

static BOOL LoadConfig(void)
{
    char configPath[MAX_PATH];
    char modulePath[MAX_PATH];
    char* lastSlash;
    char line[256];
    FILE* f;
    
    GetModuleFileNameA(NULL, modulePath, MAX_PATH);
    lastSlash = strrchr(modulePath, '\\');
    if (lastSlash) {
        *lastSlash = '\0';
        snprintf(configPath, MAX_PATH, "%s\\%s", modulePath, CONFIG_FILE);
    } else {
        snprintf(configPath, MAX_PATH, "%s", CONFIG_FILE);
    }
    
    LOG_INFO("Loading config from: %s", configPath);
    
    f = fopen(configPath, "r");
    if (!f) {
        LOG_ERROR("Failed to open config file");
        return FALSE;
    }
    
    while (fgets(line, sizeof(line), f)) {
        // Remove newline
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        char* cr = strchr(line, '\r');
        if (cr) *cr = '\0';
        
        // Skip comments and empty lines
        if (line[0] == '#' || line[0] == ';' || line[0] == '\0') continue;
        
        // Parse key=value
        char* eq = strchr(line, '=');
        if (!eq) continue;
        
        *eq = '\0';
        char* key = line;
        char* value = eq + 1;
        
        // Trim spaces
        while (*key == ' ') key++;
        while (*value == ' ') value++;
        
        if (_stricmp(key, "target_ip") == 0 || _stricmp(key, "TargetIP") == 0) {
            strncpy(g_TargetIP, value, sizeof(g_TargetIP) - 1);
            LOG_INFO("Config: target_ip = %s", g_TargetIP);
        } else if (_stricmp(key, "ignore_close") == 0) {
            g_IgnoreClose = (atoi(value) != 0);
            LOG_INFO("Config: ignore_close = %d", g_IgnoreClose ? 1 : 0);
        } else if (_stricmp(key, "keepalive") == 0 || _stricmp(key, "keepalive_read") == 0) {
            g_KeepAliveEnabled = (atoi(value) != 0);
            LOG_INFO("Config: keepalive = %d", g_KeepAliveEnabled ? 1 : 0);
        } else if (_stricmp(key, "keepalive_interval_ms") == 0) {
            DWORD v = (DWORD)atoi(value);
            if (v >= 10 && v <= 60000) {
                g_KeepAliveIntervalMs = v;
            }
            LOG_INFO("Config: keepalive_interval_ms = %u", g_KeepAliveIntervalMs);
        } else if (_stricmp(key, "use_lz4_read") == 0) {
            g_UseLz4Read = (atoi(value) != 0);
            LOG_INFO("Config: use_lz4_read = %d", g_UseLz4Read ? 1 : 0);
        } else if (_stricmp(key, "use_scatter_cmd") == 0) {
            g_UseScatterCmd = (atoi(value) != 0);
            LOG_INFO("Config: use_scatter_cmd = %d", g_UseScatterCmd ? 1 : 0);
        } else if (_stricmp(key, "use_scatter_lz4") == 0) {
            g_UseScatterLz4 = (atoi(value) != 0);
            LOG_INFO("Config: use_scatter_lz4 = %d", g_UseScatterLz4 ? 1 : 0);
        } else if (_stricmp(key, "xor_enable") == 0) {
            g_XorEnable = (atoi(value) != 0);
            LOG_INFO("Config: xor_enable = %d", g_XorEnable ? 1 : 0);
        } else if (_stricmp(key, "xor_mode") == 0) {
            DWORD v = (DWORD)atoi(value);
            if (v >= 1 && v <= 5) {
                g_XorMode = v;
            }
            LOG_INFO("Config: xor_mode = %u", g_XorMode);
        } else if (_stricmp(key, "xor_key") == 0) {
            memset(g_XorKey, 0, sizeof(g_XorKey));
            g_XorKeyLen = ParseHexString(value, g_XorKey, (DWORD)sizeof(g_XorKey));
            LOG_INFO("Config: xor_key_len = %u", g_XorKeyLen);
        }
    }
    
    fclose(f);
    
    if (g_TargetIP[0] == '\0') {
        LOG_ERROR("No target_ip configured");
        return FALSE;
    }

    if (g_XorEnable) {
        if (g_XorMode < 1 || g_XorMode > 5 || g_XorKeyLen == 0) {
            LOG_WARN("XOR config invalid, disabling (mode=%u key_len=%u)", g_XorMode, g_XorKeyLen);
            g_XorEnable = FALSE;
        }
    }
    
    return TRUE;
}

//=============================================================================
// Network Functions
//=============================================================================

static BOOL InitializeNetwork(void)
{
    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (result != 0) {
        LOG_ERROR("WSAStartup failed: %d", result);
        return FALSE;
    }
    LOG_INFO("WSAStartup successful");
    return TRUE;
}

static BOOL DiscoverServer(void)
{
    SOCKET udpSocket = INVALID_SOCKET;
    struct sockaddr_in serverAddr;
    struct sockaddr_in fromAddr;
    int fromLen;
    UDP_DISCOVER_REQUEST request = {0};
    UDP_DISCOVER_RESPONSE response = {0};
    int result;
    DWORD timeout = UDP_DISCOVER_TIMEOUT;
    
    LOG_INFO("Discovering KM1 server at %s:%d", g_TargetIP, UDP_DISCOVER_PORT);
    
    // Create UDP socket
    udpSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udpSocket == INVALID_SOCKET) {
        LOG_ERROR("Failed to create UDP socket: %d", WSAGetLastError());
        return FALSE;
    }
    
    // Set timeout
    setsockopt(udpSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    
    // Prepare server address
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(UDP_DISCOVER_PORT);
    inet_pton(AF_INET, g_TargetIP, &serverAddr.sin_addr);
    
    // Prepare discovery request
    memset(&request, 0, sizeof(request));
    request.Magic = UDP_DISCOVER_MAGIC;
    request.VersionMinor = 1;
    request.VersionMajor = 1;
    
    LOG_DEBUG("Sending discovery request:");
    LOG_DEBUG("  Magic: 0x%08X", request.Magic);
    LOG_DEBUG("  Version: %d.%d", request.VersionMajor, request.VersionMinor);
    LogHexDump("UDP Request", &request, sizeof(request));
    
    // Send request
    result = sendto(udpSocket, (char*)&request, sizeof(request), 0,
                    (struct sockaddr*)&serverAddr, sizeof(serverAddr));
    if (result == SOCKET_ERROR) {
        LOG_ERROR("Failed to send discovery request: %d", WSAGetLastError());
        closesocket(udpSocket);
        return FALSE;
    }
    
    LOG_DEBUG("Sent %d bytes, waiting for response...", result);
    
    // Receive response
    fromLen = sizeof(fromAddr);
    result = recvfrom(udpSocket, (char*)&response, sizeof(response), 0,
                      (struct sockaddr*)&fromAddr, &fromLen);
    if (result == SOCKET_ERROR) {
        LOG_ERROR("Failed to receive discovery response: %d", WSAGetLastError());
        closesocket(udpSocket);
        return FALSE;
    }
    
    closesocket(udpSocket);
    
    LOG_DEBUG("Received %d bytes from server", result);
    LogHexDump("UDP Response", &response, result);
    
    // Validate response
    if (result < sizeof(response)) {
        LOG_ERROR("Response too small: %d bytes (expected %zu)", result, sizeof(response));
        return FALSE;
    }
    
    if (response.Magic != UDP_DISCOVER_MAGIC) {
        LOG_ERROR("Invalid response magic: 0x%08X (expected 0x%08X)", 
                  response.Magic, UDP_DISCOVER_MAGIC);
        return FALSE;
    }
    
    if (response.VersionMajor != UDP_RESPONSE_VERSION_MAJOR ||
        response.VersionMinor != UDP_RESPONSE_VERSION_MINOR) {
        LOG_ERROR("Unexpected response version: %d.%d (expected %d.%d)",
                  response.VersionMajor, response.VersionMinor,
                  UDP_RESPONSE_VERSION_MAJOR, UDP_RESPONSE_VERSION_MINOR);
        return FALSE;
    }
    
    // Extract TCP port (big-endian)
    g_TcpPort = ntohs(response.TcpPortBE);

    if (strncmp(response.Identifier, UDP_DISCOVER_IDENTIFIER, sizeof(UDP_DISCOVER_IDENTIFIER) - 1) != 0) {
        LOG_ERROR("Unexpected identifier: %.32s (expected %s)", response.Identifier, UDP_DISCOVER_IDENTIFIER);
        return FALSE;
    }
    if (response.Info1 != UDP_DISCOVER_INFO1 || response.Info2 != UDP_DISCOVER_INFO2) {
        LOG_ERROR("Unexpected discovery info: Info1=%u Info2=0x%X (expected %u/0x%X)",
                  response.Info1, response.Info2, UDP_DISCOVER_INFO1, UDP_DISCOVER_INFO2);
        return FALSE;
    }
    
    LOG_INFO("Discovery successful!");
    LOG_INFO("  Response Version: %d.%d", response.VersionMajor, response.VersionMinor);
    LOG_INFO("  TCP Port: %d", g_TcpPort);
    LOG_INFO("  Identifier: %.32s", response.Identifier);
    LOG_INFO("  Info1: %d, Info2: 0x%X", response.Info1, response.Info2);
    
    return TRUE;
}

static BOOL ConnectToServer(void)
{
    struct sockaddr_in serverAddr;
    DWORD timeout;
    int result;
    
    LOG_INFO("Connecting to KM1 server at %s:%d", g_TargetIP, g_TcpPort);
    
    // Create TCP socket
    g_TcpSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_TcpSocket == INVALID_SOCKET) {
        LOG_ERROR("Failed to create TCP socket: %d", WSAGetLastError());
        return FALSE;
    }
    
    // Set timeouts
    timeout = TCP_RECV_TIMEOUT;
    setsockopt(g_TcpSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    setsockopt(g_TcpSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));
    
    // Disable Nagle algorithm for better latency
    int nodelay = 1;
    setsockopt(g_TcpSocket, IPPROTO_TCP, TCP_NODELAY, (char*)&nodelay, sizeof(nodelay));
    
    // Set buffer sizes
    int bufSize = 1024 * 1024;  // 1MB
    setsockopt(g_TcpSocket, SOL_SOCKET, SO_RCVBUF, (char*)&bufSize, sizeof(bufSize));
    setsockopt(g_TcpSocket, SOL_SOCKET, SO_SNDBUF, (char*)&bufSize, sizeof(bufSize));
    
    // Prepare server address
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(g_TcpPort);
    inet_pton(AF_INET, g_TargetIP, &serverAddr.sin_addr);
    
    // Connect
    result = connect(g_TcpSocket, (struct sockaddr*)&serverAddr, sizeof(serverAddr));
    if (result == SOCKET_ERROR) {
        LOG_ERROR("Failed to connect: %d", WSAGetLastError());
        closesocket(g_TcpSocket);
        g_TcpSocket = INVALID_SOCKET;
        return FALSE;
    }
    
    LOG_INFO("TCP connection established!");
    return TRUE;
}

static BOOL SendAll(const void* data, int len)
{
    const char* ptr = (const char*)data;
    int remaining = len;
    
    while (remaining > 0) {
        int sent = send(g_TcpSocket, ptr, remaining, 0);
        if (sent == SOCKET_ERROR) {
            LOG_ERROR("send failed: %d", WSAGetLastError());
            return FALSE;
        }
        ptr += sent;
        remaining -= sent;
    }
    
    return TRUE;
}

static BOOL RecvAll(void* buffer, int len)
{
    char* ptr = (char*)buffer;
    int remaining = len;
    
    while (remaining > 0) {
        int received = recv(g_TcpSocket, ptr, remaining, 0);
        if (received <= 0) {
            if (received == 0) {
                LOG_ERROR("Connection closed by server");
            } else {
                LOG_ERROR("recv failed: %d", WSAGetLastError());
            }
            return FALSE;
        }
        ptr += received;
        remaining -= received;
    }
    
    return TRUE;
}

//=============================================================================
// KM1 Protocol Functions
//=============================================================================

static BOOL ReadPhysicalMemory(ULONG64 address, void* buffer, ULONG size, ULONG64* bytesRead);
static BOOL ReadPhysicalMemoryLZ4(ULONG64 address, void* buffer, ULONG size, ULONG64* bytesRead);
static BOOL ScatterReadPhysicalMemory(PLC_MEM_SCATTER* mems, DWORD count, BOOL useLz4);
static BOOL KM1_SetXorConfig(BOOL enable);

static DWORD WINAPI KeepAliveThreadProc(LPVOID lpParam)
{
    UNREFERENCED_PARAMETER(lpParam);
    LOG_INFO("KeepAlive thread started");
    while (InterlockedCompareExchange(&g_KeepAliveStop, 0, 0) == 0) {
        if (g_Initialized && g_SystemInfoValid && g_TcpSocket != INVALID_SOCKET) {
            ULONG64 bytesRead = 0;
            BYTE tmp[0x1000];
            ULONG64 addr = (g_SystemInfo.NumberOfRanges > 0) ? g_SystemInfo.Ranges[0].Start : g_SystemInfo.CR3;
            if (addr == 0) addr = g_SystemInfo.CR3;
            ReadPhysicalMemory(addr, tmp, sizeof(tmp), &bytesRead);
        }
        Sleep(g_KeepAliveIntervalMs);
    }
    LOG_INFO("KeepAlive thread exiting");
    return 0;
}

static BOOL KM1_GetSystemInfo(void)
{
    TCP_REQUEST_HEADER request = {0};
    TCP_RESPONSE_HEADER response = {0};
    
    LOG_INFO("Getting system info (CMD 0)...");
    
    // Prepare request
    request.Magic = 0;
    request.Command = CMD_GET_SYSTEM_INFO;
    request.PhysicalAddress = 0;
    request.DataSize = 0;
    
    LogHexDump("CMD 0 Request", &request, sizeof(request));
    
    EnterCriticalSection(&g_TcpLock);
    // Send request
    if (!SendAll(&request, sizeof(request))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to send GetSystemInfo request");
        return FALSE;
    }
    
    // Receive response header
    if (!RecvAll(&response, sizeof(response))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to receive GetSystemInfo response header");
        return FALSE;
    }
    
    LogHexDump("CMD 0 Response Header", &response, sizeof(response));
    
    LOG_DEBUG("Response: Magic=0x%08X, Status=0x%X, DataSize=%llu",
              response.Magic, response.Status, response.DataSize);
    
    // Validate response
    if (response.Magic != TCP_RESPONSE_MAGIC) {
        LOG_ERROR("Invalid response magic: 0x%08X (expected 0x%08X)",
                  response.Magic, TCP_RESPONSE_MAGIC);
        LeaveCriticalSection(&g_TcpLock);
        return FALSE;
    }
    
    if (response.Status != 0) {
        LOG_ERROR("Server returned error status: 0x%X", response.Status);
        LeaveCriticalSection(&g_TcpLock);
        return FALSE;
    }
    
    if (response.DataSize != SYSTEM_INFO_SIZE) {
        LOG_ERROR("Unexpected data size: %llu (expected %d)",
                  response.DataSize, SYSTEM_INFO_SIZE);
        LeaveCriticalSection(&g_TcpLock);
        return FALSE;
    }
    
    // Receive system info
    if (!RecvAll(&g_SystemInfo, SYSTEM_INFO_SIZE)) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to receive system info data");
        return FALSE;
    }
    LeaveCriticalSection(&g_TcpLock);
    
    LogHexDump("System Info (first 256 bytes)", &g_SystemInfo, 256);
    
    // Log system info details
    LOG_INFO("=== System Info ===");
    LOG_INFO("  NtBuildNumber:    %llu (0x%llX)", g_SystemInfo.NtBuildNumber, g_SystemInfo.NtBuildNumber);
    LOG_INFO("  CR3 (DTB):        0x%llX", g_SystemInfo.CR3);
    LOG_INFO("  KernelBase:       0x%llX", g_SystemInfo.KernelBase);
    LOG_INFO("  NtBuildNumberPtr: 0x%llX", g_SystemInfo.NtBuildNumberPtr);
    LOG_INFO("  NumberOfRanges:   %d", g_SystemInfo.NumberOfRanges);
    LOG_INFO("  RandomSeed:       0x%X", g_SystemInfo.RandomSeed);
    
    // Log memory ranges
    LOG_INFO("  Memory Ranges:");
    ULONG64 totalMem = 0;
    for (ULONG i = 0; i < g_SystemInfo.NumberOfRanges && i < MAX_MEMORY_RANGES; i++) {
        LOG_INFO("    [%d] 0x%llX - 0x%llX (%.2f MB)", i,
                 g_SystemInfo.Ranges[i].Start,
                 g_SystemInfo.Ranges[i].Start + g_SystemInfo.Ranges[i].Length,
                 (double)g_SystemInfo.Ranges[i].Length / (1024.0 * 1024.0));
        totalMem += g_SystemInfo.Ranges[i].Length;
    }
    LOG_INFO("  Total Memory: %.2f GB", (double)totalMem / (1024.0 * 1024.0 * 1024.0));
    
    // Log PCR values
    LOG_DEBUG("  PCR values:");
    for (int i = 0; i < 64; i++) {
        if (g_SystemInfo.PCR[i] != 0) {
            LOG_DEBUG("    PCR[%d] = 0x%llX", i, g_SystemInfo.PCR[i]);
        }
    }
    
    g_SystemInfoValid = TRUE;
    return TRUE;
}

static BOOL KM1_SetXorConfig(BOOL enable)
{
    TCP_REQUEST_HEADER request = {0};
    XOR_CONFIG_REQUEST cfg = {0};
    XOR_CONFIG_RESPONSE resp = {0};

    if (!enable) {
        g_XorState.Enabled = FALSE;
        g_XorState.Counter = 0;
    }

    request.Magic = 0;
    request.Command = CMD_XOR_CONFIG;
    request.PhysicalAddress = 0;
    request.DataSize = sizeof(cfg);

    cfg.Flags = enable ? 1 : 0;
    cfg.Mode = g_XorMode;
    cfg.KeyLength = g_XorKeyLen;
    if (cfg.KeyLength > 0) {
        memcpy(cfg.Key, g_XorKey, cfg.KeyLength);
    }

    EnterCriticalSection(&g_TcpLock);
    if (!SendAll(&request, sizeof(request))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to send XOR config request");
        return FALSE;
    }

    if (!SendAll(&cfg, sizeof(cfg))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to send XOR config payload");
        return FALSE;
    }

    if (!RecvAll(&resp, sizeof(resp))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to receive XOR config response");
        return FALSE;
    }
    LeaveCriticalSection(&g_TcpLock);

    if (resp.Status < 0) {
        LOG_ERROR("XOR config failed: status=0x%X", resp.Status);
        g_XorState.Enabled = FALSE;
        g_XorState.Counter = 0;
        return FALSE;
    }

    g_XorState.Enabled = (resp.Flags & 1) != 0;
    g_XorState.Mode = resp.Mode;
    g_XorState.KeyLength = g_XorKeyLen;
    memcpy(g_XorState.Key, g_XorKey, sizeof(g_XorState.Key));
    g_XorState.Counter = 0;

    LOG_INFO("XOR config status: enabled=%d mode=%u", g_XorState.Enabled ? 1 : 0, g_XorState.Mode);
    return TRUE;
}

static BOOL ReadPhysicalMemoryLZ4(ULONG64 address, void* buffer, ULONG size, ULONG64* bytesRead)
{
    TCP_REQUEST_HEADER request = {0};
    READ_LZ4_RESPONSE_HEADER response = {0};
    BYTE header[20] = {0};
    BYTE dummy[4] = {0};
    BYTE* compressed = NULL;
    ULONG uncompressedSize;
    ULONG compressedSize;
    int decoded;

    *bytesRead = 0;

    if (size > MAX_READ_SIZE) {
        LOG_ERROR("Read size too large: %u (max %u)", size, MAX_READ_SIZE);
        return FALSE;
    }

    request.Magic = 0;
    request.Command = CMD_READ_PHYSICAL_LZ4;
    request.PhysicalAddress = address;
    request.DataSize = size;

    EnterCriticalSection(&g_TcpLock);
    if (!SendAll(&request, sizeof(request))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to send LZ4 read request");
        return FALSE;
    }

    if (!RecvAll(header, sizeof(header))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to receive LZ4 read response header");
        return FALSE;
    }

    if (*(LONG*)(header + 12) < 0) {
        // Error header is 24 bytes; drain remaining bytes
        RecvAll(dummy, sizeof(dummy));
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("LZ4 read failed: status=0x%X", *(LONG*)(header + 12));
        return FALSE;
    }

    memcpy(&response, header, sizeof(response));
    if (response.Status < 0) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("LZ4 read failed: status=0x%X", response.Status);
        return FALSE;
    }

    uncompressedSize = response.UncompressedSize;
    compressedSize = response.CompressedSize;
    if (compressedSize == 0 || uncompressedSize == 0 || uncompressedSize > size || compressedSize > MAX_READ_SIZE) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Invalid LZ4 sizes: compressed=%u uncompressed=%u", compressedSize, uncompressedSize);
        return FALSE;
    }

    compressed = (BYTE*)malloc(compressedSize);
    if (!compressed) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to allocate LZ4 buffer");
        return FALSE;
    }

    if (!RecvAll(compressed, compressedSize)) {
        free(compressed);
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to receive LZ4 data");
        return FALSE;
    }

    if (g_XorState.Enabled && compressedSize > 0) {
        XorBuffer(compressed, compressedSize);
    }

    decoded = LZ4_decompress_safe((const char*)compressed, (char*)buffer, (int)compressedSize, (int)uncompressedSize);
    free(compressed);
    LeaveCriticalSection(&g_TcpLock);

    if (decoded < 0) {
        LOG_ERROR("LZ4 decompression failed");
        return FALSE;
    }

    *bytesRead = (ULONG64)decoded;
    return TRUE;
}

static BOOL ReadPhysicalMemory(ULONG64 address, void* buffer, ULONG size, ULONG64* bytesRead)
{
    TCP_REQUEST_HEADER request = {0};
    READ_RESPONSE_HEADER response = {0};
    
    *bytesRead = 0;
    
    if (size > MAX_READ_SIZE) {
        LOG_ERROR("Read size too large: %u (max %u)", size, MAX_READ_SIZE);
        return FALSE;
    }
    
    g_ReadCount++;
    LOG_TRACE("[Read #%u] addr=0x%llX size=%u", g_ReadCount, address, size);
    
    if (g_UseLz4Read) {
        if (ReadPhysicalMemoryLZ4(address, buffer, size, bytesRead)) {
            return (*bytesRead == size);
        }
    }

    // Prepare request
    request.Magic = 0;
    request.Command = CMD_READ_PHYSICAL;
    request.PhysicalAddress = address;
    request.DataSize = size;

    EnterCriticalSection(&g_TcpLock);
    // Send request
    if (!SendAll(&request, sizeof(request))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to send read request");
        return FALSE;
    }
    
    // Receive response header (24 bytes)
    if (!RecvAll(&response, sizeof(response))) {
        LeaveCriticalSection(&g_TcpLock);
        LOG_ERROR("Failed to receive read response header");
        return FALSE;
    }
    
    LogHexDump("Read Response Header", &response, sizeof(response));

    // Some error paths return a generic TCP_RESPONSE_HEADER instead
    if (response.Random == TCP_RESPONSE_MAGIC) {
        TCP_RESPONSE_HEADER* tcpResp = (TCP_RESPONSE_HEADER*)&response;
        LOG_WARN("[Read #%u] Received TCP response header: Status=0x%X DataSize=%llu",
                 g_ReadCount, tcpResp->Status, tcpResp->DataSize);
        LeaveCriticalSection(&g_TcpLock);
        return FALSE;
    }

    if (response.Status < 0) {
        LOG_TRACE("[Read #%u] Failed: status=0x%X", g_ReadCount, response.Status);
        LeaveCriticalSection(&g_TcpLock);
        return FALSE;
    }
    
    ULONG64 dataSize = response.BytesRead;
    if (dataSize > size) {
        LOG_ERROR("Response bytesRead (%llu) exceeds requested size (%u)", dataSize, size);
        dataSize = size;
    }
    
    // Receive data
    if (dataSize > 0) {
        if (!RecvAll(buffer, (int)dataSize)) {
            LeaveCriticalSection(&g_TcpLock);
            LOG_ERROR("Failed to receive read data");
            return FALSE;
        }
    }
    if (g_XorState.Enabled && dataSize > 0) {
        XorBuffer(buffer, (size_t)dataSize);
    }
    LeaveCriticalSection(&g_TcpLock);
    
    *bytesRead = dataSize;
    LOG_TRACE("[Read #%u] Success: %llu bytes", g_ReadCount, dataSize);
    
    return TRUE;
}

static BOOL ScatterReadPhysicalMemory(PLC_MEM_SCATTER* mems, DWORD count, BOOL useLz4)
{
    TCP_REQUEST_HEADER request = {0};
    SCATTER_RESPONSE_HEADER response = {0};
    BYTE headerBuf[32] = {0};
    SCATTER_ENTRY* reqEntries = NULL;
    SCATTER_ENTRY* respEntries = NULL;
    BYTE* dataBuf = NULL;
    BYTE* finalData = NULL;
    BYTE* decompressed = NULL;
    DWORD entryCount = 0;
    DWORD uncompressedSize = 0;
    DWORD compressedSize = 0;
    DWORD dataSize = 0;
    size_t offset = 0;
    BOOL ok = FALSE;
    DWORD i;

    if (!mems || count == 0 || count > MAX_SCATTER_ENTRIES) {
        return FALSE;
    }

    reqEntries = (SCATTER_ENTRY*)malloc(sizeof(SCATTER_ENTRY) * count);
    if (!reqEntries) {
        return FALSE;
    }

    for (i = 0; i < count; i++) {
        PLC_MEM_SCATTER mem = mems[i];
        if (mem && mem->pb && mem->cb) {
            reqEntries[i].PhysicalAddress = mem->qwA;
            reqEntries[i].Size = mem->cb;
        } else {
            reqEntries[i].PhysicalAddress = 0;
            reqEntries[i].Size = 0;
        }
        reqEntries[i].Status = 0;
        if (mem) {
            mem->f = FALSE;
        }
    }

    request.Magic = 0;
    request.Command = useLz4 ? CMD_SCATTER_READ_LZ4 : CMD_SCATTER_READ;
    request.PhysicalAddress = 0;
    request.DataSize = count;

    EnterCriticalSection(&g_TcpLock);
    if (!SendAll(&request, sizeof(request))) {
        LOG_ERROR("Failed to send scatter request header");
        goto cleanup;
    }
    if (!SendAll(reqEntries, sizeof(SCATTER_ENTRY) * count)) {
        LOG_ERROR("Failed to send scatter entries");
        goto cleanup;
    }

    if (!RecvAll(headerBuf, 24)) {
        LOG_ERROR("Failed to receive scatter response header");
        goto cleanup;
    }

    if (*(LONG*)(headerBuf + 12) < 0) {
        LOG_ERROR("Scatter read failed: status=0x%X", *(LONG*)(headerBuf + 12));
        goto cleanup;
    }

    if (!RecvAll(headerBuf + 24, 8)) {
        LOG_ERROR("Failed to receive scatter response tail");
        goto cleanup;
    }

    memcpy(&response, headerBuf, sizeof(response));
    if (response.Status < 0) {
        LOG_ERROR("Scatter read failed: status=0x%X", response.Status);
        goto cleanup;
    }

    entryCount = response.EntryCount;
    if (entryCount == 0 || entryCount > count) {
        entryCount = count;
    }

    uncompressedSize = response.UncompressedSize ? response.UncompressedSize : response.TotalSize;
    compressedSize = response.CompressedSize;
    dataSize = compressedSize ? compressedSize : uncompressedSize;

    if (dataSize > MAX_READ_SIZE) {
        LOG_ERROR("Scatter response too large: %u", dataSize);
        goto cleanup;
    }

    respEntries = (SCATTER_ENTRY*)malloc(sizeof(SCATTER_ENTRY) * entryCount);
    if (!respEntries) {
        LOG_ERROR("Failed to allocate scatter entries buffer");
        goto cleanup;
    }

    if (!RecvAll(respEntries, sizeof(SCATTER_ENTRY) * entryCount)) {
        LOG_ERROR("Failed to receive scatter entries");
        goto cleanup;
    }

    if (dataSize > 0) {
        dataBuf = (BYTE*)malloc(dataSize);
        if (!dataBuf) {
            LOG_ERROR("Failed to allocate scatter data buffer");
            goto cleanup;
        }
        if (!RecvAll(dataBuf, (int)dataSize)) {
            LOG_ERROR("Failed to receive scatter data");
            goto cleanup;
        }
        if (g_XorState.Enabled) {
            XorBuffer(dataBuf, dataSize);
        }
    }

    finalData = dataBuf;
    if (compressedSize && uncompressedSize) {
        decompressed = (BYTE*)malloc(uncompressedSize);
        if (!decompressed) {
            LOG_ERROR("Failed to allocate scatter decompression buffer");
            goto cleanup;
        }
        {
            int decoded = LZ4_decompress_safe((const char*)dataBuf, (char*)decompressed,
                                              (int)compressedSize, (int)uncompressedSize);
            if (decoded < 0) {
                LOG_ERROR("Scatter LZ4 decompression failed");
                goto cleanup;
            }
        }
        finalData = decompressed;
        dataSize = uncompressedSize;
    }

    for (i = 0; i < entryCount; i++) {
        PLC_MEM_SCATTER mem = mems[i];
        DWORD entrySize = respEntries[i].Size;
        BOOL entryOk = (respEntries[i].Status != 0);

        if (!mem || !mem->pb || mem->cb == 0 || !entryOk || entrySize == 0) {
            if (mem) {
                mem->f = FALSE;
            }
            offset += entrySize;
            continue;
        }

        if (offset + entrySize > dataSize) {
            mem->f = FALSE;
            break;
        }

        if (entrySize > mem->cb) {
            entrySize = mem->cb;
            mem->f = FALSE;
        } else {
            mem->f = TRUE;
        }

        memcpy(mem->pb, finalData + offset, entrySize);
        offset += respEntries[i].Size;
    }

    ok = TRUE;

cleanup:
    LeaveCriticalSection(&g_TcpLock);
    if (reqEntries) free(reqEntries);
    if (respEntries) free(respEntries);
    if (dataBuf) free(dataBuf);
    if (decompressed) free(decompressed);
    return ok;
}

//=============================================================================
// Original Function Pointers (for hooking)
//=============================================================================

typedef HANDLE (WINAPI *LcCreateEx_t)(PLC_CONFIG pConfig, PLC_CONFIG_ERRORINFO pErrorInfo);
typedef VOID (WINAPI *LcClose_t)(HANDLE hLC);
typedef BOOL (WINAPI *LcRead_t)(HANDLE hLC, QWORD pa, DWORD cb, PBYTE pb);
typedef VOID (WINAPI *LcReadScatter_t)(HANDLE hLC, DWORD cMEMs, PPLC_MEM_SCATTER ppMEMs);
typedef BOOL (WINAPI *LcGetOption_t)(HANDLE hLC, QWORD fOption, PQWORD pqwValue);
typedef BOOL (WINAPI *LcSetOption_t)(HANDLE hLC, QWORD fOption, QWORD qwValue);
typedef VOID (WINAPI *LcMemFree_t)(PVOID pv);

static LcCreateEx_t     Original_LcCreateEx = NULL;
static LcClose_t        Original_LcClose = NULL;
static LcRead_t         Original_LcRead = NULL;
static LcReadScatter_t  Original_LcReadScatter = NULL;
static LcGetOption_t    Original_LcGetOption = NULL;
static LcSetOption_t    Original_LcSetOption = NULL;
static LcMemFree_t      Original_LcMemFree = NULL;

//=============================================================================
// Hooked Functions
//=============================================================================

static HANDLE WINAPI Hooked_LcCreateEx(PLC_CONFIG pConfig, PLC_CONFIG_ERRORINFO pErrorInfo)
{
    LOG_INFO("=== LcCreateEx called ===");
    
    if (pConfig) {
        LOG_DEBUG("Config version: 0x%X", pConfig->dwVersion);
        LOG_DEBUG("Device: %s", pConfig->szDevice);
        LOG_DEBUG("Remote: %s", pConfig->szRemote);
        LOG_DEBUG("paMax: 0x%llX", pConfig->paMax);
    }
    
    // Initialize connection to KM1 driver
    if (!g_Initialized) {
        LOG_INFO("Initializing KM1 connection...");
        
        if (!LoadConfig()) {
            LOG_ERROR("Failed to load configuration");
            if (pErrorInfo) {
                pErrorInfo->dwUserInputRequest = 1;
                strcpy_s(pErrorInfo->szUserText, sizeof(pErrorInfo->szUserText),
                         "KM1: Failed to load km1_config.ini");
            }
            return NULL;
        }
        
        if (!InitializeNetwork()) {
            LOG_ERROR("Failed to initialize network");
            return NULL;
        }
        
        if (!DiscoverServer()) {
            LOG_ERROR("Failed to discover KM1 server");
            return NULL;
        }
        
        if (!ConnectToServer()) {
            LOG_ERROR("Failed to connect to KM1 server");
            return NULL;
        }
        
        if (!KM1_GetSystemInfo()) {
            LOG_ERROR("Failed to get system info");
            return NULL;
        }

        if (g_XorEnable) {
            if (!KM1_SetXorConfig(TRUE)) {
                LOG_WARN("XOR config requested but not enabled");
            }
        }
        
        g_Initialized = TRUE;
        LOG_INFO("KM1 connection initialized successfully!");
    }

    if (g_KeepAliveEnabled && !g_KeepAliveThread) {
        InterlockedExchange(&g_KeepAliveStop, 0);
        g_KeepAliveThread = CreateThread(NULL, 0, KeepAliveThreadProc, NULL, 0, NULL);
    }
    
    // Return a dummy handle
    g_hLeechCore = (HANDLE)0x12345678;
    
    // Update config with info from server
    if (pConfig) {
        // Calculate max physical address from ranges
        ULONG64 maxAddr = 0;
        for (ULONG i = 0; i < g_SystemInfo.NumberOfRanges && i < MAX_MEMORY_RANGES; i++) {
            ULONG64 end = g_SystemInfo.Ranges[i].Start + g_SystemInfo.Ranges[i].Length;
            if (end > maxAddr) maxAddr = end;
        }
        pConfig->paMax = maxAddr;
        LOG_INFO("Set paMax = 0x%llX", maxAddr);
    }
    
    LOG_INFO("LcCreateEx returning handle: %p", g_hLeechCore);
    return g_hLeechCore;
}

static VOID WINAPI Hooked_LcClose(HANDLE hLC)
{
    LOG_INFO("LcClose called (handle: %p)", hLC);

    if (g_IgnoreClose) {
        LOG_INFO("LcClose ignored (keep connection open)");
        return;
    }

    if (g_KeepAliveThread) {
        InterlockedExchange(&g_KeepAliveStop, 1);
        WaitForSingleObject(g_KeepAliveThread, 2000);
        CloseHandle(g_KeepAliveThread);
        g_KeepAliveThread = NULL;
    }

    if (g_TcpSocket != INVALID_SOCKET) {
        closesocket(g_TcpSocket);
        g_TcpSocket = INVALID_SOCKET;
    }
    
    g_Initialized = FALSE;
    g_SystemInfoValid = FALSE;
    g_hLeechCore = NULL;
    g_XorState.Enabled = FALSE;
    g_XorState.Counter = 0;
    
    LOG_INFO("LcClose completed");
}

static BOOL WINAPI Hooked_LcRead(HANDLE hLC, QWORD pa, DWORD cb, PBYTE pb)
{
    ULONG64 bytesRead = 0;
    
    LOG_TRACE("LcRead: pa=0x%llX, cb=%u", pa, cb);
    
    if (!g_Initialized || g_TcpSocket == INVALID_SOCKET) {
        LOG_ERROR("LcRead: Not initialized");
        return FALSE;
    }
    
    if (!ReadPhysicalMemory(pa, pb, cb, &bytesRead)) {
        return FALSE;
    }
    
    return (bytesRead == cb);
}

static VOID WINAPI Hooked_LcReadScatter(HANDLE hLC, DWORD cMEMs, PPLC_MEM_SCATTER ppMEMs)
{
    g_ScatterCount++;
    LOG_TRACE("[Scatter #%u] entries=%u", g_ScatterCount, cMEMs);
    
    if (!g_Initialized || g_TcpSocket == INVALID_SOCKET) {
        LOG_ERROR("LcReadScatter: Not initialized");
        return;
    }

    if (!ppMEMs || cMEMs == 0) {
        return;
    }

    for (DWORD i = 0; i < cMEMs; i++) {
        if (ppMEMs[i]) {
            ppMEMs[i]->f = FALSE;
        }
    }

    BOOL canScatter = g_UseScatterCmd ? TRUE : FALSE;
    if (canScatter) {
        for (DWORD i = 0; i < cMEMs; i++) {
            PLC_MEM_SCATTER pMEM = ppMEMs[i];
            if (!pMEM) continue;
            if (pMEM->cb > MAX_SCATTER_ENTRY_SIZE) {
                canScatter = FALSE;
                break;
            }
        }
    }

    if (canScatter) {
        DWORD idx = 0;
        while (idx < cMEMs) {
            DWORD chunk = cMEMs - idx;
            if (chunk > MAX_SCATTER_ENTRIES) {
                chunk = MAX_SCATTER_ENTRIES;
            }
            if (!ScatterReadPhysicalMemory(&ppMEMs[idx], chunk, g_UseScatterLz4)) {
                for (DWORD j = 0; j < chunk; j++) {
                    PLC_MEM_SCATTER pMEM = ppMEMs[idx + j];
                    if (!pMEM || !pMEM->pb || pMEM->cb == 0) {
                        continue;
                    }
                    ULONG64 bytesRead = 0;
                    if (ReadPhysicalMemory(pMEM->qwA, pMEM->pb, pMEM->cb, &bytesRead)) {
                        if (bytesRead == pMEM->cb) {
                            pMEM->f = TRUE;
                        }
                    }
                }
            }
            idx += chunk;
        }
        return;
    }

    // Fallback: process each scatter entry individually
    for (DWORD i = 0; i < cMEMs; i++) {
        PLC_MEM_SCATTER pMEM = ppMEMs[i];
        if (!pMEM || !pMEM->pb || pMEM->cb == 0) continue;
        ULONG64 bytesRead = 0;
        if (ReadPhysicalMemory(pMEM->qwA, pMEM->pb, pMEM->cb, &bytesRead)) {
            if (bytesRead == pMEM->cb) {
                pMEM->f = TRUE;
            }
        }
    }
}

static BOOL WINAPI Hooked_LcGetOption(HANDLE hLC, QWORD fOption, PQWORD pqwValue)
{
    if (!pqwValue) return FALSE;
    
    *pqwValue = 0;
    
    // Log the option being requested
    const char* optName = "UNKNOWN";
    switch (fOption) {
        case LC_OPT_CORE_ADDR_MAX:              optName = "CORE_ADDR_MAX"; break;
        case LC_OPT_MEMORYINFO_VALID:           optName = "MEMORYINFO_VALID"; break;
        case LC_OPT_MEMORYINFO_OS_VERSION_MAJOR:optName = "OS_VERSION_MAJOR"; break;
        case LC_OPT_MEMORYINFO_OS_VERSION_MINOR:optName = "OS_VERSION_MINOR"; break;
        case LC_OPT_MEMORYINFO_OS_DTB:          optName = "OS_DTB (CR3)"; break;
        case LC_OPT_MEMORYINFO_OS_PFN:          optName = "OS_PFN (MmPfnDatabase)"; break;
        case LC_OPT_MEMORYINFO_OS_PsLoadedModuleList: optName = "PsLoadedModuleList"; break;
        case LC_OPT_MEMORYINFO_OS_PsActiveProcessHead: optName = "PsActiveProcessHead"; break;
        case LC_OPT_MEMORYINFO_OS_KERNELBASE:   optName = "OS_KERNELBASE"; break;
        case LC_OPT_MEMORYINFO_OS_KdDebuggerDataBlock: optName = "KdDebuggerDataBlock"; break;
        default: break;
    }
    
    LOG_DEBUG("LcGetOption: 0x%llX (%s)", fOption, optName);
    
    if (!g_SystemInfoValid) {
        LOG_WARN("LcGetOption: System info not valid");
        return FALSE;
    }
    
    switch (fOption) {
        case LC_OPT_CORE_ADDR_MAX:
        {
            // Calculate max address
            ULONG64 maxAddr = 0;
            for (ULONG i = 0; i < g_SystemInfo.NumberOfRanges && i < MAX_MEMORY_RANGES; i++) {
                ULONG64 end = g_SystemInfo.Ranges[i].Start + g_SystemInfo.Ranges[i].Length;
                if (end > maxAddr) maxAddr = end;
            }
            *pqwValue = maxAddr;
            LOG_DEBUG("  -> 0x%llX", *pqwValue);
            return TRUE;
        }
        
        case LC_OPT_MEMORYINFO_VALID:
            *pqwValue = 1;
            LOG_DEBUG("  -> %llu", *pqwValue);
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_VERSION_MAJOR:
            // Windows 10 = 10
            *pqwValue = 10;
            LOG_DEBUG("  -> %llu", *pqwValue);
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_VERSION_MINOR:
            *pqwValue = 0;
            LOG_DEBUG("  -> %llu", *pqwValue);
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_DTB:
            // CR3 / DirectoryTableBase
            *pqwValue = g_SystemInfo.CR3;
            LOG_DEBUG("  -> 0x%llX", *pqwValue);
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_KERNELBASE:
            *pqwValue = g_SystemInfo.KernelBase;
            LOG_DEBUG("  -> 0x%llX", *pqwValue);
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_PFN:
            // MmPfnDatabase - not provided by original driver
            // Return 0 to let LeechCore scan for it
            *pqwValue = 0;
            LOG_DEBUG("  -> 0 (not provided, will scan)");
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_PsLoadedModuleList:
            // Not provided by original driver
            *pqwValue = 0;
            LOG_DEBUG("  -> 0 (not provided, will scan)");
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_PsActiveProcessHead:
            // Not provided by original driver
            *pqwValue = 0;
            LOG_DEBUG("  -> 0 (not provided, will scan)");
            return TRUE;
            
        case LC_OPT_MEMORYINFO_OS_KdDebuggerDataBlock:
            // Not provided by original driver
            *pqwValue = 0;
            LOG_DEBUG("  -> 0 (not provided, will scan)");
            return TRUE;
            
        default:
            // Log unknown options
            LOG_DEBUG("  -> 0 (unknown option)");
            return FALSE;
    }
}

static BOOL WINAPI Hooked_LcSetOption(HANDLE hLC, QWORD fOption, QWORD qwValue)
{
    LOG_DEBUG("LcSetOption: option=0x%llX, value=0x%llX", fOption, qwValue);
    return TRUE;
}

static VOID WINAPI Hooked_LcMemFree(PVOID pv)
{
    if (pv) {
        free(pv);
    }
}

//=============================================================================
// Hook Installation
//=============================================================================

static BOOL InstallHooks(void)
{
    HMODULE hLeechCore;
    MH_STATUS status;
    
    LOG_INFO("Installing hooks...");
    
    // Initialize MinHook
    status = MH_Initialize();
    if (status != MH_OK && status != MH_ERROR_ALREADY_INITIALIZED) {
        LOG_ERROR("MH_Initialize failed: %d", status);
        return FALSE;
    }
    
    // Load LeechCore
    hLeechCore = LoadLibraryA("leechcore.dll");
    if (!hLeechCore) {
        LOG_ERROR("Failed to load leechcore.dll: %d", GetLastError());
        return FALSE;
    }
    
    LOG_INFO("leechcore.dll loaded at: %p", hLeechCore);
    
    // Get function addresses
    PVOID pLcCreateEx = GetProcAddress(hLeechCore, "LcCreateEx");
    PVOID pLcClose = GetProcAddress(hLeechCore, "LcClose");
    PVOID pLcRead = GetProcAddress(hLeechCore, "LcRead");
    PVOID pLcReadScatter = GetProcAddress(hLeechCore, "LcReadScatter");
    PVOID pLcGetOption = GetProcAddress(hLeechCore, "LcGetOption");
    PVOID pLcSetOption = GetProcAddress(hLeechCore, "LcSetOption");
    PVOID pLcMemFree = GetProcAddress(hLeechCore, "LcMemFree");
    
    LOG_DEBUG("LcCreateEx:     %p", pLcCreateEx);
    LOG_DEBUG("LcClose:        %p", pLcClose);
    LOG_DEBUG("LcRead:         %p", pLcRead);
    LOG_DEBUG("LcReadScatter:  %p", pLcReadScatter);
    LOG_DEBUG("LcGetOption:    %p", pLcGetOption);
    LOG_DEBUG("LcSetOption:    %p", pLcSetOption);
    LOG_DEBUG("LcMemFree:      %p", pLcMemFree);
    
    // Create hooks
    #define CREATE_HOOK(name) \
        if (p##name) { \
            status = MH_CreateHook(p##name, Hooked_##name, (LPVOID*)&Original_##name); \
            if (status != MH_OK) { \
                LOG_ERROR("Failed to hook " #name ": %d", status); \
            } else { \
                LOG_INFO("Hooked " #name); \
            } \
        }
    
    CREATE_HOOK(LcCreateEx);
    CREATE_HOOK(LcClose);
    CREATE_HOOK(LcRead);
    CREATE_HOOK(LcReadScatter);
    CREATE_HOOK(LcGetOption);
    CREATE_HOOK(LcSetOption);
    CREATE_HOOK(LcMemFree);
    
    #undef CREATE_HOOK
    
    // Enable all hooks
    status = MH_EnableHook(MH_ALL_HOOKS);
    if (status != MH_OK) {
        LOG_ERROR("MH_EnableHook failed: %d", status);
        return FALSE;
    }
    
    LOG_INFO("All hooks enabled successfully!");
    return TRUE;
}

static void RemoveHooks(void)
{
    LOG_INFO("Removing hooks...");
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    LOG_INFO("Hooks removed");
}

//=============================================================================
// DLL Entry Point
//=============================================================================

BOOL APIENTRY DllMain(HMODULE hModule, DWORD dwReason, LPVOID lpReserved)
{
    switch (dwReason) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hModule);
            InitializeCriticalSection(&g_Lock);
            InitializeCriticalSection(&g_TcpLock);
            LogInit();
            LOG_INFO("========================================");
            LOG_INFO("KM1 WinUSB Proxy DLL Loaded (NEW)");
            LOG_INFO("========================================");
            
            if (!InstallHooks()) {
                LOG_ERROR("Failed to install hooks");
                return FALSE;
            }
            break;
            
        case DLL_PROCESS_DETACH:
            LOG_INFO("DLL unloading...");
            if (g_KeepAliveThread) {
                InterlockedExchange(&g_KeepAliveStop, 1);
                WaitForSingleObject(g_KeepAliveThread, 2000);
                CloseHandle(g_KeepAliveThread);
                g_KeepAliveThread = NULL;
            }
            RemoveHooks();
            
            if (g_TcpSocket != INVALID_SOCKET) {
                closesocket(g_TcpSocket);
                g_TcpSocket = INVALID_SOCKET;
            }
            
            WSACleanup();
            
            if (g_LogFile) {
                LOG_INFO("Goodbye!");
                fclose(g_LogFile);
                g_LogFile = NULL;
            }
            
            DeleteCriticalSection(&g_Lock);
            DeleteCriticalSection(&g_TcpLock);
            break;
    }
    
    return TRUE;
}

//=============================================================================
// WinUSB Exports (Stubs for LoadLibrary compatibility)
// All functions must be exported to satisfy vmm.dll dependencies
//=============================================================================

__declspec(dllexport) BOOL WINAPI WinUsb_AbortPipe(void* iface, UCHAR id) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_AbortPipeAsync(void* iface, UCHAR id, void* overlapped) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_ControlTransfer(void* iface, void* setup, PUCHAR buf, ULONG len, PULONG transferred, void* overlapped) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_FlushPipe(void* iface, UCHAR id) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_Free(void* iface) { return TRUE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetAdjustedFrameNumber(void* frame, LARGE_INTEGER ts) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetAssociatedInterface(void* iface, UCHAR idx, void** assoc) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetCurrentAlternateSetting(void* iface, PUCHAR setting) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetCurrentFrameNumber(void* iface, PULONG frame, LARGE_INTEGER* ts) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetDescriptor(void* iface, UCHAR type, UCHAR idx, USHORT lang, PUCHAR buf, ULONG len, PULONG transferred) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetOverlappedResult(void* iface, void* overlapped, PULONG transferred, BOOL wait) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetPipePolicy(void* iface, UCHAR id, ULONG type, PULONG len, void* val) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_GetPowerPolicy(void* iface, ULONG type, PULONG len, void* val) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_Initialize(void* handle, void** iface) { return FALSE; }
__declspec(dllexport) void* WINAPI WinUsb_ParseConfigurationDescriptor(void* config, void* start, LONG type, UCHAR idx) { return NULL; }
__declspec(dllexport) void* WINAPI WinUsb_ParseDescriptors(void* desc, ULONG total, void* start, LONG type) { return NULL; }
__declspec(dllexport) BOOL WINAPI WinUsb_QueryDeviceInformation(void* iface, ULONG type, PULONG len, void* buf) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_QueryInterfaceSettings(void* iface, UCHAR alt, void* settings) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_QueryPipe(void* iface, UCHAR alt, UCHAR idx, void* info) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_ReadPipe(void* iface, UCHAR id, PUCHAR buf, ULONG len, PULONG transferred, void* overlapped) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_ResetPipe(void* iface, UCHAR id) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_SetCurrentAlternateSetting(void* iface, UCHAR setting) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_SetPipePolicy(void* iface, UCHAR id, ULONG type, ULONG len, void* val) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_SetPowerPolicy(void* iface, ULONG type, ULONG len, void* val) { return FALSE; }
__declspec(dllexport) BOOL WINAPI WinUsb_WritePipe(void* iface, UCHAR id, PUCHAR buf, ULONG len, PULONG transferred, void* overlapped) { return FALSE; }
