# physwire "RDMA"

A two-component system for remote physical memory access over a local network.  
Allows tools like **MemProcFS / PCILeech** to read physical memory from a remote machine as if a real DMA card were present.  
Compatible with any conventional kernel mapper.

---

## Components

### `physwire/` — Kernel Driver (Server Side)

A Windows kernel driver (`physwire.sys`) that runs on the **target machine** (the one whose memory you want to read).

- Listens on **UDP port 9009** for discovery requests
- Negotiates a dynamic **TCP port (10000–20000)** for the data channel
- Handles commands: `GetSysInfo`, `ReadPhys`, `ReadLZ4`, `ScatterRead`, `ScatterReadLZ4`, `XorConfig`
- Uses WSK (Winsock Kernel) for in-kernel networking
- Supports LZ4 compression and XOR cipher for data transfers

### `winusb/` — WinUSB Proxy DLL (Client Side)

A fake `winusb.dll` that runs on the **attacker / analyst machine** alongside MemProcFS.

- Exports all WinUSB stubs to satisfy `vmm.dll` import requirements
- Hooks **LeechCore** functions (`LcCreateEx`, `LcRead`, `LcReadScatter`, etc.) using MinHook
- Redirects all memory read calls to the `physwire` driver over the network
- Implements the full discovery + data protocol transparently
- Reads its configuration from `physwire.ini` (placed in the same directory)

### `physwire.ini` — Configuration File

Read by the WinUSB proxy DLL at startup.

---

## How It Works

```
[Analyst Machine]                        [Target Machine]
  MemProcFS / PCILeech                     physwire.sys (kernel driver)
       |                                          |
  leechcore.dll  <-- hooked by winusb.dll         |
       |                UDP 9009 (discover)        |
  winusb.dll  ---------------------------------->  |
       |                TCP dynamic port           |
       |  <----- physical memory data ----------  |
```

1. MemProcFS loads `leechcore.dll`, which loads `winusb.dll`
2. `winusb.dll` hooks LeechCore and intercepts all memory requests
3. On first call, it sends a UDP broadcast to discover the `physwire` driver
4. A TCP session is established for reading physical memory
5. MemProcFS operates normally, unaware that reads are going over the network

---

## Setup

### Target Machine (Server)

1. Build `physwire/` with Visual Studio (kernel driver project)
2. Install and start the driver:
   ```
   sc create physwire type= kernel binPath= C:\path\physwire.sys
   sc start physwire
   ```
3. Ensure UDP 9009 and TCP 10000–20000 are accessible on the network

### Analyst Machine (Client)

1. Build `winusb/` with Visual Studio (DLL project)
2. Place the compiled `winusb.dll` in the **same folder as `vmm.dll` / MemProcFS**
3. Place `physwire.ini` in the same folder and set `target_ip` to the target machine's IP
4. Launch MemProcFS normally — it will connect automatically

---

## physwire.ini Reference

```ini
# IP address of the machine running physwire.sys
target_ip=192.168.1.100

# Keep TCP connection alive between MemProcFS sessions
ignore_close=1
keepalive=1
keepalive_interval_ms=500

# Use LZ4 compression for reads (faster)
use_lz4_read=1

# Use scatter read commands (more efficient batch reads)
use_scatter_cmd=1
use_scatter_lz4=1

# XOR cipher (optional, must match driver config)
xor_enable=0
xor_mode=1
xor_key=
```

---

## Requirements

- **Driver**: Windows 10 x64, WDK, Visual Studio
- **DLL**: Visual Studio, MinHook (`libMinHook.x64.lib` included), LZ4 (`lz4.c/h` included)
- **Runtime**: MemProcFS / PCILeech on the analyst side

---

## Protocol Summary

| Step | Transport | Port | Description |
|------|-----------|------|-------------|
| Discovery | UDP | 9009 | Magic `0x67377B05`, returns TCP port |
| Data | TCP | dynamic | Commands 0–6 for reads and config |

| Command | ID | Description |
|---------|----|-------------|
| GetSysInfo | 0 | Returns CR3, kernel base, memory ranges |
| ReadPhys | 1 | Raw physical memory read |
| ReadLZ4 | 3 | LZ4-compressed read |
| ScatterRead | 4 | Batch scatter read |
| ScatterReadLZ4 | 5 | Batch scatter read with LZ4 |
| XorConfig | 6 | Set XOR cipher key/mode |

---

## Expected Result

Once the driver is loaded on the target machine, `physwire.ini` is configured with the correct IP, and `winusb.dll` + `physwire.ini` are placed alongside `leechcore.dll` and the other DLLs, the DMA speed test should produce results similar to the following:

![DMA Speed Test](image.png)

---

*Credits: original author unknown.*
