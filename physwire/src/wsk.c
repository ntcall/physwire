#include "main.h"

static WSK_CLIENT_DISPATCH s_WskDispatch = { MAKE_WSK_VERSION(1,0), 0, NULL };
WSK_REGISTRATION           s_WskReg;
static WSK_PROVIDER_NPI    s_WskProvNpi;
static BOOLEAN             s_WskRegistered;

static NTSTATUS NTAPI IrpComplete(
    PDEVICE_OBJECT dev, PIRP irp, PKEVENT event)
{
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    ObfDispatch();
    if (event) KeSetEvent(event, 0, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

PIRP AllocIrp(ULONG64 event)
{
    PIRP               irp;
    PIO_STACK_LOCATION sl;

    ObfDispatch();
    irp = IoAllocateIrp(1, FALSE);
    if (!irp) return NULL;

    sl = IoGetNextIrpStackLocation(irp);
    sl->CompletionRoutine = (PIO_COMPLETION_ROUTINE)IrpComplete;
    sl->Context           = (PVOID)(ULONG_PTR)event;
    sl->Control           =
        SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
    return irp;
}

void FreeIrp(PIRP irp)
{
    ObfDispatch();
    if (irp) IoFreeIrp(irp);
}

static NTSTATUS WskWaitIrp(KEVENT* ev, PIRP irp, ULONG timeoutMs)
{
    LARGE_INTEGER timeout;
    NTSTATUS      st;

    if (timeoutMs == 0) {
        KeWaitForSingleObject(ev, Executive, KernelMode, FALSE, NULL);
    } else {
        timeout.QuadPart = -(LONGLONG)timeoutMs * 10000LL;
        st = KeWaitForSingleObject(ev, Executive, KernelMode, FALSE, &timeout);
        if (st == STATUS_TIMEOUT) {
            IoCancelIrp(irp);
            KeWaitForSingleObject(ev, Executive, KernelMode, FALSE, NULL);
            return STATUS_TIMEOUT;
        }
    }
    return irp->IoStatus.Status;
}

NTSTATUS WskRegisterAndCapture(WSK_PROVIDER_NPI* provNpi)
{
    WSK_CLIENT_NPI clientNpi;
    NTSTATUS       st;

    ObfDispatch();
    if (!provNpi) return STATUS_INVALID_PARAMETER;

    if (!s_WskRegistered) {
        RtlZeroMemory(&s_WskReg, sizeof(s_WskReg));
        clientNpi.ClientContext = NULL;
        clientNpi.Dispatch      = &s_WskDispatch;
        st = WskRegister(&clientNpi, &s_WskReg);
        if (st < 0) return st;
        s_WskRegistered = TRUE;
    }

    st = WskCaptureProviderNPI(&s_WskReg, 10000, provNpi);
    if (st < 0) { WskDeregister(&s_WskReg); s_WskRegistered = FALSE; }
    return st;
}

void WskRelease(void)
{
    ObfDispatch();
    if (s_WskRegistered) {
        WskReleaseProviderNPI(&s_WskReg);
        WskDeregister(&s_WskReg);
        s_WskRegistered = FALSE;
    }
}

NTSTATUS WskReceiveMdl(PWSK_SOCKET socket, PVOID buf,
                        ULONG len, ULONG64* bytesRead)
{
    PMDL      mdl;
    KEVENT    event;
    PIRP      irp;
    NTSTATUS  st;
    WSK_BUF   wbuf;

    ObfDispatch();
    if (!socket || !buf || !len || !bytesRead) return STATUS_INVALID_PARAMETER;
    *bytesRead = 0;

    mdl = IoAllocateMdl(buf, len, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    MmBuildMdlForNonPagedPool(mdl);

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) { IoFreeMdl(mdl); return STATUS_INSUFFICIENT_RESOURCES; }

    wbuf.Mdl    = mdl;
    wbuf.Offset = 0;
    wbuf.Length = len;

    st = ((PWSK_PROVIDER_CONNECTION_DISPATCH)socket->Dispatch)->WskReceive(
             socket, &wbuf, 0, irp);
    if (st == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        st = irp->IoStatus.Status;
    }
    if (st >= 0) *bytesRead = irp->IoStatus.Information;
    IoFreeMdl(mdl);
    FreeIrp(irp);
    return st;
}

NTSTATUS WskReceiveAll(PWSK_SOCKET socket, PVOID buf, ULONG len)
{
    ULONG64  got = 0;
    ULONG64  total = 0;
    NTSTATUS st;
    UCHAR   *p = (UCHAR*)buf;

    while (total < (ULONG64)len) {
        got = 0;
        st  = WskReceiveMdl(socket, p + total, (ULONG)(len - total), &got);
        if (st < 0 || got == 0) return STATUS_CONNECTION_RESET;
        total += got;
    }
    return STATUS_SUCCESS;
}

NTSTATUS WskSendMdl(PWSK_SOCKET socket, PVOID buf,
                     ULONG len, ULONG64* bytesSent)
{
    PMDL     mdl;
    KEVENT   event;
    PIRP     irp;
    NTSTATUS st;
    WSK_BUF  wbuf;

    ObfDispatch();
    if (!socket || !buf || !len || !bytesSent) return STATUS_INVALID_PARAMETER;
    *bytesSent = 0;

    mdl = IoAllocateMdl(buf, len, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    MmBuildMdlForNonPagedPool(mdl);

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) { IoFreeMdl(mdl); return STATUS_INSUFFICIENT_RESOURCES; }

    wbuf.Mdl    = mdl;
    wbuf.Offset = 0;
    wbuf.Length = len;

    st = ((PWSK_PROVIDER_CONNECTION_DISPATCH)socket->Dispatch)->WskSend(
             socket, &wbuf, 0, irp);
    if (st == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        st = irp->IoStatus.Status;
    }
    if (st >= 0) *bytesSent = irp->IoStatus.Information;
    IoFreeMdl(mdl);
    FreeIrp(irp);
    return st;
}

NTSTATUS WskAccept(PWSK_SOCKET listenSocket, PWSK_SOCKET* outSocket,
                    PSOCKADDR localAddr, PSOCKADDR remoteAddr)
{
    KEVENT   event;
    PIRP     irp;
    NTSTATUS st;

    ObfDispatch();
    if (!listenSocket || !outSocket) return STATUS_INVALID_PARAMETER;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    ObfDispatch();
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;

    st = ((PWSK_PROVIDER_LISTEN_DISPATCH)listenSocket->Dispatch)->WskAccept(
             listenSocket, 0, NULL, NULL, localAddr, remoteAddr, irp);
    if (st == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        st = irp->IoStatus.Status;
    }
    ObfDispatch();
    if (st >= 0) *outSocket = (PWSK_SOCKET)(ULONG_PTR)irp->IoStatus.Information;
    FreeIrp(irp);
    return st;
}

NTSTATUS WskSetSockOpt(PWSK_SOCKET socket, USHORT level,
                        ULONG optName, PVOID val, ULONG valLen)
{
    KEVENT   event;
    PIRP     irp;
    NTSTATUS st;

    ObfDispatch();
    if (!socket || !val) return STATUS_INVALID_PARAMETER;
    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    ObfDispatch();
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;

    st = ((PWSK_PROVIDER_CONNECTION_DISPATCH)socket->Dispatch)->WskControlSocket(
             socket, WskSetOption, optName, level, valLen, val, 0, NULL, NULL, irp);
    if (st == STATUS_PENDING)
        st = WskWaitIrp(&event, irp, 10000);
    ObfDispatch();
    FreeIrp(irp);
    return st;
}

NTSTATUS WskClose(ULONG64 rawSocket)
{
    PWSK_SOCKET sock = (PWSK_SOCKET)(ULONG_PTR)rawSocket;
    KEVENT      event;
    PIRP        irp;
    NTSTATUS    st;

    ObfDispatch();
    if (!sock) return STATUS_INVALID_PARAMETER;
    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    ObfDispatch();
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;

    st = ((PWSK_PROVIDER_BASIC_DISPATCH)sock->Dispatch)->WskCloseSocket(sock, irp);
    if (st == STATUS_PENDING)
        st = WskWaitIrp(&event, irp, 10000);
    ObfDispatch();
    FreeIrp(irp);
    return st;
}

NTSTATUS WskCreateListenSocket(USHORT port, WSK_PROVIDER_NPI* prov,
                                PWSK_SOCKET* out)
{
    KEVENT      event;
    PIRP        irp;
    NTSTATUS    st;
    PWSK_SOCKET sock;
    SOCKADDR_IN addr;

    ObfDispatch();
    if (!prov || !out) return STATUS_INVALID_PARAMETER;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;

    ObfDispatch();
    st = prov->Dispatch->WskSocket(prov->Client, AF_INET, SOCK_STREAM,
             IPPROTO_TCP, WSK_FLAG_LISTEN_SOCKET, NULL, NULL, NULL, NULL, NULL, irp);
    if (st == STATUS_PENDING)
        st = WskWaitIrp(&event, irp, 10000);
    if (st < 0) { FreeIrp(irp); return st; }
    sock = (PWSK_SOCKET)(ULONG_PTR)irp->IoStatus.Information;
    FreeIrp(irp);

    RtlZeroMemory(&addr, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = RtlUshortByteSwap(port);
    addr.sin_addr.s_addr = 0;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) { WskClose((ULONG64)(ULONG_PTR)sock); return STATUS_INSUFFICIENT_RESOURCES; }

    st = ((PWSK_PROVIDER_LISTEN_DISPATCH)sock->Dispatch)->WskBind(
             sock, (PSOCKADDR)&addr, 0, irp);
    if (st == STATUS_PENDING)
        st = WskWaitIrp(&event, irp, 10000);
    FreeIrp(irp);
    if (st < 0) { WskClose((ULONG64)(ULONG_PTR)sock); return st; }

    *out = sock;
    ObfDispatch();
    return STATUS_SUCCESS;
}

NTSTATUS WskCreateDatagramSocket(USHORT port, WSK_PROVIDER_NPI* prov,
                                  PWSK_SOCKET* out)
{
    KEVENT      event;
    PIRP        irp;
    NTSTATUS    st;
    PWSK_SOCKET sock;
    SOCKADDR_IN addr;

    typedef NTSTATUS (WSKAPI *PFN_BIND)(PWSK_SOCKET, PSOCKADDR, ULONG, PIRP);

    ObfDispatch();
    if (!prov || !out) return STATUS_INVALID_PARAMETER;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;

    ObfDispatch();
    st = prov->Dispatch->WskSocket(prov->Client, AF_INET, SOCK_DGRAM,
             IPPROTO_UDP, WSK_FLAG_DATAGRAM_SOCKET,
             NULL, NULL, NULL, NULL, NULL, irp);
    if (st == STATUS_PENDING)
        st = WskWaitIrp(&event, irp, 10000);
    if (st < 0) { FreeIrp(irp); return st; }
    sock = (PWSK_SOCKET)(ULONG_PTR)irp->IoStatus.Information;
    FreeIrp(irp);

    RtlZeroMemory(&addr, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = RtlUshortByteSwap(port);
    addr.sin_addr.s_addr = 0;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) { WskClose((ULONG64)(ULONG_PTR)sock); return STATUS_INSUFFICIENT_RESOURCES; }

    {
        PFN_BIND wskBind = *(PFN_BIND*)((UCHAR*)sock->Dispatch + 16);
        st = wskBind(sock, (PSOCKADDR)&addr, 0, irp);
    }
    if (st == STATUS_PENDING)
        st = WskWaitIrp(&event, irp, 10000);
    FreeIrp(irp);
    if (st < 0) { WskClose((ULONG64)(ULONG_PTR)sock); return st; }

    *out = sock;
    ObfDispatch();
    return STATUS_SUCCESS;
}

typedef NTSTATUS (WSKAPI *PFN_WSK_RECEIVE_FROM_RAW)(
    PWSK_SOCKET Socket,
    PWSK_BUF    Buffer,
    ULONG       Flags,
    PSOCKADDR   RemoteAddress,
    PULONG      ControlLength,
    PVOID       ControlInfo,
    PULONG      ControlFlags,
    PIRP        Irp);

NTSTATUS WskUdpReceiveFrom(PWSK_SOCKET sock, PVOID buf, ULONG len,
                            SOCKADDR_IN* remoteAddrOut, ULONG64* bytesRecv)
{
    PMDL      mdl;
    KEVENT    event;
    PIRP      irp;
    NTSTATUS  st;
    WSK_BUF   wbuf;
    ULONG     ctrlFlags = 0;
    PFN_WSK_RECEIVE_FROM_RAW wskRecvFrom;

    ObfDispatch();
    if (!sock || !buf || !len || !bytesRecv) return STATUS_INVALID_PARAMETER;
    *bytesRecv = 0;

    mdl = IoAllocateMdl(buf, len, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    MmBuildMdlForNonPagedPool(mdl);

    wbuf.Mdl    = mdl;
    wbuf.Offset = 0;
    wbuf.Length = len;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) { IoFreeMdl(mdl); return STATUS_INSUFFICIENT_RESOURCES; }

    wskRecvFrom = *(PFN_WSK_RECEIVE_FROM_RAW*)((UCHAR*)sock->Dispatch + 32);
    st = wskRecvFrom(sock, &wbuf, 0,
                     (PSOCKADDR)remoteAddrOut, NULL, NULL, &ctrlFlags, irp);
    if (st == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        st = irp->IoStatus.Status;
    }
    if (st >= 0) *bytesRecv = irp->IoStatus.Information;
    IoFreeMdl(mdl);
    FreeIrp(irp);
    return st;
}

typedef NTSTATUS (WSKAPI *PFN_WSK_SEND_TO_RAW)(
    PWSK_SOCKET Socket,
    PWSK_BUF    Buffer,
    ULONG       Flags,
    PSOCKADDR   RemoteAddress,
    ULONG       ControlInfoLength,
    PVOID       ControlInfo,
    PIRP        Irp);

NTSTATUS WskUdpSendTo(PWSK_SOCKET sock, PVOID buf, ULONG len,
                       SOCKADDR_IN* remoteAddr, ULONG64* bytesSent)
{
    PMDL      mdl;
    KEVENT    event;
    PIRP      irp;
    NTSTATUS  st;
    WSK_BUF   wbuf;
    PFN_WSK_SEND_TO_RAW wskSendTo;

    ObfDispatch();
    if (!sock || !buf || !len || !bytesSent) return STATUS_INVALID_PARAMETER;
    *bytesSent = 0;

    mdl = IoAllocateMdl(buf, len, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    MmBuildMdlForNonPagedPool(mdl);

    wbuf.Mdl    = mdl;
    wbuf.Offset = 0;
    wbuf.Length = len;

    KeInitializeEvent(&event, SynchronizationEvent, FALSE);
    irp = AllocIrp((ULONG64)(ULONG_PTR)&event);
    if (!irp) { IoFreeMdl(mdl); return STATUS_INSUFFICIENT_RESOURCES; }

    wskSendTo = *(PFN_WSK_SEND_TO_RAW*)((UCHAR*)sock->Dispatch + 24);
    st = wskSendTo(sock, &wbuf, 0, (PSOCKADDR)remoteAddr, 0, NULL, irp);
    if (st == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        st = irp->IoStatus.Status;
    }
    if (st >= 0) *bytesSent = irp->IoStatus.Information;
    IoFreeMdl(mdl);
    FreeIrp(irp);
    return st;
}


