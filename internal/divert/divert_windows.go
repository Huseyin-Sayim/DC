// Package divert is a minimal binding to the WinDivert 2.x user mode DLL.
package divert

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DLLPath is the WinDivert.dll to load; empty means next to the executable.
var DLLPath string

const (
	layerNetwork = 0
	shutdownRecv = 1
	shutdownBoth = 3

	// MaxPacketSize is a buffer size large enough for any packet.
	MaxPacketSize = 0xFFFF
)

var (
	loadOnce                                              sync.Once
	loadErr                                               error
	procOpen, procRecv, procSend, procShutdown, procClose *windows.LazyProc
)

func load() error {
	loadOnce.Do(func() {
		path := DLLPath
		if path == "" {
			exe, err := os.Executable()
			if err != nil {
				loadErr = err
				return
			}
			path = filepath.Join(filepath.Dir(exe), "WinDivert.dll")
		}
		dll := windows.NewLazyDLL(path)
		if loadErr = dll.Load(); loadErr != nil {
			return
		}
		procOpen = dll.NewProc("WinDivertOpen")
		procRecv = dll.NewProc("WinDivertRecv")
		procSend = dll.NewProc("WinDivertSend")
		procShutdown = dll.NewProc("WinDivertShutdown")
		procClose = dll.NewProc("WinDivertClose")
	})
	return loadErr
}

// Address mirrors WINDIVERT_ADDRESS (80 bytes). Flags bitfield is the
// little-endian uint32 at offset 8; the network layer union starts at 16.
type Address [80]byte

func (a *Address) flags() uint32     { return binary.LittleEndian.Uint32(a[8:]) }
func (a *Address) setFlags(f uint32) { binary.LittleEndian.PutUint32(a[8:], f) }
func (a *Address) Outbound() bool    { return a.flags()&(1<<17) != 0 }
func (a *Address) IfIdx() uint32     { return binary.LittleEndian.Uint32(a[16:]) }
func (a *Address) SetOutbound(out bool) {
	if out {
		a.setFlags(a.flags() | 1<<17)
	} else {
		a.setFlags(a.flags() &^ (1 << 17))
	}
}

// SetValidChecksums marks IP/TCP/UDP checksums as already computed so the
// driver sends the packet exactly as given (needed for deliberate bad sums).
func (a *Address) SetValidChecksums() { a.setFlags(a.flags() | 1<<21 | 1<<22 | 1<<23) }

type Handle struct {
	h windows.Handle
}

// Open opens a network layer handle with the given WinDivert filter.
func Open(filter string, priority int16) (*Handle, error) {
	if err := load(); err != nil {
		return nil, err
	}
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	r, _, e := procOpen.Call(uintptr(unsafe.Pointer(f)), layerNetwork, uintptr(priority), 0)
	if windows.Handle(r) == windows.InvalidHandle {
		return nil, e
	}
	return &Handle{h: windows.Handle(r)}, nil
}

// Recv blocks until a packet matching the filter arrives.
func (h *Handle) Recv(buf []byte) (int, Address, error) {
	var n uint32
	var addr Address
	r, _, e := procRecv.Call(uintptr(h.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&addr)))
	if r == 0 {
		return 0, addr, e
	}
	return int(n), addr, nil
}

// Send injects pkt.
func (h *Handle) Send(pkt []byte, addr Address) error {
	if len(pkt) == 0 {
		return nil
	}
	r, _, e := procSend.Call(uintptr(h.h), uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), 0,
		uintptr(unsafe.Pointer(&addr)))
	if r == 0 {
		return e
	}
	return nil
}

// ShutdownRecv unblocks Recv while Send keeps working.
func (h *Handle) ShutdownRecv() error {
	r, _, e := procShutdown.Call(uintptr(h.h), shutdownRecv)
	if r == 0 {
		return e
	}
	return nil
}

// Close shuts the handle down (unblocking Recv) and closes it. Closing
// removes the filter, so traffic flows normally again.
func (h *Handle) Close() error {
	procShutdown.Call(uintptr(h.h), shutdownBoth)
	r, _, e := procClose.Call(uintptr(h.h))
	if r == 0 {
		return e
	}
	return nil
}
