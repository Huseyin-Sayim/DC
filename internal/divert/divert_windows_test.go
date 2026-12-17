package divert

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func isAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func TestAddressFlags(t *testing.T) {
	var a Address
	a.SetOutbound(true)
	if !a.Outbound() || a[10]&0x02 == 0 {
		t.Fatalf("outbound bit wrong: %x", a[8:12])
	}
	a.SetOutbound(false)
	if a.Outbound() {
		t.Fatal("outbound not cleared")
	}
	a.SetValidChecksums()
	if a[10]&0xE0 != 0xE0 {
		t.Fatalf("checksum bits wrong: %x", a[8:12])
	}
}

func TestOpenClose(t *testing.T) {
	if !isAdmin() {
		t.Skip("requires administrator")
	}
	DLLPath, _ = filepath.Abs("../../third_party/windivert/WinDivert.dll")
	h, err := Open("false", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
}
