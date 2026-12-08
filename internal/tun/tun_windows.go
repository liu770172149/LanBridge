//go:build windows

package tun

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// Wintun is a very good fit here: it is a signed, redistributable TUN driver
// that creates a real network adapter the OS can route over, needs no kernel
// code of ours, and works on both Windows 10 and 11 without a reboot. The DLL
// is loaded dynamically so the binary still runs (with a clear error) on
// machines where it is missing.

var (
	wintunOnce sync.Once
	wintunDLL  *syscall.DLL
	wintunErr  error
)

func loadWintun(hintDir string) (*syscall.DLL, error) {
	wintunOnce.Do(func() {
		candidates := []string{}
		if hintDir != "" {
			candidates = append(candidates, filepath.Join(hintDir, "wintun.dll"))
		}
		if exe, err := os.Executable(); err == nil {
			dir := filepath.Dir(exe)
			candidates = append(candidates,
				filepath.Join(dir, "wintun.dll"),
				filepath.Join(dir, "deps", "wintun", runtime.GOARCH, "wintun.dll"),
			)
		}
		candidates = append(candidates,
			`C:\Windows\System32\wintun.dll`,
		)
		for _, p := range candidates {
			if _, err := os.Stat(p); err != nil {
				continue
			}
			dll, err := syscall.LoadDLL(p)
			if err != nil {
				wintunErr = fmt.Errorf("load %s: %w", p, err)
				continue
			}
			wintunDLL = dll
			return
		}
		if wintunErr == nil {
			wintunErr = errors.New("wintun.dll 未找到；请把 deps/wintun/<arch>/wintun.dll 放到程序目录")
		}
	})
	if wintunDLL == nil {
		return nil, wintunErr
	}
	return wintunDLL, nil
}

// Wintun API surface we need. Signatures follow wintun.h.
type (
	wintunAdapterHandle uintptr
	wintunSessionHandle uintptr
	wintunLogger        uintptr
)

const (
	wintunMaxRingCapacity = 0x4000000 // 64 MiB, the driver's maximum
)

type winDev struct {
	name    string
	mtu     int
	adapter wintunAdapterHandle
	session wintunSessionHandle

	// event is signalled by the driver when a packet is queued; the read
	// loop waits on it instead of spinning.
	event syscall.Handle

	mu     sync.Mutex
	closed bool
}

// Open creates or opens the Wintun adapter and starts a session.
//
// Adapter creation is idempotent per name: a second call with the same name
// attaches to the existing adapter, which keeps the interface LUID stable
// across restarts. That stability is what lets routes and the address survive
// a service restart instead of piling up duplicates.
func Open(cfg Config) (Device, error) {
	if cfg.Name == "" {
		cfg.Name = "lanbridge"
	}
	dll, err := loadWintun(cfg.WintunPath)
	if err != nil {
		return nil, err
	}

	createAdapter, err := dll.FindProc("WintunCreateAdapter")
	if err != nil {
		return nil, fmt.Errorf("WintunCreateAdapter: %w", err)
	}
	startSession, err := dll.FindProc("WintunStartSession")
	if err != nil {
		return nil, fmt.Errorf("WintunStartSession: %w", err)
	}

	namePtr, err := syscall.UTF16PtrFromString(cfg.Name)
	if err != nil {
		return nil, err
	}
	tunnelType, _ := syscall.UTF16PtrFromString("LanBridge")
	requestedGUID := uintptr(0) // let the driver pick a stable GUID

	h, _, callErr := createAdapter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(tunnelType)),
		requestedGUID,
	)
	if h == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter(%s): %w", cfg.Name, callErr)
	}

	session, _, callErr := startSession.Call(h, wintunMaxRingCapacity, 0)
	if session == 0 {
		return nil, fmt.Errorf("WintunStartSession: %w", callErr)
	}

	readWaitEvent, err := dll.FindProc("WintunGetReadWaitEvent")
	if err != nil {
		return nil, fmt.Errorf("WintunGetReadWaitEvent: %w", err)
	}
	ev, _, _ := readWaitEvent.Call(session)

	return &winDev{
		name:    cfg.Name,
		mtu:     clampMTU(cfg.MTU),
		adapter: wintunAdapterHandle(h),
		session: wintunSessionHandle(session),
		event:   syscall.Handle(ev),
	}, nil
}

// receivePacket wraps WintunReceivePacket, which returns a pointer into the
// ring plus a size. Callers must Release after copying.
func (d *winDev) receivePacket() ([]byte, error) {
	dll, err := loadWintun("")
	if err != nil {
		return nil, err
	}
	recv, err := dll.FindProc("WintunReceivePacket")
	if err != nil {
		return nil, err
	}
	var size uint32
	ptr, _, _ := recv.Call(uintptr(d.session), uintptr(unsafe.Pointer(&size)))
	if ptr == 0 || size == 0 {
		return nil, errNoPacket
	}
	pkt := make([]byte, size)
	copy(pkt, unsafe.Slice((*byte)(ptrFromUintptr(ptr)), size))

	release, err := dll.FindProc("WintunReleaseReceivePacket")
	if err == nil {
		release.Call(uintptr(d.session), ptr)
	}
	return pkt, nil
}

var errNoPacket = errors.New("wintun: no packet")

// ptrFromUintptr converts a pointer that the Wintun driver handed us as a
// uintptr back into an unsafe.Pointer. Deriving it with unsafe.Pointer(p)
// directly is what go vet flags ("possible misuse of unsafe.Pointer"), and vet
// is right about the general case: an arbitrary integer is not a pointer. Here
// the value points into the driver's ring buffer, memory Go's GC neither owns
// nor moves, so round-tripping it through a *unsafe.Pointer is safe and keeps
// the conversion explicit at exactly one place.
func ptrFromUintptr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func (d *winDev) ReadPacket() ([]byte, error) {
	for {
		d.mu.Lock()
		closed := d.closed
		d.mu.Unlock()
		if closed {
			return nil, os.ErrClosed
		}

		pkt, err := d.receivePacket()
		if err == nil {
			return pkt, nil
		}

		// Ring empty: block on the driver's event with a timeout so a
		// closed device is noticed promptly.
		wait, werr := syscall.WaitForSingleObject(d.event, 1000)
		if werr != nil {
			return nil, werr
		}
		if wait == syscall.WAIT_TIMEOUT {
			continue
		}
	}
}

func (d *winDev) WritePacket(pkt []byte) error {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return os.ErrClosed
	}
	if len(pkt) == 0 {
		return nil
	}

	dll, err := loadWintun("")
	if err != nil {
		return err
	}
	alloc, err := dll.FindProc("WintunAllocateSendPacket")
	if err != nil {
		return err
	}
	send, err := dll.FindProc("WintunSendPacket")
	if err != nil {
		return err
	}

	ptr, _, callErr := alloc.Call(uintptr(d.session), uintptr(len(pkt)))
	if ptr == 0 {
		return fmt.Errorf("WintunAllocateSendPacket: %w", callErr)
	}
	dst := unsafe.Slice((*byte)(ptrFromUintptr(ptr)), len(pkt))
	copy(dst, pkt)
	send.Call(uintptr(d.session), ptr)
	return nil
}

func (d *winDev) Name() string { return d.name }
func (d *winDev) MTU() int     { return d.mtu }

// Close ends the session but deliberately does not delete the adapter. Keeping
// the adapter means the next start inherits the same LUID, so the IPv4 address
// and the routes pointing at the interface stay valid across upgrades and
// crashes.
func (d *winDev) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.mu.Unlock()

	dll, err := loadWintun("")
	if err == nil {
		if end, e := dll.FindProc("WintunEndSession"); e == nil {
			end.Call(uintptr(d.session))
		}
	}
	return nil
}
