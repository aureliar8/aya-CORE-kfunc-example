// Loads the object with cilium/ebpf, attaches it to lo egress and sends a
// marked UDP packet. Run as root in a VM: see ../run-vm.sh.
package spike

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func TestReadKernelSkb(t *testing.T) {
	if os.Getenv("PRIVILEGED") != "true" {
		t.Skip("needs root: set PRIVILEGED=true")
	}
	var objs struct {
		Prog *ebpf.Program `ebpf:"read_skb"`
	}
	spec, err := ebpf.LoadCollectionSpec("skb_spike.o")
	must(t, err)
	// Resolves the kfunc's BTF id and applies the CO-RE relocations.
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("load: %+v", err)
	}
	defer objs.Prog.Close()

	must(t, setUp("lo"))
	lo, err := net.InterfaceByName("lo")
	must(t, err)
	l, err := link.AttachTCX(link.TCXOptions{
		Interface: lo.Index, Program: objs.Prog, Attach: ebpf.AttachTCXEgress,
	})
	must(t, err)
	defer l.Close()

	must(t, sendUDP(0x1234))

	// bpf_printk output; ip_summed 3 is CHECKSUM_PARTIAL.
	trace := readTrace(t)
	t.Log(trace)
	if !strings.Contains(trace, "ip_summed=3 mark=0x1234") {
		t.Fatal("expected log line not found")
	}
}

func readTrace(t *testing.T) string {
	const dir = "/sys/kernel/tracing"
	if _, err := os.Stat(dir + "/trace"); err != nil {
		must(t, unix.Mount("tracefs", dir, "tracefs", 0, ""))
	}
	out, err := os.ReadFile(dir + "/trace")
	must(t, err)
	return string(out)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// Locally generated UDP on lo leaves the checksum to "hardware": CHECKSUM_PARTIAL.
func sendUDP(mark int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
		return err
	}
	return unix.Sendto(fd, []byte("ping"), 0, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
}
