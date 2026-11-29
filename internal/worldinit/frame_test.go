package worldinit

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func TestFramesRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameStdout, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&buf, FrameStdinEOF, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONFrame(&buf, FrameReply, Reply{Op: "exit", ID: 7, Code: 3}); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := ReadFrame(&buf)
	if err != nil || typ != FrameStdout || string(payload) != "hello" {
		t.Fatalf("first frame: %q %q %v", typ, payload, err)
	}
	typ, payload, err = ReadFrame(&buf)
	if err != nil || typ != FrameStdinEOF || len(payload) != 0 {
		t.Fatalf("empty frame: %q %q %v", typ, payload, err)
	}
	typ, payload, err = ReadFrame(&buf)
	if err != nil || typ != FrameReply || !strings.Contains(string(payload), `"op":"exit"`) || !strings.Contains(string(payload), `"code":3`) {
		t.Fatalf("JSON frame: %q %s %v", typ, payload, err)
	}
	if _, _, err := ReadFrame(&buf); err != io.EOF {
		t.Fatalf("after the last frame: %v", err)
	}
}

// What comes out of a VM is the world's. A frame that claims to be longer
// than a frame may be is refused before anything is allocated for it, and a
// frame that ends early is an error, not a short frame.
func TestFramesAreBounded(t *testing.T) {
	if err := WriteFrame(io.Discard, FrameStdout, make([]byte, MaxFrame+1)); err == nil {
		t.Error("a frame longer than the limit was written")
	}
	if err := WriteFrame(io.Discard, FrameStdout, make([]byte, MaxFrame)); err != nil {
		t.Errorf("a frame of exactly the limit: %v", err)
	}
	head := []byte{FrameStdout, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(head[1:], MaxFrame+1)
	if _, _, err := ReadFrame(bytes.NewReader(head)); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("a header that announces more than the limit: %v", err)
	}
	binary.BigEndian.PutUint32(head[1:], 0xffffffff)
	if _, _, err := ReadFrame(bytes.NewReader(head)); err == nil {
		t.Error("a header that announces 4 GiB was accepted")
	}
	binary.BigEndian.PutUint32(head[1:], 10)
	if _, _, err := ReadFrame(bytes.NewReader(append(head, "short"...))); err == nil {
		t.Error("a frame that ends early was accepted")
	}
	if _, _, err := ReadFrame(bytes.NewReader(head[:3])); err == nil {
		t.Error("a header that ends early was accepted")
	}
	// One chunk of a command's output always fits in a frame.
	if dataChunk > MaxFrame {
		t.Errorf("a chunk (%d) is larger than a frame may be (%d)", dataChunk, MaxFrame)
	}
}

// The capability sets of the two host processes of a VM world, as numbers a
// test on the host can compare with /proc.
func TestHostCapabilitySets(t *testing.T) {
	if got := capMask(FSCaps); got != 0x880401db {
		t.Errorf("the file server may hold %#x at most, want CHOWN, DAC_OVERRIDE, FOWNER, FSETID, SETGID, SETUID, SETPCAP, SYS_CHROOT, MKNOD, SETFCAP (0x880401db)", got)
	}
	// Nothing in it reaches beyond files and ids: in particular not
	// SYS_ADMIN (21), NET_ADMIN (12), SYS_PTRACE (19), SYS_MODULE (16),
	// DAC_READ_SEARCH (2), SYS_RESOURCE (24), BPF (39).
	for _, c := range []uint{2, 12, 16, 19, 21, 24, 39} {
		if capMask(FSCaps)&(1<<c) != 0 {
			t.Errorf("the file server may hold capability %d", c)
		}
	}
	if capMask(nil) != 0 {
		t.Error("the empty set is not empty")
	}
	// The set a world's init keeps did not change with the code that
	// applies it.
	if got := KeepMask(); got != 0xa00405fb {
		t.Errorf("a world keeps %#x, want 0xa00405fb", got)
	}
}

func TestFileServerMountTableIsChecked(t *testing.T) {
	files := []string{"/usr/libexec/virtiofsd", "/lib64/ld-linux-x86-64.so.2", "/opt/my libs/libx.so.1"}
	// The table of a file server's filesystem as the launcher makes it.
	good := `83 59 0:41 / / ro,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=1024k,nr_inodes=1024,mode=755
84 83 0:38 / /world rw,nosuid,nodev,relatime - overlay overlay rw,lowerdir=/x,upperdir=/y,workdir=/z
85 83 0:42 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
86 83 259:1 /usr/libexec/virtiofsd /usr/libexec/virtiofsd ro,nosuid,nodev,relatime - ext4 /dev/root rw
87 83 259:1 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2 ro,nosuid,nodev,relatime - ext4 /dev/root rw
88 83 259:1 /opt/my\040libs/libx.so.1 /opt/my\040libs/libx.so.1 ro,nosuid,nodev,relatime - ext4 /dev/root rw
`
	if err := checkMounts(good, files); err != nil {
		t.Fatalf("the table the launcher makes is refused: %v", err)
	}
	// Something mounted inside the world's files came with them.
	if err := checkMounts(good+"89 84 0:50 / /world/mnt/data rw - tmpfs tmpfs rw\n", files); err != nil {
		t.Errorf("a mount inside the world's files is refused: %v", err)
	}
	for name, table := range map[string]string{
		"the host's root still under the new one": "59 1 259:1 / / rw,relatime - ext4 /dev/root rw\n" + good,
		"a directory of the host":                 good + "89 83 259:1 /etc /etc rw,relatime - ext4 /dev/root rw\n",
		"a second /proc":                          good + "89 83 0:5 / /proc rw - proc proc rw\n",
		"a path that only starts like the world":  good + "89 83 259:1 /worldly /worldly rw - ext4 /dev/root rw\n",
		"a file of the program missing":           strings.Replace(good, "86 83 259:1 /usr/libexec/virtiofsd /usr/libexec/virtiofsd ro,nosuid,nodev,relatime - ext4 /dev/root rw\n", "", 1),
		"no /proc":                                strings.Replace(good, "85 83 0:42 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n", "", 1),
		"no world":                                strings.Replace(good, "84 83 0:38 / /world rw,nosuid,nodev,relatime - overlay overlay rw,lowerdir=/x,upperdir=/y,workdir=/z\n", "", 1),
		"a line that is not one":                  good + "garbage\n",
		"nothing":                                 "",
	} {
		if err := checkMounts(table, files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for in, want := range map[string]string{
		"/plain":          "/plain",
		`/a\040b`:         "/a b",
		`/tab\011x`:       "/tab\tx",
		`/back\134slash`:  `/back\slash`,
		`/ends-with-one\`: `/ends-with-one\`,
		`/not-octal\9zz`:  `/not-octal\9zz`,
	} {
		if got := unescapeMount(in); got != want {
			t.Errorf("unescapeMount(%q) = %q, want %q", in, got, want)
		}
	}
}
