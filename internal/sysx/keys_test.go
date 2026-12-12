package sysx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"syscall"
	"testing"
)

func randomName(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "polo-test-" + hex.EncodeToString(b)
}

// A thread that is given a new session keyring no longer has the keys of
// the old one, and what it adds does not appear in the old one.
func TestNewSessionKeyringIsEmptyAndSeparate(t *testing.T) {
	mine, err := SessionKeyring()
	if errors.Is(err, syscall.ENOSYS) {
		t.Skip("this kernel has no keyrings")
	}
	if err != nil {
		t.Fatal(err)
	}
	name, other := randomName(t), randomName(t)
	id, err := AddSessionKey(name, []byte("kept by the process"))
	if err != nil {
		t.Fatal(err)
	}
	defer RemoveSessionKey(id)
	if got, err := FindSessionKey(name); err != nil || got != id {
		t.Fatalf("control: the key just added is not found: %d, %v", got, err)
	}
	if data, err := ReadKey(id); err != nil || string(data) != "kept by the process" {
		t.Fatalf("control: the key reads as %q, %v", data, err)
	}
	if desc, err := DescribeKey(id); err != nil || !strings.HasPrefix(desc, "user;") || !strings.HasSuffix(desc, ";"+name) {
		t.Fatalf("control: the key is described as %q, %v", desc, err)
	}

	var theirs, added int
	var joinErr, findErr, addErr error
	OnOwnThread(func() {
		if joinErr = NewSessionKeyring(); joinErr != nil {
			return
		}
		theirs, _ = SessionKeyring()
		_, findErr = FindSessionKey(name)
		added, addErr = AddSessionKey(other, []byte("added on the other thread"))
	})
	if joinErr != nil {
		t.Fatalf("a new session keyring: %v", joinErr)
	}
	if theirs == 0 || theirs == mine {
		t.Errorf("the thread's new session keyring is %d; this process has %d", theirs, mine)
	}
	if !errors.Is(findErr, syscall.ENOKEY) {
		t.Errorf("on the thread with the new keyring, looking for the process's key: %v, want it not found", findErr)
	}
	if addErr != nil || added == 0 {
		t.Errorf("adding a key to the new keyring: %v", addErr)
	}
	// This process still has its keyring and its key, and not the other one.
	if now, err := SessionKeyring(); err != nil || now != mine {
		t.Errorf("this process's session keyring is now %d (%v), was %d", now, err, mine)
	}
	if got, err := FindSessionKey(name); err != nil || got != id {
		t.Errorf("this process's key is gone: %v", err)
	}
	if got, err := FindSessionKey(other); !errors.Is(err, syscall.ENOKEY) {
		t.Errorf("the key added on the other thread is in this process's keyring: %d, %v", got, err)
		RemoveSessionKey(got)
	}
}
