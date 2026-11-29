// Package acceptance holds the end-to-end acceptance tests A3 to A16.
package acceptance

import (
	"os"
	"testing"
)

// TestA16_MicroVM covers the stretch goal S1: microVM mode passing A4 to A14.
//
// The brief allows exactly two good outcomes: PASS when S1 is built and the
// criteria hold in microVM mode, or SKIPPED when /dev/kvm is absent. On a
// machine that has /dev/kvm the test fails until S1 exists, because a skip
// there would hide that the production boundary is missing.
func TestA16_MicroVM(t *testing.T) {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skipf("SKIP-REASON: /dev/kvm is absent on this machine (%v), so microVM mode (stretch S1) cannot run", err)
	}
	t.Fatal("this machine has /dev/kvm, but microVM mode (stretch S1) is not built; see docs/STATUS.md")
}
