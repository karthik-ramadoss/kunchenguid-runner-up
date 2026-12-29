package wf

import "testing"

func TestRunnerUpExactV4Mask(t *testing.T) {
	for _, mask := range []uint32{0, 0xff000000, 0xffc00000, 0xffff0000, 0xf0000000, 0xffffffff} {
		if !exactV4Mask(mask) {
			t.Fatalf("valid mask %#x rejected", mask)
		}
	}
	for _, mask := range []uint32{0xfd000000, 0xff0f0000, 0x7fffffff, 1} {
		if exactV4Mask(mask) {
			t.Fatalf("noncontiguous mask %#x accepted", mask)
		}
	}
}
