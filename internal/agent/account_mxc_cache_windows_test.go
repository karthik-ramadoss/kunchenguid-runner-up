package agent

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestAccountMXCCacheACL(t *testing.T) {
	const groupString = "S-1-5-21-1-2-3-1001"
	group, err := windows.StringToSid(groupString)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, sddl string
		good       bool
	}{
		{"protected", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + groupString + ")", true},
		{"inherited", "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;" + groupString + ")", true},
		{"write", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;" + groupString + ")", false},
		{"unexpected principal", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + groupString + ")(A;;FA;;;BU)", false},
		{"no job-group read", "D:P(A;;FA;;;SY)(A;;FA;;;BA)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatal(err)
			}
			if got := checkAccountMXCCacheACL(sd, group); (got == nil) != tc.good {
				t.Fatalf("ACL result %v; good=%t", got, tc.good)
			}
		})
	}
}
