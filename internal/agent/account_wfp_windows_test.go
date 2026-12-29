package agent

import (
	"net/netip"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Pure metadata matching through the native adapter's expected rule contract;
// no BFE session, filter, account, network, or privilege changes.
func TestAccountWFPExactNativeMetadata(t *testing.T) {
	_, p := testWFPState(t, 1)
	for i, prefix := range accountWFPPrefixes() {
		want, err := accountWFPExpectedRule(p, i)
		if err != nil {
			t.Fatal(err)
		}
		layer := wf.LayerALEAuthConnectV4
		if prefix.Addr().Is6() {
			layer = wf.LayerALEAuthConnectV6
		}
		if want.Layer != layer || want.Action != wf.ActionBlock || !want.HardAction || !want.Persistent || len(want.Conditions) != 2 {
			t.Fatalf("wrong deny semantics for %s", prefix)
		}
		if !accountWFPRuleMatches(want, want, 9) {
			t.Fatalf("exact rule %s rejected", prefix)
		}
		changed := *want
		changed.Conditions = append([]*wf.Match(nil), want.Conditions...)
		// All protocols are blocked: an added TCP-only predicate is NOT equivalent.
		changed.Conditions = append(changed.Conditions, &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: uint8(6)})
		if accountWFPRuleMatches(&changed, want, 9) {
			t.Fatal("accepted protocol narrowing")
		}
		changed = *want
		changed.Conditions = append([]*wf.Match(nil), want.Conditions...)
		changed.Conditions[1] = &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: netip.MustParsePrefix("10.0.0.0/24")}
		if accountWFPRuleMatches(&changed, want, 9) {
			t.Fatal("accepted changed prefix")
		}
		changed = *want
		changed.Conditions = append([]*wf.Match(nil), want.Conditions...)
		other, _ := windows.SecurityDescriptorFromString("D:(A;;CC;;;S-1-5-21-1-2-3-9999)")
		changed.Conditions[0] = &wf.Match{Field: wf.FieldALEUserID, Op: wf.MatchTypeEqual, Value: other}
		if accountWFPRuleMatches(&changed, want, 9) || accountWFPRuleMatches(want, want, 1) {
			t.Fatal("accepted changed identity/flags")
		}
		if prefix.Bits() == prefix.Addr().BitLen() {
			changed = *want
			changed.Conditions = append([]*wf.Match(nil), want.Conditions...)
			changed.Conditions[1] = &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: prefix.Addr()}
			if !accountWFPRuleMatches(&changed, want, 9) {
				t.Fatal("rejected native exact-host address representation")
			}
		}
	}
	p.CreateAuthorized = true
	p.WeightVerified = true
	p.AssignedSublayerWeight = 65532
	want, e := accountWFPExpectedSublayer(p)
	if e != nil {
		t.Fatal(e)
	}
	if !accountWFPSubMatches(want, want, 1, true) {
		t.Fatal("exact actual allocation rejected")
	}
	changed := *want
	changed.Weight = 65534
	if accountWFPSubMatches(&changed, want, 1, true) {
		t.Fatal("accepted requested rather than verified actual weight")
	}
	if accountWFPSubMatches(want, want, 0, true) {
		t.Fatal("accepted nonpersistent raw flags")
	}
	for _, acl := range []string{accountWFPObjectACL, "O:SYG:SYD:PAI(A;;0xf07ff;;;SY)(A;;0xf07ff;;;BA)"} {
		if e := verifyAccountWFPObjectACL(acl); e != nil {
			t.Fatal(e)
		}
	}
	if verifyAccountWFPObjectACL("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;WD)") == nil {
		t.Fatal("accepted non-admin object ACL")
	}
}
