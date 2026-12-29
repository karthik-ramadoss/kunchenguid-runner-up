package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

const accountWFPObjectACL = "O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)"
const accountWFPObjectName = "Runner-Up job account internet-only deny"

type accountNetworkPolicy interface {
	Intent(Account) (accountWFPState, error)
	Install(Account, accountWFPState, func(accountWFPState) error) error
	Verify(Account, accountWFPState, windows.Token) error
	Release(Account, accountWFPState) error
}

type windowsAccountWFP struct{}

func newAccountWFP() accountNetworkPolicy { return windowsAccountWFP{} }

func verifyWFPAccountIdentity(a Account) error {
	want, err := windows.StringToSid(a.SID)
	if err != nil || !want.IsValid() || want.String() != a.SID {
		return errors.New("invalid recorded WFP account SID")
	}
	qualified, err := local(a.Name)
	if err != nil {
		return err
	}
	got, _, _, err := windows.LookupSID("", qualified)
	if err != nil || got == nil || got.String() != a.SID {
		return errors.New("local WFP account differs from recorded SID")
	}
	return nil
}
func (windowsAccountWFP) Intent(a Account) (accountWFPState, error) {
	if err := verifyWFPAccountIdentity(a); err != nil {
		return accountWFPState{}, err
	}
	sub, err := windows.GenerateGUID()
	if err != nil {
		return accountWFPState{}, err
	}
	var rules [accountWFPRuleCount]string
	for i := range rules {
		key, e := windows.GenerateGUID()
		if e != nil {
			return accountWFPState{}, e
		}
		rules[i] = key.String()
	}
	return makeAccountWFPIntent(a, sub.String(), rules)
}
func (windowsAccountWFP) Install(a Account, p accountWFPState, persist func(accountWFPState) error) error {
	if err := validateAccountWFPState(a, p); err != nil {
		return err
	}
	if err := verifyWFPAccountIdentity(a); err != nil {
		return err
	}
	s, err := openAccountWFP()
	if err != nil {
		return err
	}
	defer s.Close()
	return applyAccountWFP(s, a, p, persist)
}
func (windowsAccountWFP) Verify(a Account, p accountWFPState, t windows.Token) error {
	if err := validateAccountWFPState(a, p); err != nil {
		return err
	}
	if err := verifyWFPAccountIdentity(a); err != nil {
		return err
	}
	if err := verifyAccountWFPToken(a, t); err != nil {
		return err
	}
	s, err := openAccountWFP()
	if err != nil {
		return err
	}
	defer s.Close()
	return verifyAccountWFP(s, a, p)
}
func (windowsAccountWFP) Release(a Account, p accountWFPState) error {
	if err := validateAccountWFPState(a, p); err != nil {
		return err
	}
	// The caller already verified account, profile, job folder and process
	// cleanup. Independently refuse a still-resolving name or SID process.
	qualified, err := local(a.Name)
	if err != nil {
		return err
	}
	got, _, _, err := windows.LookupSID("", qualified)
	if err == nil && got != nil {
		return errors.New("WFP account still resolves")
	}
	if !errors.Is(err, windows.ERROR_NONE_MAPPED) {
		return fmt.Errorf("WFP account absence not confirmed: %v", err)
	}
	ids, err := processIDsOf(a.SID)
	if err != nil || len(ids) != 0 {
		return errors.New("WFP account process absence not confirmed")
	}
	s, err := openAccountWFP()
	if err != nil {
		return err
	}
	defer s.Close()
	return removeAccountWFP(s, a, p)
}

func verifyAccountWFPToken(a Account, t windows.Token) error {
	u, err := t.GetTokenUser()
	if err != nil || u.User.Sid.String() != a.SID || a.SID == "S-1-5-18" || a.SID == "S-1-5-32-544" {
		return errors.New("unexpected actual WFP job token SID")
	}
	groups, err := t.GetTokenGroups()
	if err != nil {
		return err
	}
	for _, g := range groups.AllGroups() {
		switch g.Sid.String() {
		case "S-1-5-18", "S-1-5-32-544":
			return errors.New("privileged group in WFP job token")
		}
	}
	held, err := tokenPrivileges(t)
	if err != nil {
		return err
	}
	for _, name := range []string{"SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeSecurityPrivilege"} {
		var luid windows.LUID
		if err = windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
			return err
		}
		for _, v := range held {
			if v.Luid == luid {
				return errors.New("administrative privilege in WFP job token")
			}
		}
	}
	return nil
}

// Only the exact local SID and original fixed remote address prefix are
// conditions. No port or protocol narrowing, permit rule, provider or
// vendor firewall modification. IPv4 and IPv6 use their own ALE layer.
func accountWFPExpectedRule(p accountWFPState, i int) (*wf.Rule, error) {
	if i < 0 || i >= len(p.Rules) {
		return nil, errors.New("invalid account WFP rule index")
	}
	key, err := windows.GUIDFromString(p.Rules[i])
	if err != nil {
		return nil, err
	}
	sl, err := windows.GUIDFromString(p.Sublayer)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;CC;;;" + p.SID + ")")
	if err != nil {
		return nil, err
	}
	prefix := accountWFPPrefixes()[i]
	layer := wf.LayerALEAuthConnectV4
	if prefix.Addr().Is6() {
		layer = wf.LayerALEAuthConnectV6
	}
	return &wf.Rule{ID: wf.RuleID(key), Name: accountWFPObjectName, Description: p.SID, Layer: layer, Sublayer: wf.SublayerID(sl), Weight: accountWFPRuleWeight, Action: wf.ActionBlock, HardAction: true, Persistent: true, Conditions: []*wf.Match{
		{Field: wf.FieldALEUserID, Op: wf.MatchTypeEqual, Value: sd},
		{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: prefix},
	}}, nil
}
func accountWFPExpectedSublayer(p accountWFPState) (*wf.Sublayer, error) {
	key, err := windows.GUIDFromString(p.Sublayer)
	if err != nil {
		return nil, err
	}
	weight := p.RequestedSublayerWeight
	if p.WeightVerified {
		weight = p.AssignedSublayerWeight
	}
	return &wf.Sublayer{ID: wf.SublayerID(key), Name: accountWFPObjectName, Description: p.SID, Weight: weight, Persistent: true}, nil
}
func accountWFPRuleMatches(got, want *wf.Rule, flags uint32) bool {
	if got == nil || want == nil || got.ID != want.ID || got.Name != want.Name || got.Description != want.Description || got.Layer != want.Layer || got.Sublayer != want.Sublayer || got.Weight != want.Weight || got.Action != want.Action || !got.HardAction || !got.Persistent || got.Disabled || got.BootTime || got.Provider != (wf.ProviderID{}) || len(got.ProviderData) != 0 || flags != 9 || len(got.Conditions) != 2 || len(want.Conditions) != 2 {
		return false
	}
	seen := map[wf.FieldID]bool{}
	for _, m := range got.Conditions {
		if m == nil || m.Op != wf.MatchTypeEqual || seen[m.Field] {
			return false
		}
		seen[m.Field] = true
		switch m.Field {
		case wf.FieldALEUserID:
			a, ok := m.Value.(*windows.SECURITY_DESCRIPTOR)
			b, ok2 := want.Conditions[0].Value.(*windows.SECURITY_DESCRIPTOR)
			if !ok || !ok2 || a == nil || b == nil || !a.IsValid() || a.String() != b.String() {
				return false
			}
		case wf.FieldIPRemoteAddress:
			prefix, ok := want.Conditions[1].Value.(netip.Prefix)
			if !ok {
				return false
			}
			switch v := m.Value.(type) {
			case netip.Prefix:
				if v != prefix {
					return false
				}
			case netip.Addr:
				if prefix.Bits() != prefix.Addr().BitLen() || v != prefix.Addr() {
					return false
				}
			default:
				return false
			}
		default:
			return false
		}
	}
	return seen[wf.FieldALEUserID] && seen[wf.FieldIPRemoteAddress]
}
func accountWFPSubMatches(got, want *wf.Sublayer, flags uint32, weightVerified bool) bool {
	return got != nil && want != nil && got.ID == want.ID && got.Name == want.Name && got.Description == want.Description && (!weightVerified || got.Weight == want.Weight) && got.Persistent && flags == 1 && got.Provider == (wf.ProviderID{}) && len(got.ProviderData) == 0
}
func verifyAccountWFPObjectACL(sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil || !sd.IsValid() {
		return errors.New("malformed WFP object ACL")
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.String() != "S-1-5-18" {
		return errors.New("WFP object owner not SYSTEM")
	}
	group, _, err := sd.Group()
	if err != nil || group == nil || group.String() != "S-1-5-18" {
		return errors.New("WFP object group not SYSTEM")
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("WFP object DACL unprotected")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 2 {
		return errors.New("unexpected WFP object DACL")
	}
	seen := map[string]bool{}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 {
			return errors.New("unexpected WFP object ACE")
		}
		mask := uint32(ace.Mask)
		if mask != 0x10000000 && mask&0x000f0000 != 0x000f0000 {
			return errors.New("WFP object ACL lacks administrative full control")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return errors.New("invalid WFP ACL SID")
		}
		k := sid.String()
		if (k != "S-1-5-18" && k != "S-1-5-32-544") || seen[k] {
			return errors.New("unexpected WFP object ACL principal")
		}
		seen[k] = true
	}
	return nil
}

type nativeAccountWFP struct{ *wf.Session }

func openAccountWFP() (*nativeAccountWFP, error) {
	s, err := wf.New(&wf.Options{Name: accountWFPObjectName, Dynamic: false})
	if err != nil {
		return nil, err
	}
	return &nativeAccountWFP{s}, nil
}
func (s *nativeAccountWFP) WithTxn(fn func() error) error {
	txn, err := s.BeginTransaction()
	if err != nil {
		return err
	}
	defer txn.Abort()
	if err := fn(); err != nil {
		return err
	}
	return txn.Commit()
}
func (s *nativeAccountWFP) CheckSublayer(p accountWFPState) (bool, uint16, error) {
	want, err := accountWFPExpectedSublayer(p)
	if err != nil {
		return false, 0, err
	}
	got, flags, err := s.SublayerByKey(want.ID)
	if errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	if !accountWFPSubMatches(got, want, flags, p.WeightVerified) {
		return false, 0, errors.New("WFP sublayer metadata mismatch")
	}
	sd, err := s.SecurityByKey(windows.GUID(want.ID), true)
	if err != nil {
		return false, 0, err
	}
	if err := verifyAccountWFPObjectACL(sd); err != nil {
		return false, 0, err
	}
	return true, got.Weight, nil
}
func (s *nativeAccountWFP) CheckRule(p accountWFPState, i int) (bool, error) {
	want, err := accountWFPExpectedRule(p, i)
	if err != nil {
		return false, err
	}
	got, flags, err := s.RuleByKey(want.ID)
	if errors.Is(err, syscall.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !accountWFPRuleMatches(got, want, flags) {
		return false, errors.New("WFP rule metadata mismatch")
	}
	sd, err := s.SecurityByKey(windows.GUID(want.ID), false)
	if err != nil {
		return false, err
	}
	if err := verifyAccountWFPObjectACL(sd); err != nil {
		return false, err
	}
	return true, nil
}
func (s *nativeAccountWFP) AddSublayer(p accountWFPState) error {
	want, err := accountWFPExpectedSublayer(p)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(accountWFPObjectACL)
	if err != nil {
		return err
	}
	return s.AddRestrictedSublayer(want, sd)
}
func (s *nativeAccountWFP) AddRule(p accountWFPState, i int) error {
	want, err := accountWFPExpectedRule(p, i)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(accountWFPObjectACL)
	if err != nil {
		return err
	}
	return s.AddRestrictedBlock(want, sd)
}
func (s *nativeAccountWFP) DeleteRule(p accountWFPState, i int) error {
	want, err := accountWFPExpectedRule(p, i)
	if err != nil {
		return err
	}
	return s.Session.DeleteRule(want.ID)
}
func (s *nativeAccountWFP) DeleteSublayer(p accountWFPState) error {
	want, err := accountWFPExpectedSublayer(p)
	if err != nil {
		return err
	}
	return s.Session.DeleteSublayer(want.ID)
}
