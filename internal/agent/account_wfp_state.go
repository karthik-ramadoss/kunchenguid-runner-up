package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

// Version 1 reproduces the original setup.ps1 deny prefixes. A future change
// to policy must preserve the meaning of existing records for recovery.
const accountWFPRuleCount = 11
const accountWFPRequestedWeight = uint16(0xfffe)
const accountWFPRuleWeight = uint64(0x100)

func accountWFPPrefixes() [accountWFPRuleCount]netip.Prefix {
	return [accountWFPRuleCount]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
}

// accountWFPState belongs to the existing protected account record, not to
// a second recovery journal. The keys and requested weight never change;
// the BFE-assigned weight is recorded only inside the committing transaction.
type accountWFPState struct {
	Version                 int                         `json:"version"`
	Account                 string                      `json:"account"`
	SID                     string                      `json:"sid"`
	Place                   string                      `json:"place"`
	Sublayer                string                      `json:"sublayer"`
	Rules                   [accountWFPRuleCount]string `json:"rules"`
	RequestedSublayerWeight uint16                      `json:"requestedSublayerWeight"`
	CreateAuthorized        bool                        `json:"createAuthorized"`
	WeightVerified          bool                        `json:"weightVerified"`
	AssignedSublayerWeight  uint16                      `json:"assignedSublayerWeight"`
}

var (
	accountWFPGUID = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
	accountWFPName = regexp.MustCompile(`^rujob-[0-9a-f]{8}$`)
	accountWFPSID  = regexp.MustCompile(`^S-1-5-21-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)$`)
)

func makeAccountWFPIntent(a Account, sublayer string, rules [accountWFPRuleCount]string) (accountWFPState, error) {
	p := accountWFPState{Version: 1, Account: a.Name, SID: a.SID, Place: a.Place, Sublayer: sublayer, Rules: rules, RequestedSublayerWeight: accountWFPRequestedWeight}
	return p, validateAccountWFPState(a, p)
}
func validateAccountWFPState(a Account, p accountWFPState) error {
	if p.Version != 1 || p.Account != a.Name || p.SID != a.SID || p.Place != a.Place || !accountWFPName.MatchString(a.Name) || !accountWFPSID.MatchString(a.SID) || a.Place == "" || p.RequestedSublayerWeight != accountWFPRequestedWeight || p.WeightVerified && !p.CreateAuthorized || !p.WeightVerified && p.AssignedSublayerWeight != 0 {
		return errors.New("invalid account WFP ownership record")
	}
	keys := map[string]bool{}
	check := func(k string) bool {
		if !accountWFPGUID.MatchString(k) || k == "{00000000-0000-0000-0000-000000000000}" || keys[k] {
			return false
		}
		keys[k] = true
		return true
	}
	if !check(p.Sublayer) {
		return errors.New("invalid account WFP sublayer key")
	}
	for _, k := range p.Rules {
		if !check(k) {
			return errors.New("invalid or duplicate account WFP rule key")
		}
	}
	return nil
}

// accountWFPControl is the exact-key native adapter seam. Check distinguishes
// confirmed absence from unknown or mismatching metadata/ACL. The only read
// that may accept an unrecorded weight is the staged newly added sublayer.
type accountWFPControl interface {
	CheckSublayer(accountWFPState) (present bool, weight uint16, err error)
	CheckRule(accountWFPState, int) (present bool, err error)
	AddSublayer(accountWFPState) error
	AddRule(accountWFPState, int) error
	DeleteRule(accountWFPState, int) error
	DeleteSublayer(accountWFPState) error
	WithTxn(func() error) error
}

type accountWFPObjects struct {
	sublayer bool
	rules    [accountWFPRuleCount]bool
}

func (o accountWFPObjects) any() bool {
	if o.sublayer {
		return true
	}
	for _, v := range o.rules {
		if v {
			return true
		}
	}
	return false
}
func checkAccountWFP(s accountWFPControl, p accountWFPState, allowAbsent bool) (accountWFPObjects, error) {
	var o accountWFPObjects
	var weight uint16
	var err error
	if o.sublayer, weight, err = s.CheckSublayer(p); err != nil {
		return o, err
	}
	if o.sublayer && p.WeightVerified && weight != p.AssignedSublayerWeight {
		return o, errors.New("WFP assigned sublayer weight changed")
	}
	for i := range o.rules {
		if o.rules[i], err = s.CheckRule(p, i); err != nil {
			return o, err
		}
		if o.rules[i] && !o.sublayer {
			return o, errors.New("WFP rule present without owned sublayer")
		}
		if !allowAbsent && !o.rules[i] {
			return o, fmt.Errorf("missing WFP deny rule %d", i)
		}
	}
	if !allowAbsent && !o.sublayer {
		return o, errors.New("missing WFP sublayer")
	}
	if o.any() && (!p.CreateAuthorized || !p.WeightVerified) {
		return o, errors.New("WFP keys lack durable verified creation authority")
	}
	return o, nil
}

func verifyAccountWFP(s accountWFPControl, a Account, p accountWFPState) error {
	if err := validateAccountWFPState(a, p); err != nil {
		return err
	}
	if !p.CreateAuthorized || !p.WeightVerified {
		return errors.New("WFP policy does not have durable verified ownership")
	}
	_, err := checkAccountWFP(s, p, false)
	return err
}

// persist is the outer server's existing account-journal write-through and
// exact readback callback. Do not commit BFE objects unless it succeeds.
// Every exact key is confirmed absent under the transaction's lock before
// creation is authorized. A later recovery can never "learn" a new weight.
func applyAccountWFP(s accountWFPControl, a Account, p accountWFPState, persist func(accountWFPState) error) error {
	if err := validateAccountWFPState(a, p); err != nil {
		return err
	}
	if p.CreateAuthorized || p.WeightVerified || persist == nil {
		return errors.New("WFP intent already consumed or persistence unavailable")
	}
	err := s.WithTxn(func() error {
		if got, _, err := s.CheckSublayer(p); err != nil || got {
			return fmt.Errorf("WFP sublayer key not confirmed absent: %v", err)
		}
		for i := range p.Rules {
			if got, err := s.CheckRule(p, i); err != nil || got {
				return fmt.Errorf("WFP rule key %d not confirmed absent: %v", i, err)
			}
		}
		next := p
		next.CreateAuthorized = true
		if err := persist(next); err != nil {
			return err
		}
		p = next
		if err := s.AddSublayer(p); err != nil {
			return err
		}
		for i := range p.Rules {
			if err := s.AddRule(p, i); err != nil {
				return fmt.Errorf("add WFP deny rule %d: %w", i, err)
			}
		}
		// No fixed assumed effective weight: BFE determines the closest
		// available value. Read the newly added exact key under the same lock.
		present, assigned, err := s.CheckSublayer(p)
		if err != nil || !present {
			return fmt.Errorf("staged WFP allocation unreadable: %v", err)
		}
		next = p
		next.WeightVerified = true
		next.AssignedSublayerWeight = assigned
		if err = verifyAccountWFP(s, a, next); err != nil {
			return err
		}
		if err = persist(next); err != nil {
			return err
		}
		p = next
		return verifyAccountWFP(s, a, p)
	})
	if err != nil {
		return err
	}
	return verifyAccountWFP(s, a, p)
}

// Caller may invoke this only after the original account/profile/process
// cleanup has been verified. The existing durable record must stay until
// exact absent readback succeeds: a crash after removal is idempotently safe.
func removeAccountWFP(s accountWFPControl, a Account, p accountWFPState) error {
	if err := validateAccountWFPState(a, p); err != nil {
		return err
	}
	err := s.WithTxn(func() error {
		o, err := checkAccountWFP(s, p, true)
		if err != nil {
			return err
		}
		for i, present := range o.rules {
			if present {
				if err := s.DeleteRule(p, i); err != nil {
					return err
				}
			}
		}
		if o.sublayer {
			if err := s.DeleteSublayer(p); err != nil {
				return err
			}
		}
		after, err := checkAccountWFP(s, p, true)
		if err != nil || after.any() {
			return fmt.Errorf("staged WFP key absence unverified: %v", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	after, err := checkAccountWFP(s, p, true)
	if err != nil || after.any() {
		return fmt.Errorf("released WFP key absence unverified: %v", err)
	}
	return nil
}
