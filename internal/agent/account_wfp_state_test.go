package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
)

// A fake models only isolated known-key transactional add, lookup, and removal.
// Native ACL/metadata decoding is exercised separately; this fake never opens WFP.
type accountWFPFake struct {
	subs             map[string]accountWFPState
	rules            map[string]accountWFPState
	assigned         uint16
	failAddAt        int
	badKey           string
	unknownKey       string
	postCommitWeight *uint16
	linger           string
	inTransaction    bool
}

func newWFPFake() *accountWFPFake {
	return &accountWFPFake{subs: map[string]accountWFPState{}, rules: map[string]accountWFPState{}, assigned: 65532, failAddAt: -1}
}
func (f *accountWFPFake) CheckSublayer(p accountWFPState) (bool, uint16, error) {
	if p.Sublayer == f.unknownKey {
		return false, 0, errors.New("read unavailable")
	}
	got, ok := f.subs[p.Sublayer]
	if !ok {
		return false, 0, nil
	}
	if p.Sublayer == f.badKey || got.Account != p.Account || got.SID != p.SID || p.WeightVerified && got.AssignedSublayerWeight != p.AssignedSublayerWeight {
		return false, 0, errors.New("metadata mismatch")
	}
	return true, got.AssignedSublayerWeight, nil
}
func (f *accountWFPFake) CheckRule(p accountWFPState, i int) (bool, error) {
	if p.Rules[i] == f.unknownKey {
		return false, errors.New("read unavailable")
	}
	got, ok := f.rules[p.Rules[i]]
	if !ok {
		return false, nil
	}
	if p.Rules[i] == f.badKey || got.Account != p.Account || got.SID != p.SID || got.Sublayer != p.Sublayer {
		return false, errors.New("metadata mismatch")
	}
	return true, nil
}
func (f *accountWFPFake) AddSublayer(p accountWFPState) error {
	if !f.inTransaction {
		return errors.New("not transactional")
	}
	p.AssignedSublayerWeight = f.assigned
	f.subs[p.Sublayer] = p
	return nil
}
func (f *accountWFPFake) AddRule(p accountWFPState, i int) error {
	if !f.inTransaction || i == f.failAddAt {
		return errors.New("add failure")
	}
	if _, ok := f.subs[p.Sublayer]; !ok {
		return errors.New("missing sublayer")
	}
	f.rules[p.Rules[i]] = p
	return nil
}
func (f *accountWFPFake) DeleteRule(p accountWFPState, i int) error {
	if !f.inTransaction {
		return errors.New("not transactional")
	}
	if p.Rules[i] != f.linger {
		delete(f.rules, p.Rules[i])
	}
	return nil
}
func (f *accountWFPFake) DeleteSublayer(p accountWFPState) error {
	if !f.inTransaction {
		return errors.New("not transactional")
	}
	for _, r := range f.rules {
		if r.Sublayer == p.Sublayer {
			return errors.New("sublayer nonempty")
		}
	}
	if p.Sublayer != f.linger {
		delete(f.subs, p.Sublayer)
	}
	return nil
}
func (f *accountWFPFake) WithTxn(fn func() error) error {
	rs, ss := map[string]accountWFPState{}, map[string]accountWFPState{}
	for k, v := range f.rules {
		rs[k] = v
	}
	for k, v := range f.subs {
		ss[k] = v
	}
	f.inTransaction = true
	defer func() { f.inTransaction = false }()
	if e := fn(); e != nil {
		f.rules, f.subs = rs, ss
		return e
	}
	if f.postCommitWeight != nil {
		for k, p := range f.subs {
			if _, ok := ss[k]; !ok {
				p.AssignedSublayerWeight = *f.postCommitWeight
				f.subs[k] = p
			}
		}
	}
	return nil
}
func testWFPState(t *testing.T, n int) (Account, accountWFPState) {
	t.Helper()
	a := Account{Name: fmt.Sprintf("rujob-%08x", n), SID: fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+n), Place: "place"}
	key := func(i int) string { return fmt.Sprintf("{%08X-0000-4000-8000-000000000000}", 100*n+i) }
	var ids [accountWFPRuleCount]string
	for i := range ids {
		ids[i] = key(i + 1)
	}
	p, err := makeAccountWFPIntent(a, key(99), ids)
	if err != nil {
		t.Fatal(err)
	}
	return a, p
}
func TestAccountWFPPolicyExactPrefixes(t *testing.T) {
	got := accountWFPPrefixes()
	want := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8"}
	if len(got) != len(want) {
		t.Fatalf("prefix cardinality: %d", len(got))
	}
	for i, p := range got {
		if p.String() != want[i] || p != p.Masked() {
			t.Fatalf("prefix %d = %s", i, p)
		}
	}
	for _, raw := range []string{"127.0.0.1", "::1", "8.8.8.8", "2001:4860:4860::8888"} {
		for _, p := range got {
			if p.Contains(netip.MustParseAddr(raw)) {
				t.Fatalf("unintended deny %s", raw)
			}
		}
	}
}
func TestAccountWFPTransactionLifecycle(t *testing.T) {
	a, p := testWFPState(t, 1)
	f := newWFPFake()
	var durable []accountWFPState
	persist := func(v accountWFPState) error { durable = append(durable, v); return nil }
	if err := applyAccountWFP(f, a, p, persist); err != nil {
		t.Fatal(err)
	}
	if len(durable) != 2 || !durable[0].CreateAuthorized || durable[0].WeightVerified || !durable[1].WeightVerified || durable[1].AssignedSublayerWeight != 65532 || len(f.rules) != 11 || len(f.subs) != 1 {
		t.Fatalf("wrong durable transitions or keys: %v", durable)
	}
	first := durable[1]
	a2, p2 := testWFPState(t, 2)
	f.assigned = 65529
	if err := applyAccountWFP(f, a2, p2, persist); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 22 || len(f.subs) != 2 || durable[3].AssignedSublayerWeight != 65529 {
		t.Fatal("per-SID policy was not distinct")
	}
	if err := removeAccountWFP(f, a, first); err != nil {
		t.Fatal(err)
	}
	if err := removeAccountWFP(f, a, first); err != nil {
		t.Fatalf("recovery after prior removal: %v", err)
	}
	if len(f.rules) != 11 || len(f.subs) != 1 {
		t.Fatal("unrelated account was affected")
	}
	if err := verifyAccountWFP(f, a2, durable[3]); err != nil {
		t.Fatal(err)
	}
	if err := removeAccountWFP(f, a2, durable[3]); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 0 || len(f.subs) != 0 {
		t.Fatal("owned keys remain")
	}
}
func TestAccountWFPFailsClosed(t *testing.T) {
	for _, tc := range []string{"rule-collision", "sublayer-collision", "unknown-key", "first-write", "add-midway", "second-write", "changed-after-commit", "unassigned-residual", "mismatched-rule", "mismatched-sublayer", "missing-rule", "missing-sublayer", "post-remove-residual", "wrong-account", "duplicate-key"} {
		t.Run(tc, func(t *testing.T) {
			a, p := testWFPState(t, 1)
			f := newWFPFake()
			var durable []accountWFPState
			persist := func(v accountWFPState) error {
				if tc == "first-write" || tc == "second-write" && len(durable) == 1 {
					return errors.New("durable write failed")
				}
				durable = append(durable, v)
				return nil
			}
			switch tc {
			case "rule-collision":
				f.rules[p.Rules[4]] = p
			case "sublayer-collision":
				f.subs[p.Sublayer] = p
			case "unknown-key":
				f.unknownKey = p.Rules[8]
			case "add-midway":
				f.failAddAt = 6
			case "changed-after-commit":
				v := uint16(65528)
				f.postCommitWeight = &v
			case "duplicate-key":
				p.Rules[3] = p.Rules[2]
			}
			if tc == "rule-collision" || tc == "sublayer-collision" || tc == "unknown-key" || tc == "first-write" || tc == "add-midway" || tc == "second-write" || tc == "changed-after-commit" || tc == "duplicate-key" {
				rs, ss := len(f.rules), len(f.subs)
				if err := applyAccountWFP(f, a, p, persist); err == nil {
					t.Fatal("unexpected success")
				}
				if tc == "changed-after-commit" {
					if len(durable) != 2 || len(f.rules) != 11 {
						t.Fatal("must retain mismatching committed evidence")
					}
					if removeAccountWFP(f, a, durable[1]) == nil {
						t.Fatal("learned or removed changed weight")
					}
					return
				}
				if len(f.rules) != rs || len(f.subs) != ss {
					t.Fatal("failure changed pre-existing keys")
				}
				if tc == "rule-collision" || tc == "sublayer-collision" {
					if removeAccountWFP(f, a, p) == nil {
						t.Fatal("intent could remove collision")
					}
				}
				return
			}
			if err := applyAccountWFP(f, a, p, persist); err != nil {
				t.Fatal(err)
			}
			confirmed := durable[1]
			switch tc {
			case "unassigned-residual":
				confirmed = durable[0]
			case "mismatched-rule":
				f.badKey = p.Rules[8]
			case "mismatched-sublayer":
				f.badKey = p.Sublayer
			case "missing-rule":
				delete(f.rules, p.Rules[6])
				if verifyAccountWFP(f, a, confirmed) == nil {
					t.Fatal("missing deny treated as verified")
				}
				if err := removeAccountWFP(f, a, confirmed); err != nil {
					t.Fatal(err)
				}
				return
			case "missing-sublayer":
				delete(f.subs, p.Sublayer)
			case "post-remove-residual":
				f.linger = p.Sublayer
			case "wrong-account":
				a.SID = "S-1-5-21-1-2-3-9999"
			}
			before := map[string]accountWFPState{}
			for k, v := range f.rules {
				before[k] = v
			}
			if err := removeAccountWFP(f, a, confirmed); err == nil {
				t.Fatal("unsafe cleanup accepted")
			}
			if tc != "post-remove-residual" && !reflect.DeepEqual(before, f.rules) {
				t.Fatal("unverified keys changed")
			}
		})
	}
}
