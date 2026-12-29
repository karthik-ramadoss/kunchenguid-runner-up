package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// This fake is purely journal/lifecycle behavior. The exact-key native backend
// has its own transaction/metadata tests; nothing here opens BFE.
type lifecycleWFP struct {
	h              *fakeHost
	s              *Server
	failInstall    bool
	failReleaseFor int
}

func (p *lifecycleWFP) recordIs(a Account, state accountWFPState) error {
	as, err := p.s.load()
	if err != nil {
		return err
	}
	for _, r := range as {
		if r.Name == a.Name && r.SID == a.SID && r.Place == a.Place &&
			r.NetworkWFP != nil && *r.NetworkWFP == state {
			return nil
		}
	}
	return errors.New("expected ownership state is not durable")
}

func (p *lifecycleWFP) Intent(a Account) (accountWFPState, error) {
	return accountWFPState{Version: 1, Account: a.Name, SID: a.SID, Place: a.Place, RequestedSublayerWeight: 65534}, p.h.call("wfp-intent", a)
}
func (p *lifecycleWFP) Install(a Account, state accountWFPState, persist func(accountWFPState) error) error {
	if err := p.recordIs(a, state); err != nil {
		return err
	}
	if err := p.h.call("wfp-install", a); err != nil {
		return err
	}
	state.CreateAuthorized = true
	if err := persist(state); err != nil {
		return err
	}
	if err := p.recordIs(a, state); err != nil {
		return err
	}
	if p.failInstall {
		return errors.New("synthetic policy install failure")
	}
	state.WeightVerified = true
	state.AssignedSublayerWeight = 65532
	if err := persist(state); err != nil {
		return err
	}
	return p.recordIs(a, state)
}
func (p *lifecycleWFP) Release(a Account, state accountWFPState) error {
	if err := p.recordIs(a, state); err != nil {
		return err
	}
	if sid, _ := p.h.LookupAccount(a.Name); sid != "" {
		return errors.New("account still present before WFP release")
	}
	if err := p.h.call("wfp-release", a); err != nil {
		return err
	}
	if p.failReleaseFor > 0 {
		p.failReleaseFor--
		return errors.New("synthetic exact release failure")
	}
	return nil
}
func newWFPServer(t *testing.T) (*Server, *fakeHost, *lifecycleWFP) {
	t.Helper()
	h := newFakeHost()
	s := newTestServer(t, h)
	p := &lifecycleWFP{s: s, h: h}
	s.opts.AccountWFPEnabled = true
	s.opts.AccountWFP = p
	return s, h, p
}

func TestAccountWFPJournalLifecycle(t *testing.T) {
	t.Run("ordinary-account-success", func(t *testing.T) {
		s, h, _ := newWFPServer(t)
		if _, err := askJobHost(t, s, runRequest("win-1")); err != nil {
			t.Fatal(err)
		}
		want := append([]string{"create", "prepare", "wfp-intent", "wfp-install", "start", "stop", "close"}, cleanupOrder...)
		want = append(want, "wfp-release")
		calls := h.steps()
		_, name, _ := strings.Cut(calls[0], " ")
		if got := stepsOf(calls, name); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("got %v, want %v", got, want)
		}
		if as, err := s.load(); err != nil || len(as) != 0 {
			t.Fatalf("record remained: %v %v", as, err)
		}
	})
	t.Run("install-failure-never-starts", func(t *testing.T) {
		s, h, p := newWFPServer(t)
		p.failInstall = true
		if _, err := askJobHost(t, s, runRequest("win-1")); err == nil {
			t.Fatal("failed install accepted")
		}
		calls := strings.Join(h.steps(), "\n")
		if strings.Contains(calls, "\nstart ") || !strings.Contains(calls, "\nwfp-release ") {
			t.Fatalf("unexpected launch or missing exact release: %s", calls)
		}
	})
	t.Run("verify-failure-retains-policy", func(t *testing.T) {
		s, h, _ := newWFPServer(t)
		h.fail["verify"] = 1
		if _, err := askJobHost(t, s, runRequest("win-1")); err == nil {
			t.Fatal("native cleanup failure accepted")
		}
		if strings.Contains(strings.Join(h.steps(), "\n"), "\nwfp-release ") {
			t.Fatal("policy released before native verification")
		}
		as, err := s.load()
		if err != nil || len(as) != 1 || as[0].NetworkWFP == nil {
			t.Fatalf("ownership record lost: %v %v", as, err)
		}
		if err := s.Sweep("win-1"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("release-failure-retains-policy-even-if-disabled", func(t *testing.T) {
		s, _, p := newWFPServer(t)
		p.failReleaseFor = 1
		if _, err := askJobHost(t, s, runRequest("win-1")); err == nil {
			t.Fatal("release failure accepted")
		}
		as, err := s.load()
		if err != nil || len(as) != 1 || as[0].NetworkWFP == nil || !as[0].NetworkWFP.WeightVerified {
			t.Fatalf("ownership state lost: %v %v", as, err)
		}
		s.opts.AccountWFPEnabled = false
		if err := s.Sweep("win-1"); err != nil {
			t.Fatal(err)
		}
		as, err = s.load()
		if err != nil || len(as) != 0 {
			t.Fatalf("verified cleanup not recorded: %v %v", as, err)
		}
	})
	t.Run("journal-failure-retains-for-sweep-never-starts", func(t *testing.T) {
		s, h, _ := newWFPServer(t)
		n := 0
		s.opts.protectRecords = func(string) error {
			n++
			if n == 4 {
				return errors.New("synthetic journal transition failure")
			}
			return nil
		}
		if _, err := askJobHost(t, s, runRequest("win-1")); err == nil {
			t.Fatal("uncertain journal transition accepted")
		}
		calls := strings.Join(h.steps(), "\n")
		if strings.Contains(calls, "\nstart ") || strings.Contains(calls, "\nwfp-release ") {
			t.Fatalf("stale teardown or job launch: %s", calls)
		}
		as, err := s.load()
		if err != nil || len(as) != 1 || as[0].NetworkWFP == nil || as[0].NetworkWFP.CreateAuthorized {
			t.Fatalf("durable intent missing: %v %v", as, err)
		}
		if err := s.Sweep("win-1"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("absent-backend-fails-before-host", func(t *testing.T) {
		h := newFakeHost()
		s := newTestServer(t, h)
		s.opts.AccountWFPEnabled = true
		if _, err := askJobHost(t, s, runRequest("win-1")); err == nil || len(h.steps()) != 0 {
			t.Fatalf("missing policy backend touched host: %v %v", err, h.steps())
		}
	})
	t.Run("journal-name-collision-preserves-other-place", func(t *testing.T) {
		s, _, _ := newWFPServer(t)
		a := Account{Name: "rujob-12345678", SID: "S-1-5-21-1-2-3-1001", Place: "first"}
		a.NetworkWFP = &accountWFPState{Account: a.Name, SID: a.SID, Place: a.Place}
		if err := s.reserve(a); err != nil {
			t.Fatal(err)
		}
		if err := s.reserve(Account{Name: a.Name, Place: "second"}); err == nil {
			t.Fatal("colliding record overwrote network ownership")
		}
		as, err := s.load()
		if err != nil || len(as) != 1 || as[0].Place != a.Place || as[0].NetworkWFP == nil || *as[0].NetworkWFP != *a.NetworkWFP {
			t.Fatalf("other place record changed: %v %v", as, err)
		}
	})
	t.Run("mxC-opt-in-does-not-install-ordinary-wfp", func(t *testing.T) {
		s, h, _ := newWFPServer(t)
		s.opts.AccountMXCCheck = func() error { return nil }
		req := runRequest("win-1")
		req.Provider = jobProviderAccountMXC
		if _, err := askJobHost(t, s, req); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(h.steps(), " "), "wfp-") {
			t.Fatal("MXC job received ordinary-account WFP policy")
		}
	})
}

func TestAccountWFPSetupOptInRendering(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		s := setupScript("runner-up.exe", setupOptions{User: "ci", AccountWFP: enabled})
		if !strings.Contains(s, fmt.Sprintf("$accountWfp = $%t\n", enabled)) {
			t.Fatalf("unexpected opt-in rendering: %v", enabled)
		}
		if !strings.Contains(s, "if (-not $accountWfp) {") || !strings.Contains(s, "if ($priorSettings.accountWFP -eq $true) { $accountWfp = $true }") || !strings.Contains(s, "WFP opt-in installed executable hash mismatch; service remains stopped.") || !strings.Contains(s, "Invoke-RunnerUpWfpTransition") || !strings.Contains(s, "WFP setup did not complete; service is not automatically restarted.") {
			t.Fatal("setup does not preserve the proven policy route")
		}
	}
}

// A signed upstream version does not prove compatibility with the locally
// opted-in policy, nor may an unresolved record be dropped by older code.
func TestAccountWFPReplacementGuard(t *testing.T) {
	s, _, _ := newWFPServer(t)
	if err := accountWFPReplacementAllowed(true, s.opts.Records); err == nil {
		t.Fatal("enabled backend could be replaced")
	}
	if err := accountWFPReplacementAllowed(false, s.opts.Records); err != nil {
		t.Fatal(err)
	}
	a := Account{Name: "rujob-12345678", SID: "S-1-5-21-1-2-3-1001", Place: "first"}
	if err := s.reserve(a); err != nil {
		t.Fatal(err)
	}
	if err := accountWFPReplacementAllowed(false, s.opts.Records); err != nil {
		t.Fatal(err)
	}
	a.NetworkWFP = &accountWFPState{Account: a.Name, SID: a.SID, Place: a.Place}
	if err := s.record(a, false); err != nil {
		t.Fatal(err)
	}
	if err := accountWFPReplacementAllowed(false, s.opts.Records); err == nil {
		t.Fatal("unresolved ownership could be lost by replacement")
	}
	if err := s.record(a, true); err != nil {
		t.Fatal(err)
	}
	if err := accountWFPReplacementAllowed(false, s.opts.Records); err != nil {
		t.Fatal(err)
	}
	valid := `{"name":"rujob-12345678","sid":"S-1-5-21-1-2-3-1001","place":"first"}`
	for _, raw := range []string{"not a journal", "null", "{}", "[null]", "[" + valid + "," + valid + "]"} {
		if err := os.WriteFile(s.opts.Records, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := accountWFPReplacementAllowed(false, s.opts.Records); err == nil {
			t.Errorf("malformed ownership interpreted as absent: %q", raw)
		}
	}
}

func TestAccountWFPServiceSettingsGuard(t *testing.T) {
	for _, tc := range []struct {
		raw         string
		ok, enabled bool
	}{
		{`{"user":"ci"}`, true, false},
		{`{"user":"ci","accountWFP":true}`, true, true},
		{`{"user":"ci","accountWFP":false}`, true, false},
		{`null`, false, false},
		{`[{"user":"ci"}]`, false, false},
		{`{}`, false, false},
		{`{"user":""}`, false, false},
		{`{"user":"ci","accountWFP":null}`, false, false},
		{`{"user":"ci","accountWFP":"true"}`, false, false},
		{`{"user":"ci","accountWFP":true,"AccountWFP":false}`, false, false},
	} {
		got, err := decodeServiceSettings([]byte(tc.raw))
		if (err == nil) != tc.ok || (tc.ok && got.AccountWFP != tc.enabled) {
			t.Errorf("%s => %v %v", tc.raw, got, err)
		}
	}
}
