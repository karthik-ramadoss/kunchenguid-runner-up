package agent

import (
	"encoding/json"
	"errors"
	"strings"
)

// serviceSettings is what runner-up setup writes to service.json in the
// service's own folder. Missing opt-ins retain the legacy provider.
type serviceSettings struct {
	User       string `json:"user"`
	AccountMXC bool   `json:"accountMXC,omitempty"`
	AccountWFP bool   `json:"accountWFP,omitempty"`
}

func decodeServiceSettings(b []byte) (serviceSettings, error) {
	var st serviceSettings
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return st, errors.New("expected service settings object")
	}
	if err := json.Unmarshal(b, &st); err != nil || strings.TrimSpace(st.User) == "" {
		return st, errors.New("service.json names no valid runner account")
	}
	n := 0
	for k, v := range raw {
		if strings.EqualFold(k, "accountWFP") {
			n++
			s := strings.TrimSpace(string(v))
			if n != 1 || (s != "true" && s != "false") {
				return st, errors.New("invalid accountWFP setting")
			}
		}
	}
	return st, nil
}
