package anypoint

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

// rolegroupTestBody takes the description as raw JSON, so that it can be null.
func rolegroupTestBody(description string) string {
	return fmt.Sprintf(`{"role_group_id":"r1","name":"n","external_names":[],"description":%s,"org_id":"o",`+
		`"editable":true,"created_at":"2026-01-01","updated_at":"2026-01-01"}`, description)
}

func newRolegroupHarness(t *testing.T, description *string) *providerHarness {
	t.Helper()
	return newProviderHarness(t, "anypoint_rolegroup", 0, func(*http.Request) (int, string) {
		return http.StatusOK, rolegroupTestBody(*description)
	})
}

func rolegroupTestConfig() map[string]any {
	return map[string]any{"org_id": "o", "name": "n"}
}

func refreshRolegroupPlan(t *testing.T, h *providerHarness, cfg map[string]any, change func()) harnessPlan {
	t.Helper()
	state := h.create(cfg)
	change()
	state, errs := h.refresh(state)
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	return h.plan(state, cfg)
}

func TestRolegroupDescriptionDrift(t *testing.T) {
	description := `"d"`
	h := newRolegroupHarness(t, &description)
	cfg := rolegroupTestConfig()
	cfg["description"] = "d"

	p := refreshRolegroupPlan(t, h, cfg, func() { description = `"changed"` })
	if !slices.Equal(p.Changed, []string{"description"}) || len(p.Replace) != 0 {
		t.Fatalf("got %+v", p)
	}
}

func TestRolegroupDescriptionSetOutside(t *testing.T) {
	description := `""`
	h := newRolegroupHarness(t, &description)
	cfg := rolegroupTestConfig()

	state := h.create(cfg)
	description = `"ui"`
	state, errs := h.refresh(state)
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	if p := h.plan(state, cfg); !slices.Equal(p.Changed, []string{"description"}) || len(p.Replace) != 0 {
		t.Fatalf("got %+v", p)
	}

	h.resetCalls()
	description = `""`
	h.update(state, cfg)
	var puts []string
	for _, c := range h.calls() {
		if c.Method == http.MethodPut {
			puts = append(puts, c.Body)
		}
	}
	if len(puts) != 1 {
		t.Fatalf("got %d PUT requests, want 1", len(puts))
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(puts[0]), &body); err != nil {
		t.Fatalf("PUT body: %s", err)
	}
	if got, ok := body["description"]; !ok || got != "" {
		t.Fatalf("PUT body: %s", puts[0])
	}
}

func TestRolegroupNoDescription(t *testing.T) {
	for _, c := range []struct{ name, description string }{
		{"null", `null`},
		{"empty", `""`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newRolegroupHarness(t, &c.description)
			p := refreshRolegroupPlan(t, h, rolegroupTestConfig(), func() {})
			if len(p.Changed) != 0 || len(p.Replace) != 0 {
				t.Fatalf("got %+v", p)
			}
		})
	}
}
