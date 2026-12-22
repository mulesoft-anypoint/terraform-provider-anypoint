package anypoint

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

func TestCrlDistribCfgsUpdateAuth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index int
		host  string
	}{
		{"us", 0, "anypoint.mulesoft.com"},
		{"eu", 1, "eu1.anypoint.mulesoft.com"},
		{"gov", 2, "gov.anypoint.mulesoft.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frequency := 5
			h := newProviderHarness(t, "anypoint_secretgroup_crldistrib_cfgs", tc.index, func(r *http.Request) (int, string) {
				switch r.Method {
				case http.MethodPost:
					return http.StatusCreated, `{"id":"crl-id"}`
				case http.MethodPut:
					frequency = 6
					return http.StatusOK, `{}`
				}
				return http.StatusOK, fmt.Sprintf(`{"name":"crl","completeCrlIssuerUrl":"http://crl.example.com/full.crl",`+
					`"frequency":%d,"distributorCertificate":{"path":"certificates/cert-id"}}`, frequency)
			})
			cfg := map[string]any{
				"org_id":                       "org-id",
				"env_id":                       "env-id",
				"sg_id":                        "sg-id",
				"name":                         "crl",
				"complete_crl_issuer_url":      "http://crl.example.com/full.crl",
				"distributor_certificate_path": "certificates/cert-id",
				"frequency":                    5,
			}
			state := h.create(cfg)

			h.resetCalls()
			cfg["frequency"] = 6
			state = h.update(state, cfg)

			var puts []harnessCall
			for _, call := range h.calls() {
				if call.Method == http.MethodPut {
					puts = append(puts, call)
				}
			}
			if len(puts) != 1 {
				t.Fatalf("got %d PUT, want 1: %+v", len(puts), h.calls())
			}
			put := puts[0]
			if put.Host != tc.host || put.Auth != "Bearer tok" {
				t.Fatalf("got host %q auth %q", put.Host, put.Auth)
			}
			var body struct{ Frequency int }
			if err := json.Unmarshal([]byte(put.Body), &body); err != nil || body.Frequency != 6 {
				t.Fatalf("got body %s, error %v", put.Body, err)
			}
			if p := h.plan(state, cfg); len(p.Changed) != 0 || len(p.Replace) != 0 {
				t.Fatalf("plan after update: got %+v", p)
			}
		})
	}
}
