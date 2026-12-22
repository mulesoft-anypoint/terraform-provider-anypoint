package anypoint

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
)

const (
	vpnTestLocalAsn = `"localAsn":64512,`
	vpnTestMargin   = 540
	vpnTestFuzz     = 100
)

// vpnTestAnswer is what the platform fills in on its own.
type vpnTestAnswer struct {
	status       string
	localAsn     bool
	tunnels      int
	tunnelStatus string
	margin, fuzz int
}

func vpnTestAvailable() vpnTestAnswer {
	return vpnTestAnswer{status: "AVAILABLE", localAsn: true, tunnels: 1, tunnelStatus: "UP", margin: vpnTestMargin, fuzz: vpnTestFuzz}
}

func (a vpnTestAnswer) body() string {
	state := fmt.Sprintf(`"vpnConnectionStatus":%q,"createdAt":"2026-01-01","remoteAsn":65000`, a.status)
	if a.localAsn {
		state = vpnTestLocalAsn + state
	}
	if a.tunnels > 0 {
		tunnels := ""
		for i := 0; i < a.tunnels; i++ {
			if i > 0 {
				tunnels += ","
			}
			tunnels += fmt.Sprintf(`{"acceptedRouteCount":0,"lastStatusChange":"x","localExternalIpAddress":"192.0.2.%d",`+
				`"localPtpIpAddress":"169.254.12.1","remotePtpIpAddress":"169.254.12.2","psk":"aaaaaaaa","status":%q,"statusMessage":"m"}`,
				i+1, a.tunnelStatus)
		}
		state += `,"vpnTunnels":[` + tunnels + `]`
	}
	return fmt.Sprintf(`{"id":"v1","name":"n","updateAvailable":false,"spec":{"name":"n","remoteAsn":65000,`+
		`"remoteIpAddress":"100.100.100.100","remoteNetworks":[],"tunnelConfigs":[{"psk":"aaaaaaaa","ptpCidr":"169.254.12.0/30",`+
		`"rekeyMarginInSeconds":%d,"rekeyFuzz":%d}]},"state":{%s}}`, a.margin, a.fuzz, state)
}

func vpnTestConfig() map[string]any {
	return map[string]any{
		"org_id":            "o",
		"vpc_id":            "c",
		"name":              "n",
		"remote_asn":        65000,
		"remote_ip_address": "100.100.100.100",
		"tunnel_configs":    []any{map[string]any{"psk": "aaaaaaaa", "ptp_cidr": "169.254.12.0/30"}},
	}
}

func newVPNHarness(t *testing.T, answer *vpnTestAnswer) *providerHarness {
	t.Helper()
	return newProviderHarness(t, "anypoint_vpn", 1, func(*http.Request) (int, string) {
		return http.StatusOK, answer.body()
	})
}

func assertEmptyVPNPlan(t *testing.T, p harnessPlan) {
	t.Helper()
	if len(p.Changed) != 0 || len(p.Replace) != 0 {
		t.Fatalf("got %+v", p)
	}
}

func TestVPNSecondPlanIsEmpty(t *testing.T) {
	available := vpnTestAvailable()
	for _, c := range []struct {
		name   string
		answer vpnTestAnswer
	}{
		{"local_asn", vpnTestAnswer{status: "AVAILABLE", localAsn: true}},
		{"vpn_tunnels", vpnTestAnswer{status: "AVAILABLE", tunnels: 1, tunnelStatus: "UP"}},
		{"rekey", vpnTestAnswer{status: "AVAILABLE", margin: vpnTestMargin, fuzz: vpnTestFuzz}},
		{"all", available},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newVPNHarness(t, &c.answer)
			state := h.create(vpnTestConfig())
			assertEmptyVPNPlan(t, h.plan(state, vpnTestConfig()))
		})
	}
}

func TestVPNConfiguredLocalAsnSameAsPlatform(t *testing.T) {
	answer := vpnTestAvailable()
	h := newVPNHarness(t, &answer)
	cfg := vpnTestConfig()
	cfg["local_asn"] = 64512
	state := h.create(cfg)
	assertEmptyVPNPlan(t, h.plan(state, cfg))
}

func TestVPNTunnelStatusChangeIsNotADiff(t *testing.T) {
	answer := vpnTestAvailable()
	answer.tunnelStatus = "DOWN"
	h := newVPNHarness(t, &answer)
	state := h.create(vpnTestConfig())

	answer.tunnelStatus = "UP"
	state, errs := h.refresh(state)
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	assertEmptyVPNPlan(t, h.plan(state, vpnTestConfig()))
}

func TestVPNRefreshErrorKeepsState(t *testing.T) {
	answer := vpnTestAvailable()
	code := http.StatusOK
	h := newProviderHarness(t, "anypoint_vpn", 1, func(*http.Request) (int, string) {
		return code, answer.body()
	})
	state := h.create(vpnTestConfig())

	code = http.StatusInternalServerError
	got, errs := h.refresh(state)
	if len(errs) != 1 || !got.RawEquals(state) {
		t.Fatalf("got errors %v, state %#v", errs, got)
	}
}

// While a new VPN is PENDING the platform has not filled its values yet.
func TestVPNFieldsFilledAfterCreate(t *testing.T) {
	answer := vpnTestAnswer{status: "PENDING"}
	h := newVPNHarness(t, &answer)
	state := h.create(vpnTestConfig())

	answer = vpnTestAnswer{status: "AVAILABLE", localAsn: true, tunnels: 2, tunnelStatus: "UP", margin: 60}
	state, errs := h.refresh(state)
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	assertEmptyVPNPlan(t, h.plan(state, vpnTestConfig()))
}

func TestVPNRealChangeStillReplaces(t *testing.T) {
	answer := vpnTestAvailable()
	h := newVPNHarness(t, &answer)
	state := h.create(vpnTestConfig())

	cfg := vpnTestConfig()
	cfg["remote_asn"] = 65010
	if p := h.plan(state, cfg); !slices.Contains(p.Replace, "remote_asn") {
		t.Fatalf("got %+v", p)
	}
}
