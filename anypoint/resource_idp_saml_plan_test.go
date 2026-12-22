package anypoint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/mulesoft-anypoint/anypoint-client-go/idp"
)

const (
	samlTestIssuer    = "https://idp.example.com"
	samlTestPublicKey = "fake-public-key"
	samlTestSignOn    = "https://sp.example.com/sign-on"
	samlTestSignOut   = "https://sp.example.com/sign-out"

	oidcTestAnswer = `{"provider_id":"p1","name":"n","org_id":"o",` +
		`"type":{"name":"openid","description":"OpenID Connect"},` +
		`"oidc_provider":{"issuer":"https://idp.example.com",` +
		`"urls":{"authorize":"https://idp.example.com/authorize","redirect":"https://sp.example.com/redirect",` +
		`"token":"https://idp.example.com/token","userinfo":"https://idp.example.com/userinfo"},` +
		`"client":{"credentials":{"id":"client-1"},"token_endpoint_auth_methods_supported":["client_secret_basic"]}},` +
		`"service_provider":{"urls":{"sign_on":"https://sp.example.com/sign-on"}},` +
		`"allow_untrusted_certificates":false,"login_disabled":false}`
)

func samlTestAnswer(issuer string) string {
	return fmt.Sprintf(`{"provider_id":"p1","name":"n","org_id":"o","type":{"name":"saml","description":"SAML 2.0"},`+
		`"saml":{"issuer":%q,"audience":"audience.example.com","public_key":[%q],`+
		`"sp_initiated_sso_enabled":true,"idp_initiated_sso_enabled":true,"require_encrypted_saml_assertions":false},`+
		`"service_provider":{"urls":{"sign_on":%q,"sign_out":%q}},"login_disabled":false}`,
		issuer, samlTestPublicKey, samlTestSignOn, samlTestSignOut)
}

func samlTestConfig() map[string]any {
	return map[string]any{
		"org_id":          "o",
		"name":            "n",
		"sp_sign_on_url":  samlTestSignOn,
		"sp_sign_out_url": samlTestSignOut,
		"saml": []any{map[string]any{
			"issuer":     samlTestIssuer,
			"audience":   "audience.example.com",
			"public_key": []any{samlTestPublicKey},
		}},
	}
}

func newSAMLHarness(t *testing.T, answer *string) *providerHarness {
	t.Helper()
	return newProviderHarness(t, "anypoint_idp_saml", 1, func(*http.Request) (int, string) {
		return http.StatusOK, *answer
	})
}

func TestSAMLSecondPlanIsEmpty(t *testing.T) {
	answer := samlTestAnswer(samlTestIssuer)
	h := newSAMLHarness(t, &answer)
	created := h.create(samlTestConfig())
	// An imported state holds only what was read, not what was configured.
	for _, state := range []cty.Value{created, h.importState("o/p1")} {
		if p := h.plan(state, samlTestConfig()); len(p.Changed) != 0 || len(p.Replace) != 0 {
			t.Fatalf("got %+v", p)
		}
	}
}

func TestSAMLDriftIsDetected(t *testing.T) {
	answer := samlTestAnswer(samlTestIssuer)
	h := newSAMLHarness(t, &answer)
	state := h.create(samlTestConfig())

	const drifted = "https://other.example.com"
	answer = samlTestAnswer(drifted)
	state, errs := h.refresh(state)
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	// An emptied block is also a change of "saml": check what was read.
	blocks := state.GetAttr("saml").AsValueSlice()
	if len(blocks) != 1 || blocks[0].GetAttr("issuer").AsString() != drifted {
		t.Fatalf("saml block not read: %#v", blocks)
	}
	if p := h.plan(state, samlTestConfig()); !slices.Equal(p.Changed, []string{"saml"}) {
		t.Fatalf("got %+v", p)
	}
}

func TestSAMLReadOfOIDCProviderFails(t *testing.T) {
	answer := oidcTestAnswer
	newSAMLHarness(t, &answer) // replaces the transport
	d := resourceSAML().TestResourceData()
	d.SetId("p1")
	for name, value := range samlTestConfig() {
		if err := d.Set(name, value); err != nil {
			t.Fatal(err)
		}
	}

	// refresh of the harness returns the prior state on an error, so only a
	// direct call shows whether Read empties the block.
	diags := resourceSAMLRead(context.Background(), d, newProviderConfOutput("tok", 1))
	const want = "Unable to set IDP p1 in org o"
	if len(diags) == 0 || !strings.HasPrefix(diags[0].Summary, want) {
		t.Errorf("got %+v, want an error %q", diags, want)
	}
	if blocks := d.Get("saml").([]any); len(blocks) != 1 {
		t.Errorf("the saml block is lost: %v", blocks)
	}
}

func TestIDPDataSourceSAMLBlock(t *testing.T) {
	var res idp.Idp
	if err := json.Unmarshal([]byte(samlTestAnswer(samlTestIssuer)), &res); err != nil {
		t.Fatal(err)
	}
	d := dataSourceIDP().TestResourceData()
	if err := setIDPAttributesToResourceData(d, flattenSAMLData(res.SamlProviderGet)); err != nil {
		t.Fatal(err)
	}

	blocks := d.Get("saml").(interface{ List() []any }).List()
	if len(blocks) != 1 || blocks[0].(map[string]any)["issuer"] != samlTestIssuer {
		t.Fatalf("got %v", blocks)
	}
}

func TestIDPDataSourceOIDCBlock(t *testing.T) {
	var res idp.Idp
	if err := json.Unmarshal([]byte(oidcTestAnswer), &res); err != nil {
		t.Fatal(err)
	}
	d := dataSourceIDP().TestResourceData()
	if err := setIDPAttributesToResourceData(d, flattenOIDCData(res.OpenIDProviderGet)); err != nil {
		t.Fatal(err)
	}

	if blocks := d.Get("oidc_provider").(interface{ List() []any }).List(); len(blocks) != 1 {
		t.Fatalf("got %v", blocks)
	}
}

func TestOIDCReadStillWorks(t *testing.T) {
	h := newProviderHarness(t, "anypoint_idp_oidc", 1, func(*http.Request) (int, string) {
		return http.StatusOK, oidcTestAnswer
	})
	state := h.importState("o/p1")

	got, errs := h.refresh(state)
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	if got.GetAttr("oidc_provider").LengthInt() != 1 {
		t.Fatalf("no oidc_provider block: %#v", got)
	}
}
