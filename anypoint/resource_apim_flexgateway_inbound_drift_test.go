package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	apim "github.com/mulesoft-anypoint/anypoint-client-go/apim"
	"github.com/mulesoft-anypoint/anypoint-client-go/apim_upstream"
)

func TestApimTlsContextsIsExplicitNull(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"endpoint":{"tlsContexts":null}}`, true},
		{`{"endpoint":{}}`, false},
		{`{"endpoint":{"tlsContexts":{}}}`, false},
		{`{"endpoint":null}`, false},
		{`{}`, false},
		{"not json", false},
	} {
		if got := apimTlsContextsIsExplicitNull([]byte(tc.body)); got != tc.want {
			t.Errorf("apimTlsContextsIsExplicitNull(%s) = %v, want %v", tc.body, got, tc.want)
		}
	}
}

// apimFlexGatewayInboundAfterRead refreshes a state that declares an inbound
// context against an instance with the given endpoint JSON, and returns the
// number of inbound entries left in state.
func apimFlexGatewayInboundAfterRead(t *testing.T, serverIndex int, endpoint string) int {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(req.URL.Path, "/apis/1") {
			_, _ = w.Write([]byte(`{"id":1,"organizationId":"org","environmentId":"env","endpoint":` + endpoint + `}`))
			return
		}
		_, _ = w.Write([]byte(`{"upstreams":[],"total":0}`))
	}))
	defer ts.Close()

	// one server entry per control plane: us, eu, gov
	apimCfg := apim.NewConfiguration()
	apimCfg.Servers = apim.ServerConfigurations{{URL: ts.URL}, {URL: ts.URL}, {URL: ts.URL}}
	upstreamCfg := apim_upstream.NewConfiguration()
	upstreamCfg.Servers = apim_upstream.ServerConfigurations{{URL: ts.URL}, {URL: ts.URL}, {URL: ts.URL}}
	meta := ProviderConfOutput{
		access_token:       "x",
		server_index:       serverIndex,
		apimclient:         apim.NewAPIClient(apimCfg),
		apimupstreamclient: apim_upstream.NewAPIClient(upstreamCfg),
	}

	d := schema.TestResourceDataRaw(t, resourceApimFlexGateway().Schema,
		apimFlexGatewayRawWith("1.0.0", map[string]any{"endpoint_tls_inbound_context": apimFlexGatewayInboundFixture}))
	d.SetId("1")
	if diags := resourceApimFlexGatewayRead(context.Background(), d, meta); diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}
	return d.Get("endpoint_tls_inbound_context").(*schema.Set).Len()
}

func TestApimFlexGatewayRead_ExplicitNullClearsInbound(t *testing.T) {
	if n := apimFlexGatewayInboundAfterRead(t, 0, `{"id":1,"tlsContexts":null}`); n != 0 {
		t.Errorf("explicit null tlsContexts must clear inbound, got %d entries", n)
	}
}

func TestApimFlexGatewayRead_AbsentKeepsInbound(t *testing.T) {
	if n := apimFlexGatewayInboundAfterRead(t, 0, `{"id":1}`); n != 1 {
		t.Errorf("absent tlsContexts must keep the declared inbound, got %d entries", n)
	}
}

// Only the US control plane is known to send null for "no TLS context".
func TestApimFlexGatewayRead_ExplicitNullKeepsInboundOutsideUS(t *testing.T) {
	for name, serverIndex := range map[string]int{"eu": 1, "gov": 2} {
		t.Run(name, func(t *testing.T) {
			if n := apimFlexGatewayInboundAfterRead(t, serverIndex, `{"id":1,"tlsContexts":null}`); n != 1 {
				t.Errorf("server index %d must keep the declared inbound, got %d entries", serverIndex, n)
			}
		})
	}
}
