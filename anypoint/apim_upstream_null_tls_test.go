package anypoint

import (
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/mulesoft-anypoint/anypoint-client-go/apim_upstream"
)

func TestFlattenApimUpstreamTLSContext(t *testing.T) {
	const previous = `,"tlsContext":{"secretGroupId":"old-sg","tlsContextId":"old-tls"}`

	tests := []struct {
		name       string
		tlsContext string // JSON appended to the upstream object
		wantItems  int
		wantSg     string
		wantTls    string
	}{
		{name: "key absent"},
		{name: "null", tlsContext: `,"tlsContext":null`},
		{name: "empty object", tlsContext: `,"tlsContext":{}`},
		{name: "null ids", tlsContext: `,"tlsContext":{"secretGroupId":null,"tlsContextId":null}`},
		{name: "empty ids", tlsContext: `,"tlsContext":{"secretGroupId":"","tlsContextId":""}`},
		{name: "both ids", tlsContext: `,"tlsContext":{"secretGroupId":"sg","tlsContextId":"tls"}`, wantItems: 1, wantSg: "sg", wantTls: "tls"},
		{name: "secret group id only", tlsContext: `,"tlsContext":{"secretGroupId":"sg"}`, wantItems: 1, wantSg: "sg"},
		{name: "tls context id only", tlsContext: `,"tlsContext":{"tlsContextId":"tls"}`, wantItems: 1, wantTls: "tls"},
	}

	targets := []struct {
		name     string
		resource *schema.Resource
	}{
		{name: "flex gateway resource", resource: resourceApimFlexGateway()},
		{name: "upstreams data source", resource: dataSourceApimInstanceUpstreams()},
		{name: "instance data source", resource: dataSourceApimInstance()},
	}

	decode := func(t *testing.T, tlsContext string) *apim_upstream.UpstreamDetails {
		t.Helper()
		var upstream apim_upstream.UpstreamDetails
		body := `{"id":"a","label":"u","uri":"https://u.example"` + tlsContext + `}`
		if err := json.Unmarshal([]byte(body), &upstream); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		return &upstream
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			flat := flattenApimUpstream(decode(t, tc.tlsContext))
			if _, ok := flat["tls_context"]; ok != (tc.wantItems > 0) {
				t.Errorf("tls_context key present = %v, want %v", ok, tc.wantItems > 0)
			}
			for _, target := range targets {
				// the state already holds a tls_context that the new answer must replace
				prior := target.resource.TestResourceData()
				prior.SetId("x")
				if err := prior.Set("upstreams", []any{flattenApimUpstream(decode(t, previous))}); err != nil {
					t.Fatalf("%s: set prior upstreams: %v", target.name, err)
				}
				d := target.resource.Data(prior.State())
				if err := d.Set("upstreams", []any{flat}); err != nil {
					t.Fatalf("%s: set upstreams: %v", target.name, err)
				}
				items := target.resource.Data(d.State()).Get("upstreams.0.tls_context").(*schema.Set).List()
				if len(items) != tc.wantItems {
					t.Fatalf("%s: tls_context has %d items, want %d: %v", target.name, len(items), tc.wantItems, items)
				}
				if tc.wantItems == 0 {
					continue
				}
				item := items[0].(map[string]any)
				if item["secret_group_id"] != tc.wantSg || item["tls_context_id"] != tc.wantTls {
					t.Errorf("%s: ids = %q, %q, want %q, %q", target.name, item["secret_group_id"], item["tls_context_id"], tc.wantSg, tc.wantTls)
				}
			}
		})
	}
}
