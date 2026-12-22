package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/mulesoft-anypoint/anypoint-client-go/apim_policy"
)

const upstreamIDPolicyPath = "/api/v1/organizations/org-1/environments/env-1/apis/101/policies"

type upstreamIDPolicyResource struct {
	name     string
	resource func() *schema.Resource
	// answer is the policy returned by the API, without the upstreamId key.
	answer string
	config map[string]any
}

func upstreamIDPolicyResources() []upstreamIDPolicyResource {
	answer := func(assetID, assetVersion, cfg string) string {
		return `"id":5,"policyTemplateId":"300","masterOrganizationId":"org-1",` +
			`"audit":{"created":{"date":"2024-01-02T03:04:05Z"},"updated":{"date":"2024-02-03T04:05:06Z"}},` +
			`"order":1,"disabled":false,"groupId":"68ef9520-24e9-4cf2-b2f5-620025690913",` +
			`"assetId":"` + assetID + `","assetVersion":"` + assetVersion + `","configurationData":` + cfg
	}
	config := func(cfg map[string]any) map[string]any {
		return map[string]any{"org_id": "org-1", "env_id": "env-1", "apim_id": "101", "configuration_data": []any{cfg}}
	}
	return []upstreamIDPolicyResource{
		{
			name:     "basic_auth",
			resource: resourceApimInstancePolicyBasicAuth,
			answer:   answer("http-basic-authentication", "1.3.1", `{"username":"user","password":"secret"}`),
			config:   config(map[string]any{"username": "user", "password": "secret"}),
		},
		{
			name:     "client_id_enforcement",
			resource: resourceApimInstancePolicyClientIdEnf,
			answer:   answer("client-id-enforcement", "1.3.2", `{"credentialsOriginHasHttpBasicAuthenticationHeader":"httpBasicAuthenticationHeader"}`),
			config:   config(map[string]any{"credentials_origin_has_http_basic_authentication_header": "httpBasicAuthenticationHeader"}),
		},
		{
			name:     "rate_limiting",
			resource: resourceApimInstancePolicyRateLimiting,
			answer: answer("rate-limiting", "1.4.0", `{"rateLimits":[{"maximumRequests":10,"timePeriodInMilliseconds":1000}],`+
				`"exposeHeaders":false,"clusterizable":true}`),
			config: config(map[string]any{"rate_limits": []any{map[string]any{"maximum_requests": 10, "time_period_in_milliseconds": 1000}}}),
		},
		{
			name:     "message_logging",
			resource: resourceApimInstancePolicyMessageLogging,
			answer: answer("message-logging", "2.0.1", `{"loggingConfiguration":[{"itemName":"default","itemData":`+
				`{"message":"#[attributes.requestPath]","level":"INFO","firstSection":true,"secondSection":false}}]}`),
			config: config(map[string]any{"logging_configuration": []any{map[string]any{"name": "default", "message": "#[attributes.requestPath]"}}}),
		},
		{
			name:     "jwt_validation",
			resource: resourceApimInstancePolicyJwtValidation,
			answer: answer("jwt-validation", "1.3.2", `{"jwtOrigin":"httpBearerAuthenticationHeader","signingMethod":"rsa",`+
				`"signingKeyLength":256,"jwtKeyOrigin":"text","textKey":"public-key"}`),
			config: config(map[string]any{
				"jwt_origin":         "httpBearerAuthenticationHeader",
				"signing_method":     "rsa",
				"signing_key_length": 256,
				"jwt_key_origin":     "text",
				"text_key":           "public-key",
			}),
		},
	}
}

func upstreamIDPolicyMeta(t *testing.T, path, body string) ProviderConfOutput {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Path != path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	cfg := apim_policy.NewConfiguration()
	cfg.Servers = apim_policy.ServerConfigurations{{URL: ts.URL}}
	return ProviderConfOutput{access_token: "x", apimpolicyclient: apim_policy.NewAPIClient(cfg)}
}

func upstreamIDPolicyRead(t *testing.T, r *schema.Resource, raw map[string]any, meta ProviderConfOutput) *schema.ResourceData {
	t.Helper()
	d := schema.TestResourceDataRaw(t, r.Schema, raw)
	if id, ok := raw["id"]; ok {
		d.SetId(id.(string))
	} else {
		d.SetId("5")
	}
	if diags := r.ReadContext(context.Background(), d, meta); diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}
	return d
}

func TestPolicyReadsUpstreamID(t *testing.T) {
	dataRaw := map[string]any{"org_id": "org-1", "env_id": "env-1", "apim_id": "101"}

	t.Run("data_source_policy", func(t *testing.T) {
		meta := upstreamIDPolicyMeta(t, upstreamIDPolicyPath+"/5", `{"id":5,"upstreamId":"upstream-1"}`)
		raw := map[string]any{"org_id": "org-1", "env_id": "env-1", "apim_id": "101", "id": "5"}
		d := upstreamIDPolicyRead(t, dataSourceApimInstancePolicy(), raw, meta)
		if got := d.Get("upstream_id"); got != "upstream-1" {
			t.Errorf("upstream_id = %v, want upstream-1", got)
		}
	})

	t.Run("data_source_policies", func(t *testing.T) {
		meta := upstreamIDPolicyMeta(t, upstreamIDPolicyPath, `[{"id":5,"upstreamId":"upstream-1"},{"id":6}]`)
		d := upstreamIDPolicyRead(t, dataSourceApimInstancePolicies(), dataRaw, meta)
		if got := d.Get("policies.0.upstream_id"); got != "upstream-1" {
			t.Errorf("policies.0.upstream_id = %v, want upstream-1", got)
		}
		if got := d.Get("policies.1.upstream_id"); got != "" {
			t.Errorf("policies.1.upstream_id = %v, want empty", got)
		}
	})

	for _, tc := range upstreamIDPolicyResources() {
		t.Run(tc.name, func(t *testing.T) {
			meta := upstreamIDPolicyMeta(t, upstreamIDPolicyPath+"/5", "{"+tc.answer+`,"upstreamId":"upstream-1"}`)
			d := upstreamIDPolicyRead(t, tc.resource(), tc.config, meta)
			if got := d.Get("upstream_id"); got != "upstream-1" {
				t.Errorf("upstream_id = %v, want upstream-1", got)
			}
		})
		t.Run(tc.name+"_without_upstream_id", func(t *testing.T) {
			meta := upstreamIDPolicyMeta(t, upstreamIDPolicyPath+"/5", "{"+tc.answer+"}")
			d := upstreamIDPolicyRead(t, tc.resource(), tc.config, meta)
			if got := d.Get("upstream_id"); got != "" {
				t.Errorf("upstream_id = %v, want empty", got)
			}
		})
	}
}

func TestPolicyUpstreamIDNoDiff(t *testing.T) {
	for _, tc := range upstreamIDPolicyResources() {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.resource()
			meta := upstreamIDPolicyMeta(t, upstreamIDPolicyPath+"/5", "{"+tc.answer+"}")
			state := upstreamIDPolicyRead(t, r, tc.config, meta).State()
			// A state written by an earlier release has no upstream_id.
			delete(state.Attributes, "upstream_id")

			diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(tc.config), meta)
			if err != nil {
				t.Fatalf("plan returned an error: %v", err)
			}
			if !diff.Empty() {
				t.Errorf("plan is not empty: %#v", diff.Attributes)
			}
		})
	}
}
