package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestApimDataSourceReadsDeployment(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Path != "/api/v1/organizations/org-1/environments/env-1/apis" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"total":2,"assets":[{"id":1,"assetId":"orders-api","apis":[
			{"id":101,"instanceLabel":"deployed","deployment":{
				"audit":{"created":{"date":"2024-01-02T03:04:05Z"},"updated":{"date":"2024-02-03T04:05:06Z"}},
				"id":7,"applicationId":"app-1","applicationName":"orders-app","gatewayVersion":"1.6.0",
				"environmentName":"Sandbox","environmentId":"env-1","targetId":"target-1","targetName":"gw-1",
				"deploymentId":"dep-1","updatedDate":"2024-03-04T05:06:07Z","type":"HY",
				"expectedStatus":"deployed","apiId":101}},
			{"id":102,"instanceLabel":"idle","deployment":null}
		]}]}`))
	}))
	defer ts.Close()

	ds := dataSourceApim()
	d := schema.TestResourceDataRaw(t, ds.Schema, map[string]any{"org_id": "org-1", "env_id": "env-1"})
	diags := ds.ReadContext(context.Background(), d, apimFlexGatewayTestMeta(ts.URL))
	if diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}

	want := map[string]any{
		"deployment_audit_created_date": "2024-01-02T03:04:05Z",
		"deployment_audit_updated_date": "2024-02-03T04:05:06Z",
		"deployment_id":                 "dep-1",
		"deployment_application_id":     "app-1",
		"deployment_application_name":   "orders-app",
		"deployment_gateway_version":    "1.6.0",
		"deployment_environment_name":   "Sandbox",
		"deployment_environment_id":     "env-1",
		"deployment_target_id":          "target-1",
		"deployment_target_name":        "gw-1",
		"deployment_updated_date":       "2024-03-04T05:06:07Z",
		"deployment_type":               "HY",
		"deployment_expected_status":    "deployed",
		"deployment_api_id":             101,
	}
	for k, v := range want {
		if got := d.Get("assets.0.apis.0." + k); got != v {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
	if got := d.Get("assets.0.apis.1.id"); got != 102 {
		t.Errorf("second instance id = %v, want 102", got)
	}
	if got := d.Get("assets.0.apis.1.deployment_id"); got != "" {
		t.Errorf("second instance deployment_id = %v, want empty", got)
	}
}
