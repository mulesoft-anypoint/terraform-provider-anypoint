package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/mulesoft-anypoint/anypoint-client-go/rolegroup"
)

func TestRolegroupDataSourceRead(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Path != "/organizations/org-1/rolegroups/rg-1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"role_group_id":"rg-1","name":"Operators","external_names":["ops"],"description":"Operators group","org_id":"org-1","editable":true,"created_at":"2024-01-02T03:04:05Z","updated_at":"2024-02-03T04:05:06Z","user_count":3}`))
	}))
	defer ts.Close()

	cfg := rolegroup.NewConfiguration()
	cfg.Servers = rolegroup.ServerConfigurations{{URL: ts.URL}}
	meta := ProviderConfOutput{access_token: "x", rolegroupclient: rolegroup.NewAPIClient(cfg)}

	ds := dataSourceRoleGroup()
	d := schema.TestResourceDataRaw(t, ds.Schema, map[string]any{"org_id": "org-1", "id": "rg-1"})
	diags := ds.ReadContext(context.Background(), d, meta)
	if diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}

	want := map[string]any{
		"role_group_id": "rg-1",
		"name":          "Operators",
		"org_id":        "org-1",
		"editable":      true,
		"created_at":    "2024-01-02T03:04:05Z",
		"updated_at":    "2024-02-03T04:05:06Z",
	}
	for k, v := range want {
		if got := d.Get(k); got != v {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
}
