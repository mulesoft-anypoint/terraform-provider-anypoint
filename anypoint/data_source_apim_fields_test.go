package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestApimDataSourceReadsInstanceFields(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total":3,"assets":[{"id":1,"apis":[
			{"id":11,"deployment":null,"pinned":true,"activeContractsCount":3,"autodiscoveryInstanceName":"v1:11"},
			{"id":12,"deployment":null},
			{"id":13,"deployment":null,"pinned":null,"activeContractsCount":null,"autodiscoveryInstanceName":null}
		]}]}`))
	}))
	defer ts.Close()

	d := schema.TestResourceDataRaw(t, dataSourceApim().Schema, map[string]any{"org_id": "org", "env_id": "env"})
	diags := dataSourceApimRead(context.Background(), d, apimFlexGatewayTestMeta(ts.URL))
	if diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}

	want := []struct {
		id        int
		pinned    bool
		contracts int
		name      string
	}{
		{11, true, 3, "v1:11"},
		{12, false, 0, ""},
		{13, false, 0, ""},
	}
	apis, _ := d.Get("assets.0.apis").([]any)
	if len(apis) != len(want) {
		t.Fatalf("got %d apis, want %d", len(apis), len(want))
	}
	for i, w := range want {
		api := apis[i].(map[string]any)
		for key, value := range map[string]any{
			"id":                          w.id,
			"pinned":                      w.pinned,
			"active_contracts_count":      w.contracts,
			"autodiscovery_instance_name": w.name,
		} {
			if api[key] != value {
				t.Errorf("apis[%d].%s = %v, want %v", i, key, api[key], value)
			}
		}
	}
}
