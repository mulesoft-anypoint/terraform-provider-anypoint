package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestDataSourceApimInstanceRead_IdIsDecimal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(req.URL.Path, "/apis/21320445") {
			_, _ = w.Write([]byte(`{"id":21320445,"organizationId":"org","environmentId":"env"}`))
			return
		}
		_, _ = w.Write([]byte(`{"upstreams":[],"total":0}`))
	}))
	defer ts.Close()

	d := schema.TestResourceDataRaw(t, dataSourceApimInstance().Schema, map[string]any{"org_id": "org", "env_id": "env", "id": "21320445"})
	diags := dataSourceApimInstanceRead(context.Background(), d, apimFlexGatewayTestMeta(ts.URL))
	if diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}
	if d.Id() != "21320445" {
		t.Errorf("id = %q, want %q", d.Id(), "21320445")
	}
}
