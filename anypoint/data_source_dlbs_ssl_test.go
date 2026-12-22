package anypoint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/mulesoft-anypoint/anypoint-client-go/dlb"
)

func TestDlbsDataSourceReadsSSLEndpoints(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Path != "/organizations/org-1/vpcs/vpc-1/loadbalancers" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"total":2,"data":[
			{"id":"dlb-1","name":"with-client-cert","sslEndpoints":[{"publicKeyCN":"a.example.com","verifyClientMode":"on",
				"clientCertLabel":"ca.pem","clientCertDigest":"digest-1","clientCertCN":"ca.example.com",
				"revocationListLabel":"crl.pem","revocationListDigest":"digest-2"}]},
			{"id":"dlb-2","name":"without-client-cert","sslEndpoints":[{"publicKeyCN":"b.example.com","verifyClientMode":"off"}]}
		]}`))
	}))
	defer ts.Close()

	cfg := dlb.NewConfiguration()
	cfg.Servers = dlb.ServerConfigurations{{URL: ts.URL}}
	meta := ProviderConfOutput{access_token: "x", dlbclient: dlb.NewAPIClient(cfg)}

	ds := dataSourceDLBs()
	d := schema.TestResourceDataRaw(t, ds.Schema, map[string]any{"org_id": "org-1", "vpc_id": "vpc-1"})
	diags := ds.ReadContext(context.Background(), d, meta)
	if diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}

	cases := []map[string]any{
		{
			"public_key_cn":          "a.example.com",
			"client_cert_label":      "ca.pem",
			"client_cert_digest":     "digest-1",
			"client_cert_cn":         "ca.example.com",
			"revocation_list_label":  "crl.pem",
			"revocation_list_digest": "digest-2",
		},
		{
			"public_key_cn":          "b.example.com",
			"client_cert_label":      "",
			"client_cert_digest":     "",
			"client_cert_cn":         "",
			"revocation_list_label":  "",
			"revocation_list_digest": "",
		},
	}
	for i, want := range cases {
		key := fmt.Sprintf("dlbs.%d.ssl_endpoints", i)
		endpoints := d.Get(key).(*schema.Set).List()
		if len(endpoints) != 1 {
			t.Fatalf("%s has %d entries, want 1", key, len(endpoints))
		}
		got := endpoints[0].(map[string]any)
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %v, want %v", key, k, got[k], v)
			}
		}
	}
}
