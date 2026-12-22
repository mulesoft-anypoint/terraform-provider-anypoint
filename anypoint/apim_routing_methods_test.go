package anypoint

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"

	apim "github.com/mulesoft-anypoint/anypoint-client-go/apim"
)

func apimRoutingFromJSON(t *testing.T, raw string) *apim.Routing {
	t.Helper()
	var routing apim.Routing
	if err := json.Unmarshal([]byte(raw), &routing); err != nil {
		t.Fatalf("unmarshal routing: %v", err)
	}
	return &routing
}

func flattenedApimRule(t *testing.T, raw string) map[string]any {
	t.Helper()
	item := flattenApimRouting(apimRoutingFromJSON(t, raw))
	rules, ok := item["rules"].([]any)
	if !ok || len(rules) != 1 {
		t.Fatalf("expected one rule, got %#v", item["rules"])
	}
	return rules[0].(map[string]any)
}

func TestFlattenApimRouting_EmptyMethodsOmitted(t *testing.T) {
	rule := flattenedApimRule(t, `{"label":"r","rules":{"methods":"","path":"/r1"}}`)
	if v, ok := rule["methods"]; ok {
		t.Errorf("methods must be omitted when empty, got %#v", v)
	}
	if rule["path"] != "/r1" {
		t.Errorf("path = %#v, want \"/r1\"", rule["path"])
	}
}

func TestFlattenApimRouting_MethodsSplitAndSorted(t *testing.T) {
	rule := flattenedApimRule(t, `{"label":"r","rules":{"methods":"POST|GET"}}`)
	if want := []string{"GET", "POST"}; !reflect.DeepEqual(rule["methods"], want) {
		t.Errorf("methods = %#v, want %#v", rule["methods"], want)
	}
}

func TestApimFlexGatewayDiff_RouteWithoutMethodsNoDiff(t *testing.T) {
	r := resourceApimFlexGateway()
	raw := apimFlexGatewayBaseRaw("1.0.0")
	raw["routing"] = []any{
		map[string]any{
			"label":     "r",
			"upstreams": []any{map[string]any{"label": "u", "weight": 100}},
			"rules":     []any{map[string]any{"path": "/r1"}},
		},
	}
	old := schema.TestResourceDataRaw(t, r.Schema, raw)
	old.SetId("1")
	// the read matches routing upstreams to declared upstreams by id
	if err := old.Set("upstreams", []any{map[string]any{"id": "up1", "label": "u", "uri": "https://example.com"}}); err != nil {
		t.Fatalf("set upstreams: %v", err)
	}

	var details apim.ApimInstanceDetails
	resp := `{"id":1,"routing":[{"label":"r","upstreams":[{"id":"up1","weight":100}],"rules":{"methods":"","path":"/r1"}}]}`
	if err := json.Unmarshal([]byte(resp), &details); err != nil {
		t.Fatalf("unmarshal details: %v", err)
	}
	if err := setApimFlexGatewayAttributesToResourceData(old, flattenApimInstanceDetails(&details)); err != nil {
		t.Fatalf("set attributes: %v", err)
	}

	diff, err := r.Diff(context.Background(), old.State(), terraform.NewResourceConfigRaw(raw), nil)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	if diff == nil {
		return
	}
	// Diff also lists unchanged set entries and the computed upstream id, for any route
	for k, v := range diff.Attributes {
		changed := v.NewRemoved || (!v.NewComputed && v.Old != v.New)
		if strings.HasPrefix(k, "routing") && changed {
			t.Errorf("route without methods must not produce a diff, got %q: %#v", k, v)
		}
	}
}
