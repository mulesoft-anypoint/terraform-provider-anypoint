package anypoint

import (
	"context"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// apimFlexGatewayEmptyVersion asks the helpers for an explicit "" in the configuration.
const apimFlexGatewayEmptyVersion = "<empty>"

// apimFlexGatewayVersionDiff plans a description change over a state holding
// oldVersion. An empty newVersion leaves the argument out of the configuration.
func apimFlexGatewayVersionDiff(t *testing.T, oldVersion, newVersion string) (*terraform.InstanceState, *terraform.InstanceDiff) {
	t.Helper()
	r := resourceApimFlexGateway()
	old := schema.TestResourceDataRaw(t, r.Schema, apimFlexGatewayRawWith("1.0.0", map[string]any{
		"description":                "a",
		"deployment_gateway_version": oldVersion,
	}))
	old.SetId("1")
	state := old.State()
	extra := map[string]any{"description": "b"}
	switch newVersion {
	case "":
	case apimFlexGatewayEmptyVersion:
		extra["deployment_gateway_version"] = ""
	default:
		extra["deployment_gateway_version"] = newVersion
	}
	diff, err := r.Diff(context.Background(), state, apimFlexGatewayDiffConfig("1.0.0", extra), nil)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	if diff == nil {
		t.Fatal("expected a non-empty diff")
	}
	return state, diff
}

// apimFlexGatewayVersionChangeData is the ResourceData Update receives for
// apimFlexGatewayVersionDiff, with the raw configuration the SDK would attach.
func apimFlexGatewayVersionChangeData(t *testing.T, oldVersion, newVersion string) *schema.ResourceData {
	t.Helper()
	state, diff := apimFlexGatewayVersionDiff(t, oldVersion, newVersion)
	configured := cty.NullVal(cty.String)
	switch newVersion {
	case "":
	case apimFlexGatewayEmptyVersion:
		configured = cty.StringVal("")
	default:
		configured = cty.StringVal(newVersion)
	}
	diff.RawConfig = cty.ObjectVal(map[string]cty.Value{"deployment_gateway_version": configured})
	d, err := schema.InternalMap(resourceApimFlexGateway().Schema).Data(state, diff)
	if err != nil {
		t.Fatalf("data: %v", err)
	}
	return d
}

func apimFlexGatewayPatchedVersion(t *testing.T, d *schema.ResourceData) any {
	t.Helper()
	patch, err := newApimFlexGatewayPatchBody(d)
	if err != nil {
		t.Fatalf("patch body: %v", err)
	}
	body := apimPatchJSON(t, patch)
	deployment, ok := body["deployment"].(map[string]any)
	if !ok {
		t.Fatalf("patch body must contain a deployment object, got %#v", body)
	}
	return deployment["gatewayVersion"]
}

func TestApimFlexGatewayDiff_UnsetVersionNoDiff(t *testing.T) {
	_, diff := apimFlexGatewayVersionDiff(t, "1.14.4", "")
	if attr, ok := diff.Attributes["deployment_gateway_version"]; ok {
		t.Errorf("unset version must not be planned, got %#v", attr)
	}
}

func TestApimFlexGatewayDiff_ChangedVersionIsPlanned(t *testing.T) {
	_, diff := apimFlexGatewayVersionDiff(t, "1.14.4", "1.15.0")
	attr, ok := diff.Attributes["deployment_gateway_version"]
	if !ok {
		t.Fatal("changed version must be planned")
	}
	if attr.Old != "1.14.4" || attr.New != "1.15.0" {
		t.Errorf("diff = %q -> %q, want 1.14.4 -> 1.15.0", attr.Old, attr.New)
	}
}

func TestApimFlexGatewayPatchBody_UnsetVersionSendsEmpty(t *testing.T) {
	got := apimFlexGatewayPatchedVersion(t, apimFlexGatewayVersionChangeData(t, "1.14.4", ""))
	if got != "" {
		t.Errorf("gatewayVersion = %#v, want empty string", got)
	}
}

func TestApimFlexGatewayPatchBody_EmptyVersionSendsEmpty(t *testing.T) {
	_, diff := apimFlexGatewayVersionDiff(t, "1.14.4", apimFlexGatewayEmptyVersion)
	if attr, ok := diff.Attributes["deployment_gateway_version"]; ok {
		t.Errorf("empty version must not be planned, got %#v", attr)
	}
	got := apimFlexGatewayPatchedVersion(t, apimFlexGatewayVersionChangeData(t, "1.14.4", apimFlexGatewayEmptyVersion))
	if got != "" {
		t.Errorf("gatewayVersion = %#v, want empty string", got)
	}
}

func TestApimFlexGatewayPatchBody_ConfiguredVersionIsSent(t *testing.T) {
	got := apimFlexGatewayPatchedVersion(t, apimFlexGatewayVersionChangeData(t, "1.14.4", "1.15.0"))
	if got != "1.15.0" {
		t.Errorf("gatewayVersion = %#v, want 1.15.0", got)
	}
}

func TestNewApimFlexGatewayPostBody_UnsetVersionSendsEmpty(t *testing.T) {
	d := schema.TestResourceDataRaw(t, resourceApimFlexGateway().Schema, apimFlexGatewayBaseRaw("1.0.0"))
	deployment, ok := newApimFlexGatewayPostBody(d).GetDeploymentOk()
	if !ok {
		t.Fatal("post body must contain a deployment")
	}
	if got, set := deployment.GetGatewayVersionOk(); !set || *got != "" {
		t.Errorf("gatewayVersion = %v (set %t), want empty string", got, set)
	}
}
