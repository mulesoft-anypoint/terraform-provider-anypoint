package anypoint

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"

	application_manager_v2 "github.com/mulesoft-anypoint/anypoint-client-go/application_manager_v2"
)

const task15SettingsPrefix = "target.0.deployment_settings.0."

// task15Deployment is a deployment answer that fills every key the read maps to the state.
// direct holds extra keys placed directly under target.deploymentSettings.
func task15Deployment(t *testing.T, direct map[string]any) []byte {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(`{
		"id": "dep-1", "name": "app-1", "creationDate": 1700000000000, "lastModifiedDate": 1700000001000,
		"desiredVersion": "v-1", "status": "APPLIED", "lastSuccessfulVersion": "v-1",
		"replicas": [{"id": "r-1", "state": "STARTED", "deploymentLocation": "loc", "currentDeploymentVersion": "v-1", "reason": ""}],
		"application": {
			"status": "RUNNING", "desiredState": "STARTED", "vCores": 0.1,
			"ref": {"groupId": "g", "artifactId": "a", "version": "1.0.0", "packaging": "jar"},
			"integrations": {"services": {"objectStoreV2": {"enabled": false}}},
			"configuration": {
				"mule.agent.application.properties.service": {"applicationName": "app-1", "properties": {}, "secureProperties": {}},
				"mule.agent.logging.service": {"artifactName": "app-1", "scopeLoggingConfigurations": [{"scope": "org.example", "logLevel": "INFO"}]},
				"mule.agent.scheduling.service": {"applicationName": "app-1", "schedulers": [{"name": "s", "type": "FixedFrequencyScheduler", "flowName": "f", "enabled": true, "timeUnit": "SECONDS", "frequency": "10", "startDelay": "0", "expression": "", "timeZone": "UTC"}]}
			}
		},
		"target": {
			"provider": "MC", "targetId": "cloudhub-us-east-2", "replicas": 1,
			"deploymentSettings": {
				"clustered": false, "enforceDeployingReplicasAcrossNodes": false, "instanceType": "mule.nano",
				"http": {"inbound": {"publicUrl": "app-1.example.com", "pathRewrite": "", "lastMileSecurity": false, "forwardSslSession": false, "internalUrl": "app-1.internal.example.com", "uniqueId": "u-1"}},
				"jvm": {"args": ""},
				"runtime": {"version": "4.9.0", "releaseChannel": "EDGE", "java": "17"},
				"autoscaling": {"enabled": false, "minReplicas": 1, "maxReplicas": 2},
				"updateStrategy": "rolling",
				"resources": {"cpu": {"limit": "1000m", "reserved": "100m"}, "memory": {"limit": "1000Mi", "reserved": "1000Mi"}, "storage": {"limit": "8Gi", "reserved": "8Gi"}},
				"sidecars": {"anypoint-monitoring": {"image": "img", "resources": {"cpu": {"limit": "50m", "reserved": "0m"}, "memory": {"limit": "50Mi", "reserved": "50Mi"}}}},
				"disableAmLogForwarding": false, "persistentObjectStore": false, "anypointMonitoringScope": "environment",
				"disableExternalLogForwarding": false, "tracingEnabled": false, "generateDefaultPublicUrl": false
			}
		}
	}`), &body); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	settings := body["target"].(map[string]any)["deploymentSettings"].(map[string]any)
	for k, v := range direct {
		settings[k] = v
	}
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return out
}

func task15Meta(t *testing.T, answer *[]byte) ProviderConfOutput {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.Method != http.MethodGet || !strings.HasSuffix(req.URL.Path, "/organizations/org-1/environments/env-1/deployments/dep-1") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(*answer)
	}))
	t.Cleanup(ts.Close)

	cfg := application_manager_v2.NewConfiguration()
	cfg.Servers = application_manager_v2.ServerConfigurations{{URL: ts.URL}}
	return ProviderConfOutput{access_token: "x", appmanagerclient: application_manager_v2.NewAPIClient(cfg)}
}

func task15Read(t *testing.T, r *schema.Resource, direct map[string]any, want map[string]any) {
	t.Helper()
	answer := task15Deployment(t, direct)
	meta := task15Meta(t, &answer)
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{"org_id": "org-1", "env_id": "env-1"})
	d.SetId("dep-1")
	if diags := r.ReadContext(context.Background(), d, meta); diags.HasError() {
		t.Fatalf("read returned errors: %#v", diags)
	}
	for k, v := range want {
		if got := d.Get(task15SettingsPrefix + k); got != v {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
}

var task15DirectKeys = map[string]any{"lastMileSecurity": true, "forwardSslSession": true}

func TestC2SharedSpaceDeploymentRead(t *testing.T) {
	tests := []struct {
		name   string
		direct map[string]any
		want   map[string]any
	}{
		{
			name: "replica spread flag under deployment settings",
			want: map[string]any{"enforce_deploying_replicas_across_nodes": false},
		},
		{
			name:   "tls flags directly under deployment settings",
			direct: task15DirectKeys,
			want:   map[string]any{"last_mile_security": true, "forward_ssl_session": true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			task15Read(t, resourceCloudhub2SharedSpaceDeployment(), tc.direct, tc.want)
		})
	}
}

func TestRtfDeploymentReadSettings(t *testing.T) {
	task15Read(t, resourceRTFDeployment(), task15DirectKeys,
		map[string]any{"last_mile_security": true, "forward_ssl_session": true})
}

// task15Config matches the answer of task15Deployment.
func task15Config(application map[string]any) map[string]any {
	deploymentSettings := map[string]any{
		"runtime":     []any{map[string]any{"version": "4.9.0", "release_channel": "EDGE", "java": "17"}},
		"autoscaling": []any{map[string]any{"enabled": false}},
	}
	app := map[string]any{
		"ref": []any{map[string]any{"group_id": "g", "artifact_id": "a", "version": "1.0.0", "packaging": "jar"}},
		"configuration": []any{map[string]any{
			"mule_agent_app_props_service": []any{map[string]any{}},
		}},
	}
	for k, v := range application {
		app[k] = v
	}
	return map[string]any{
		"org_id": "org-1", "env_id": "env-1", "name": "app-1",
		"application": []any{app},
		"target": []any{map[string]any{
			"target_id":           "cloudhub-us-east-2",
			"deployment_settings": []any{deploymentSettings},
		}},
	}
}

func TestDeploymentSettingsNoDiff(t *testing.T) {
	tests := []struct {
		name     string
		resource *schema.Resource
		config   map[string]any
		added    []string
	}{
		{
			name:     "cloudhub2 shared space",
			resource: resourceCloudhub2SharedSpaceDeployment(),
			config:   task15Config(map[string]any{"vcores": 0.1}),
			added:    []string{"enforce_deploying_replicas_across_nodes", "last_mile_security", "forward_ssl_session"},
		},
		{
			name:     "rtf",
			resource: resourceRTFDeployment(),
			config:   task15Config(nil),
			added:    []string{"last_mile_security", "forward_ssl_session"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			answer := task15Deployment(t, nil)
			meta := task15Meta(t, &answer)
			refresh := func(s *terraform.InstanceState) *terraform.InstanceState {
				out, diags := tc.resource.RefreshWithoutUpgrade(ctx, s, meta)
				if diags.HasError() {
					t.Fatalf("refresh returned errors: %#v", diags)
				}
				return out
			}
			assertNoDiff := func(step string, s *terraform.InstanceState) {
				diff, err := tc.resource.Diff(ctx, s, terraform.NewResourceConfigRaw(tc.config), meta)
				if err != nil {
					t.Fatalf("%s: plan: %v", step, err)
				}
				if diff != nil && !diff.Empty() {
					for k, v := range diff.Attributes {
						t.Errorf("%s: %s: %q => %q", step, k, v.Old, v.New)
					}
					t.Errorf("%s: plan is not empty", step)
				}
			}

			state := refresh(&terraform.InstanceState{ID: "dep-1", Attributes: map[string]string{"id": "dep-1", "org_id": "org-1", "env_id": "env-1"}})
			// A state written before the attributes were declared does not hold them.
			for _, k := range tc.added {
				delete(state.Attributes, task15SettingsPrefix+k)
			}
			assertNoDiff("before refresh", state)

			direct := map[string]any{"enforceDeployingReplicasAcrossNodes": false}
			for k, v := range task15DirectKeys {
				direct[k] = v
			}
			answer = task15Deployment(t, direct)
			state = refresh(state)
			for _, k := range tc.added {
				if _, ok := state.Attributes[task15SettingsPrefix+k]; !ok {
					t.Errorf("after refresh: %s is missing from the state", k)
				}
			}
			assertNoDiff("after refresh", state)
		})
	}
}
