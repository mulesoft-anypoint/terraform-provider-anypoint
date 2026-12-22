package anypoint

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

type flexUpdateCall struct {
	Method string
	Path   string // from "/apis/" on
	Body   map[string]any
}

func (c flexUpdateCall) String() string { return c.Method + " " + c.Path }

// flexUpdateMock is a stateful platform for the Update tests. It stores upstreams
// and routing and records the mutating calls in order.
type flexUpdateMock struct {
	*httptest.Server
	mu        sync.Mutex
	upstreams []map[string]any // in creation order
	routing   []any            // as last stored, in the API format
	calls     []flexUpdateCall
	created   int
	fail      func(flexUpdateCall) bool // a matching call answers 500
}

func (s *flexUpdateMock) add(id string, label, uri any) {
	s.created++
	s.upstreams = append(s.upstreams, map[string]any{
		"id": id, "label": label, "uri": uri,
		"audit": map[string]any{"created": map[string]any{"date": fmt.Sprintf("2026-01-01T00:00:%02dZ", s.created)}},
	})
}

func (s *flexUpdateMock) upstream(id any) map[string]any {
	for _, u := range s.upstreams {
		if u["id"] == id {
			return u
		}
	}
	return nil
}

func (s *flexUpdateMock) routedIDs() []any {
	var ids []any
	for _, r := range s.routing {
		for _, u := range r.(map[string]any)["upstreams"].([]any) {
			ids = append(ids, u.(map[string]any)["id"])
		}
	}
	return ids
}

func (s *flexUpdateMock) sequence() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.calls))
	for i, c := range s.calls {
		out[i] = c.String()
	}
	return out
}

func (s *flexUpdateMock) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path[strings.Index(r.URL.Path, "/apis/"):]
	var body map[string]any
	if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}
	call := flexUpdateCall{Method: r.Method, Path: path, Body: body}
	if r.Method != http.MethodGet {
		s.calls = append(s.calls, call)
	}
	if s.fail != nil && s.fail(call) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"chosen failure"}`))
		return
	}
	id := strings.TrimPrefix(path, "/apis/1/upstreams/")
	switch {
	case path == "/apis/1/upstreams" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"total": len(s.upstreams), "upstreams": s.upstreams})
	case path == "/apis/1/upstreams" && r.Method == http.MethodPost:
		s.add(fmt.Sprintf("n%d", s.created), body["label"], body["uri"])
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{}"))
	case id != path && r.Method == http.MethodPatch:
		u := s.upstream(id)
		u["label"], u["uri"] = body["label"], body["uri"]
		_, _ = w.Write([]byte("{}"))
	case id != path && r.Method == http.MethodDelete:
		if slices.Contains(s.routedIDs(), any(id)) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"Upstream referenced in API instance routing cannot be deleted"}`))
			return
		}
		s.upstreams = slices.DeleteFunc(s.upstreams, func(u map[string]any) bool { return u["id"] == id })
		w.WriteHeader(http.StatusNoContent)
	case path == "/apis/1" && r.Method == http.MethodPatch:
		if routing, ok := body["routing"].([]any); ok {
			previous := s.routing
			s.routing = routing
			for _, id := range s.routedIDs() {
				if s.upstream(id) == nil {
					s.routing = previous
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"message":"routing references a missing or unknown upstream"}`))
					return
				}
			}
		}
		_, _ = w.Write([]byte("{}"))
	case path == "/apis/1" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 1, "groupId": "grp", "assetId": "asset", "assetVersion": "1.0.0", "routing": s.routing,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func flexUpstream(label string) map[string]any {
	return map[string]any{"label": label, "uri": "https://" + label + ".example"}
}

func flexRoute(label, upstream string) map[string]any {
	return map[string]any{
		"label":     label,
		"upstreams": []any{map[string]any{"label": upstream, "weight": 100}},
		"rules":     []any{map[string]any{"methods": []any{"GET"}, "path": "/" + label}},
	}
}

// flexUpdateScenario holds upstreams u (id a) and v (id b) in state and on the
// mock, and returns the ResourceData Update receives for the new configuration.
// An empty version leaves deployment_gateway_version out of the configuration.
func flexUpdateScenario(t *testing.T, oldRoutes, newUps, newRoutes []any, version string) (*flexUpdateMock, *schema.ResourceData, map[string]any) {
	t.Helper()
	s := &flexUpdateMock{}
	s.add("a", "u", "https://u.example")
	s.add("b", "v", "https://v.example")
	ids := map[string]string{"u": "a", "v": "b"}

	stateRoutes := make([]any, len(oldRoutes))
	for i, item := range oldRoutes {
		route := item.(map[string]any)
		up := route["upstreams"].([]any)[0].(map[string]any)
		label := up["label"].(string)
		stateRoutes[i] = map[string]any{
			"label":     route["label"],
			"upstreams": []any{map[string]any{"label": label, "weight": 100, "id": ids[label]}},
			"rules":     route["rules"],
		}
		s.routing = append(s.routing, map[string]any{
			"label":     route["label"],
			"upstreams": []any{map[string]any{"id": ids[label], "weight": 100}},
			"rules":     map[string]any{"methods": "GET", "path": "/" + route["label"].(string)},
		})
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)

	// the state always holds a version, so only the configuration decides what is sent
	oldRaw := map[string]any{"deployment_gateway_version": "1.14.4"}
	newRaw := map[string]any{"upstreams": newUps, "routing": newRoutes}
	configured := cty.NullVal(cty.String)
	if version != "" {
		newRaw["deployment_gateway_version"] = version
		configured = cty.StringVal(version)
	}
	r := resourceApimFlexGateway()
	old := schema.TestResourceDataRaw(t, r.Schema, apimFlexGatewayRawWith("1.0.0", oldRaw))
	old.SetId("1")
	if err := old.Set("upstreams", []any{
		map[string]any{"id": "a", "label": "u", "uri": "https://u.example"},
		map[string]any{"id": "b", "label": "v", "uri": "https://v.example"},
	}); err != nil {
		t.Fatalf("set upstreams: %v", err)
	}
	if err := old.Set("routing", stateRoutes); err != nil {
		t.Fatalf("set routing: %v", err)
	}
	state := old.State()
	raw := apimFlexGatewayRawWith("1.0.0", newRaw)
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(raw), nil)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	diff.RawConfig = cty.ObjectVal(map[string]cty.Value{"deployment_gateway_version": configured})
	d, err := schema.InternalMap(r.Schema).Data(state, diff)
	if err != nil {
		t.Fatalf("data: %v", err)
	}
	return s, d, raw
}

func flexUpdate(s *flexUpdateMock, d *schema.ResourceData) diag.Diagnostics {
	return resourceApimFlexGatewayUpdate(context.Background(), d, apimFlexGatewayTestMeta(s.URL))
}

func TestApimFlexGatewayUpdate_RoutesReachConfiguredUpstream(t *testing.T) {
	u, v, w, x := flexUpstream("u"), flexUpstream("v"), flexUpstream("w"), flexUpstream("x")
	both := []any{flexRoute("r1", "u"), flexRoute("r2", "v")}
	onlyV := []any{flexRoute("r2", "v")}
	cases := []struct {
		name                         string
		oldRoutes, newUps, newRoutes []any
	}{
		{"append", both, []any{u, v, w}, both},
		{"swap", both, []any{v, u}, both},
		{"insert first", both, []any{w, u, v}, both},
		{"remove u and r1", both, []any{v}, onlyV},
		{"remove unrouted u", onlyV, []any{v}, onlyV},
		{"rename v with its route", both, []any{u, x}, []any{flexRoute("r1", "u"), flexRoute("r2", "x")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, d, raw := flexUpdateScenario(t, c.oldRoutes, c.newUps, c.newRoutes, "")
			if diags := flexUpdate(s, d); len(diags) != 0 {
				t.Errorf("unexpected diagnostics:\n%s", diagsText(diags))
			}

			if len(s.routing) != len(c.newRoutes) {
				t.Fatalf("routes on the platform = %d, want %d", len(s.routing), len(c.newRoutes))
			}
			uris := map[any]any{}
			for _, item := range c.newUps {
				up := item.(map[string]any)
				uris[up["label"]] = up["uri"]
			}
			want := map[any]any{}
			for _, item := range c.newRoutes {
				route := item.(map[string]any)
				want[route["label"]] = route["upstreams"].([]any)[0].(map[string]any)["label"]
			}
			for _, item := range s.routing {
				route := item.(map[string]any)
				id := route["upstreams"].([]any)[0].(map[string]any)["id"]
				up := s.upstream(id)
				if up == nil {
					t.Errorf("route %v points to the missing upstream %v", route["label"], id)
					continue
				}
				label := want[route["label"]]
				if up["label"] != label || up["uri"] != uris[label] {
					t.Errorf("route %v reaches %v (%v), want %v (%v)", route["label"], up["label"], up["uri"], label, uris[label])
				}
			}

			diff, err := resourceApimFlexGateway().Diff(context.Background(), d.State(), terraform.NewResourceConfigRaw(raw), nil)
			if err != nil {
				t.Fatalf("diff: %v", err)
			}
			if diff == nil {
				return
			}
			for name, a := range diff.Attributes {
				// the audit maps are always known after apply; the SDK also lists unchanged set entries, a real routing change alters the set hash and still shows
				if a.NewComputed && (name == "audit.%" || name == "endpoint_audit.%") {
					continue
				}
				if a.NewRemoved || a.NewComputed || a.Old != a.New {
					t.Errorf("plan is not clean: %s %q -> %q removed=%t", name, a.Old, a.New, a.NewRemoved)
				}
			}
		})
	}
}

func TestApimFlexGatewayPatchBody_UpstreamEditResendsRoutingUnchanged(t *testing.T) {
	routes := func(withIDs bool) []any {
		a := map[string]any{"label": "u", "weight": 30}
		b := map[string]any{"label": "v", "weight": 70}
		if withIDs {
			a["id"], b["id"] = "a", "b"
		}
		return []any{map[string]any{
			"label":     "r1",
			"upstreams": []any{a, b},
			"rules": []any{map[string]any{
				"methods": []any{"GET"}, "host": "api.example", "path": "/r1",
				"headers": map[string]any{"x-env": "dev"},
			}},
		}}
	}
	old := schema.TestResourceDataRaw(t, resourceApimFlexGateway().Schema, apimFlexGatewayBaseRaw("1.0.0"))
	old.SetId("1")
	if err := old.Set("upstreams", []any{
		map[string]any{"id": "a", "label": "u", "uri": "https://u.example"},
		map[string]any{"id": "b", "label": "v", "uri": "https://v.example"},
	}); err != nil {
		t.Fatalf("set upstreams: %v", err)
	}
	if err := old.Set("routing", routes(true)); err != nil {
		t.Fatalf("set routing: %v", err)
	}
	r := resourceApimFlexGateway()
	state := old.State()
	raw := apimFlexGatewayRawWith("1.0.0", map[string]any{
		"upstreams": []any{flexUpstream("u"), map[string]any{"label": "v", "uri": "https://changed.example"}},
		"routing":   routes(false),
	})
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(raw), nil)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	d, err := schema.InternalMap(r.Schema).Data(state, diff)
	if err != nil {
		t.Fatalf("data: %v", err)
	}

	patch, err := newApimFlexGatewayPatchBody(d)
	if err != nil {
		t.Fatalf("patch body: %v", err)
	}
	body := apimPatchJSON(t, patch)
	assertNoEndpoint(t, body)
	if b, _ := json.Marshal(body); strings.Contains(string(b), `"tlsContexts":null`) {
		t.Errorf("body must not clear the TLS contexts: %s", b)
	}
	routing, ok := body["routing"].([]any)
	if !ok || len(routing) != 1 {
		t.Fatalf("body must carry the configured routing, got %#v", body["routing"])
	}
	// the upstreams of a route are a set: order them by id
	ups := routing[0].(map[string]any)["upstreams"].([]any)
	slices.SortFunc(ups, func(a, b any) int {
		return strings.Compare(a.(map[string]any)["id"].(string), b.(map[string]any)["id"].(string))
	})
	want := []any{map[string]any{
		"label": "r1",
		"upstreams": []any{
			map[string]any{"id": "a", "weight": float64(30)},
			map[string]any{"id": "b", "weight": float64(70)},
		},
		"rules": map[string]any{
			"methods": "GET", "host": "api.example", "path": "/r1",
			"headers": map[string]any{"x-env": "dev"},
		},
	}}
	if !reflect.DeepEqual(routing, want) {
		t.Errorf("routing = %#v, want %#v", routing, want)
	}
}

func TestApimFlexGatewayPatchBody_DescriptionOnlyNoRouting(t *testing.T) {
	body := apimFlexGatewayPatchJSON(t,
		apimFlexGatewayRawWith("1.0.0", map[string]any{"description": "a"}),
		apimFlexGatewayRawWith("1.0.0", map[string]any{"description": "b"}))
	if _, ok := body["routing"]; ok {
		t.Errorf("body must not carry routing, got %#v", body["routing"])
	}
}

// flexRemoveV removes upstream v and its route: one DELETE and no upstream PATCH.
func flexRemoveV(t *testing.T, version string) (*flexUpdateMock, *schema.ResourceData) {
	t.Helper()
	s, d, _ := flexUpdateScenario(t,
		[]any{flexRoute("r1", "u"), flexRoute("r2", "v")},
		[]any{flexUpstream("u")},
		[]any{flexRoute("r1", "u")},
		version)
	return s, d
}

var flexRemoveVCalls = []string{"PATCH /apis/1", "DELETE /apis/1/upstreams/b", "PATCH /apis/1"}

func TestApimFlexGatewayUpdate_RedeployAfterDelete(t *testing.T) {
	for name, version := range map[string]string{"version set": "1.14.4", "version unset": ""} {
		t.Run(name, func(t *testing.T) {
			s, d := flexRemoveV(t, version)
			if diags := flexUpdate(s, d); len(diags) != 0 {
				t.Fatalf("unexpected diagnostics:\n%s", diagsText(diags))
			}
			if got := s.sequence(); !reflect.DeepEqual(got, flexRemoveVCalls) {
				t.Fatalf("calls = %q, want %q", got, flexRemoveVCalls)
			}
			redeploy := s.calls[2].Body
			if len(redeploy) != 1 || redeploy["deployment"] == nil {
				t.Errorf("redeploy must carry only the deployment block, got %#v", redeploy)
			}
			for _, i := range []int{0, 2} {
				deployment, ok := s.calls[i].Body["deployment"].(map[string]any)
				if !ok {
					t.Fatalf("call %d has no deployment block: %#v", i, s.calls[i].Body)
				}
				if got := deployment["gatewayVersion"]; got != version {
					t.Errorf("call %d gatewayVersion = %#v, want %q", i, got, version)
				}
			}
		})
	}
}

func TestApimFlexGatewayUpdate_NoDeleteNoRedeploy(t *testing.T) {
	routes := []any{flexRoute("r1", "u"), flexRoute("r2", "v")}
	s, d, _ := flexUpdateScenario(t, routes,
		[]any{flexUpstream("u"), flexUpstream("v"), flexUpstream("w")}, routes, "")
	if diags := flexUpdate(s, d); len(diags) != 0 {
		t.Fatalf("unexpected diagnostics:\n%s", diagsText(diags))
	}
	want := []string{"POST /apis/1/upstreams", "PATCH /apis/1"}
	if got := s.sequence(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if s.calls[1].Body["deployment"] == nil {
		t.Errorf("the instance PATCH must carry the deployment block, got %#v", s.calls[1].Body)
	}
}

func TestApimFlexGatewayUpdate_UpstreamFailureStopsBeforeInstancePatch(t *testing.T) {
	// v is removed and u is renamed, so there is an upstream PATCH and a DELETE
	s, d, _ := flexUpdateScenario(t,
		[]any{flexRoute("r1", "u"), flexRoute("r2", "v")},
		[]any{flexUpstream("x")},
		[]any{flexRoute("r1", "x")},
		"")
	s.fail = func(c flexUpdateCall) bool {
		return c.Method == http.MethodPatch && strings.HasPrefix(c.Path, "/apis/1/upstreams/")
	}
	if diags := flexUpdate(s, d); !diags.HasError() {
		t.Fatalf("expected an error diagnostic, got %v", diags)
	}
	want := []string{"PATCH /apis/1/upstreams/a"}
	if got := s.sequence(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestApimFlexGatewayUpdate_FirstUpstreamPatchFailureStopsSwap(t *testing.T) {
	routes := []any{flexRoute("r1", "u"), flexRoute("r2", "v")}
	s, d, _ := flexUpdateScenario(t, routes,
		[]any{flexUpstream("v"), flexUpstream("u")}, routes, "")
	s.fail = func(c flexUpdateCall) bool {
		return c.Method == http.MethodPatch && c.Path == "/apis/1/upstreams/a"
	}
	if diags := flexUpdate(s, d); !diags.HasError() {
		t.Fatalf("expected an error diagnostic, got %v", diags)
	}
	want := []string{"PATCH /apis/1/upstreams/a"}
	if got := s.sequence(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
	for i, label := range []string{"u", "v"} {
		route := s.routing[i].(map[string]any)
		up := s.upstream(route["upstreams"].([]any)[0].(map[string]any)["id"])
		if up["label"] != label || up["uri"] != "https://"+label+".example" {
			t.Errorf("route %v reaches %v (%v), want %v", route["label"], up["label"], up["uri"], label)
		}
	}
}

func TestApimFlexGatewayUpdate_DeleteFailureSkipsRedeploy(t *testing.T) {
	s, d := flexRemoveV(t, "")
	s.fail = func(c flexUpdateCall) bool { return c.Method == http.MethodDelete }
	if diags := flexUpdate(s, d); !diags.HasError() {
		t.Fatalf("expected an error diagnostic, got %v", diags)
	}
	want := flexRemoveVCalls[:2]
	if got := s.sequence(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestApimFlexGatewayUpdate_RedeployFailureIsWarning(t *testing.T) {
	s, d := flexRemoveV(t, "")
	s.fail = func(c flexUpdateCall) bool { return c.Method == http.MethodPatch && len(c.Body) == 1 }
	diags := flexUpdate(s, d)
	if diags.HasError() || len(diags) != 1 || diags[0].Severity != diag.Warning {
		t.Fatalf("want exactly one warning, got:\n%s", diagsText(diags))
	}
	hint := " - the removed upstreams stay on the gateway, without traffic, until the next deployment of this instance"
	if !strings.HasPrefix(diags[0].Detail, "HTTP 500: ") || !strings.HasSuffix(diags[0].Detail, hint) {
		t.Errorf("detail = %q, want the API error followed by %q", diags[0].Detail, hint)
	}
	if d.Id() != "1" {
		t.Errorf("id = %q, want 1", d.Id())
	}
}
