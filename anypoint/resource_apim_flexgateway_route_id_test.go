package anypoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// flexRouteWith is a route splitting its weight over the given upstream labels.
func flexRouteWith(label string, upstreams ...string) map[string]any {
	list := make([]any, len(upstreams))
	for i, up := range upstreams {
		list[i] = map[string]any{"label": up, "weight": 100 / len(upstreams)}
	}
	return map[string]any{"label": label, "upstreams": list}
}

func flexStateUpstream(label, id string) map[string]any {
	up := flexUpstream(label)
	up["id"] = id
	return up
}

func TestFlexRoutingBodyMissingUpstreamID(t *testing.T) {
	known := flexStateUpstream("a", "1")
	cases := []struct {
		name      string
		upstreams []any
		routes    []any
		want      string
	}{
		{
			"label not in the list",
			[]any{known},
			[]any{flexRouteWith("ok", "a"), flexRouteWith("broken", "b")},
			`route "broken": upstream "b" has no id on the platform`,
		},
		{
			"upstream with an empty id",
			[]any{known, flexStateUpstream("b", "")},
			[]any{flexRouteWith("ok", "a"), flexRouteWith("broken", "b")},
			`route "broken": upstream "b" has no id on the platform`,
		},
		{
			"first route, then first label",
			[]any{known},
			[]any{flexRouteWith("broken", "e", "c", "a", "d", "b"), flexRouteWith("later", "0")},
			`route "broken": upstream "b" has no id on the platform`,
		},
	}
	builders := map[string]func(*schema.ResourceData) (map[string]any, error){
		"routing post body":  newApimFlexGatewayRoutingPostBody,
		"routing patch body": newApimFlexGatewayRoutingPatchBody,
		"patch body":         newApimFlexGatewayPatchBody,
	}
	for _, c := range cases {
		for name, build := range builders {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				d := schema.TestResourceDataRaw(t, resourceApimFlexGateway().Schema,
					apimFlexGatewayRawWith("1.0.0", map[string]any{"routing": c.routes}))
				if err := d.Set("upstreams", c.upstreams); err != nil {
					t.Fatalf("set upstreams: %v", err)
				}
				body, err := build(d)
				if err == nil || err.Error() != c.want {
					t.Fatalf("got %v, want %s", err, c.want)
				}
				if body != nil {
					t.Errorf("body = %#v, want nil", body)
				}
			})
		}
	}
}

func TestFlexRoutingUpstreamIDByLabel(t *testing.T) {
	upstreams := []any{
		map[string]any{"id": "1"},
		map[string]any{"id": "2", "label": 7},
		map[string]any{"id": "3", "label": "a"},
		map[string]any{"label": "b"},
		map[string]any{"id": 4, "label": "c"},
	}
	for label, want := range map[string]string{"a": "3", "b": "", "c": "", "d": ""} {
		if got := apimUpstreamIDByLabel(upstreams, label); got != want {
			t.Errorf("id of %q = %q, want %q", label, got, want)
		}
	}
}

// flexProxy serves next behind a recorder of every request, "METHOD path".
func flexProxy(t *testing.T, next http.HandlerFunc) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		next(w, r)
	}))
	t.Cleanup(s.Close)
	return s.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func assertRouteIDError(t *testing.T, diags diag.Diagnostics, summary string) {
	t.Helper()
	if len(diags) != 1 || diags[0].Severity != diag.Error {
		t.Fatalf("want exactly one error, got:\n%s", diagsText(diags))
	}
	if diags[0].Summary != summary {
		t.Errorf("summary = %q, want %q", diags[0].Summary, summary)
	}
	want := `route "broken": upstream "b" has no id on the platform`
	if diags[0].Detail != want {
		t.Errorf("detail = %q, want %q", diags[0].Detail, want)
	}
}

func TestFlexUpdateMissingUpstreamID(t *testing.T) {
	s, d, _ := flexUpdateScenario(t,
		[]any{flexRoute("ok", "u"), flexRoute("broken", "v")},
		[]any{flexUpstream("u"), flexUpstream("v"), flexUpstream("b")},
		[]any{flexRoute("ok", "u"), flexRoute("broken", "b")},
		"")
	// the platform accepts the new upstream but does not list it yet
	url, requests := flexProxy(t, func(w http.ResponseWriter, r *http.Request) {
		s.serve(w, r)
		if r.Method == http.MethodPost {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.upstreams = s.upstreams[:len(s.upstreams)-1]
		}
	})

	diags := resourceApimFlexGatewayUpdate(context.Background(), d, apimFlexGatewayTestMeta(url))

	assertRouteIDError(t, diags, "Unable to update Flex Gateway instance 1")
	want := []string{"POST /apis/1/upstreams"}
	if got := s.sequence(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
	all := requests()
	if last := slices.IndexFunc(all, func(r string) bool {
		return strings.HasPrefix(r, "GET ") && strings.HasSuffix(r, "/apis/1")
	}); last < 0 {
		t.Errorf("the instance was not read, requests = %q", all)
	}
}

func TestFlexCreateMissingUpstreamID(t *testing.T) {
	s := newFlexCreateServer(t, flexCreateOpts{withDefault: true})
	next := s.Server.Config.Handler
	posted := 0
	// the second upstream is accepted but the platform does not list it
	url, _ := flexProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == flexCreateUpPath {
			if posted++; posted == 2 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte("{}"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
	d := schema.TestResourceDataRaw(t, resourceApimFlexGateway().Schema, apimFlexGatewayRawWith("1.0.0", map[string]any{
		"upstreams": []any{flexUpstream("a"), flexUpstream("b")},
		"routing":   []any{flexRouteWith("ok", "a"), flexRouteWith("broken", "b")},
	}))

	diags := resourceApimFlexGatewayCreate(context.Background(), d, apimFlexGatewayTestMeta(url))

	assertRouteIDError(t, diags, "unable to update api manager's flex gateway instance 1 with routing parameters ")
	if d.Id() != "1" {
		t.Errorf("id = %q, want 1", d.Id())
	}
	// no routing PATCH and no redeploy, the default upstream is still removed
	want := []string{
		"POST " + flexCreateInstPath,
		"POST " + flexCreateUpPath,
		"DELETE " + flexCreateUpPath + "/d",
	}
	if got := s.sequence(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestFlexReadRouteUpstreamWithoutID(t *testing.T) {
	cases := map[string]map[string]any{
		"id key absent": {"weight": int32(50)},
		"id nil":        {"id": nil, "weight": int32(50)},
		"id empty":      {"id": "", "weight": int32(50)},
	}
	for name, unknown := range cases {
		t.Run(name, func(t *testing.T) {
			d := schema.TestResourceDataRaw(t, resourceApimFlexGateway().Schema, apimFlexGatewayBaseRaw("1.0.0"))
			if err := d.Set("upstreams", []any{flexStateUpstream("a", "1"), flexStateUpstream("b", "")}); err != nil {
				t.Fatalf("set upstreams: %v", err)
			}
			result, err := mergeRoutingDetails2ResourceData(d, []map[string]any{{
				"label":     "r",
				"upstreams": []map[string]any{{"id": "1", "weight": int32(50)}, unknown},
			}})
			if err != nil {
				t.Fatalf("merge: %v", err)
			}
			want := []map[string]any{{"id": "1", "label": "a", "weight": int32(50)}}
			if got := result[0]["upstreams"]; !reflect.DeepEqual(got, want) {
				t.Errorf("upstreams = %#v, want %#v", got, want)
			}
		})
	}
}
