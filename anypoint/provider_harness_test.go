package anypoint

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	ctyjson "github.com/hashicorp/go-cty/cty/json"
	"github.com/hashicorp/go-cty/cty/msgpack"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// providerHarness drives one resource through the provider's gRPC server, the
// way Terraform does, against scripted API answers. It replaces
// http.DefaultTransport, so tests that use it must not call t.Parallel.
type providerHarness struct {
	t    *testing.T
	name string
	res  *schema.Resource
	srv  *schema.GRPCProviderServer
	ty   cty.Type
	// private is the provider data that Terraform keeps next to the state.
	private []byte

	mu       sync.Mutex
	recorded []harnessCall
}

type harnessCall struct{ Method, Host, Path, Auth, Body string }

// harnessPlan holds sorted top-level attribute names in Changed, and in Replace
// the sorted full paths that cause a replacement, such as
// "tunnel_configs[0].rekey_fuzz".
type harnessPlan struct{ Changed, Replace []string }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newProviderHarness takes a serverIndex of 0 (us), 1 (eu) or 2 (gov).
func newProviderHarness(t *testing.T, resource string, serverIndex int, respond func(*http.Request) (int, string)) *providerHarness {
	t.Helper()
	p := Provider()
	p.SetMeta(newProviderConfOutput("tok", serverIndex))
	res, ok := p.ResourcesMap[resource]
	if !ok {
		t.Fatalf("unknown resource %s", resource)
	}
	h := &providerHarness{
		t:    t,
		name: resource,
		res:  res,
		srv:  schema.NewGRPCProviderServer(p),
		ty:   res.CoreConfigSchema().ImpliedType(),
	}

	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body []byte
		if r.Body != nil {
			var err error
			if body, err = io.ReadAll(r.Body); err != nil {
				return nil, err
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
		}
		h.mu.Lock()
		h.recorded = append(h.recorded, harnessCall{r.Method, r.URL.Host, r.URL.Path, r.Header.Get("Authorization"), string(body)})
		h.mu.Unlock()

		code, answer := respond(r)
		return &http.Response{
			StatusCode: code,
			Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(answer)),
			Request:    r,
		}, nil
	})
	return h
}

func (h *providerHarness) calls() []harnessCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.recorded)
}

func (h *providerHarness) resetCalls() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recorded = nil
}

// create plans, applies and refreshes a new resource.
func (h *providerHarness) create(cfg map[string]any) cty.Value {
	h.t.Helper()
	h.private = nil
	prior := cty.NullVal(h.ty)
	config := h.config(cfg)
	return h.mustRefresh(h.apply(prior, config, h.planChange(prior, config)))
}

// importState imports the id and refreshes the result.
func (h *providerHarness) importState(id string) cty.Value {
	h.t.Helper()
	if h.res.Importer == nil {
		h.t.Fatalf("%s has no importer", h.name)
	}
	resp, err := h.srv.ImportResourceState(context.Background(), &tfprotov5.ImportResourceStateRequest{TypeName: h.name, ID: id})
	if err != nil {
		h.t.Fatalf("import: %s", err)
	}
	h.failOnError("import", resp.Diagnostics)
	if len(resp.ImportedResources) != 1 {
		h.t.Fatalf("import: got %d resources, want 1", len(resp.ImportedResources))
	}
	h.private = resp.ImportedResources[0].Private
	return h.mustRefresh(h.decode(resp.ImportedResources[0].State))
}

// refresh reads the resource and returns the error summaries. On an error it
// returns the given state, as Terraform keeps it. The state is null when the
// provider removed the resource.
func (h *providerHarness) refresh(state cty.Value) (cty.Value, []string) {
	h.t.Helper()
	resp, err := h.srv.ReadResource(context.Background(), &tfprotov5.ReadResourceRequest{
		TypeName:     h.name,
		CurrentState: h.encode(state),
		Private:      h.private,
	})
	if err != nil {
		h.t.Fatalf("refresh: %s", err)
	}
	if errs := errorSummaries(resp.Diagnostics); len(errs) > 0 {
		return state, errs // there is no new state to decode
	}
	h.private = resp.Private
	return h.decode(resp.NewState), nil
}

func (h *providerHarness) plan(state cty.Value, cfg map[string]any) harnessPlan {
	h.t.Helper()
	config := h.config(cfg)
	resp := h.planChange(state, config)
	planned := h.decode(resp.PlannedState)

	var p harnessPlan
	for name := range h.ty.AttributeTypes() {
		if !state.GetAttr(name).RawEquals(planned.GetAttr(name)) {
			p.Changed = append(p.Changed, name)
		}
	}
	p.Replace = replaceCauses(state, config, planned, resp.RequiresReplace)
	slices.Sort(p.Changed)
	return p
}

// update plans and applies an in-place change. As Terraform, it does not apply
// an empty plan.
func (h *providerHarness) update(state cty.Value, cfg map[string]any) cty.Value {
	h.t.Helper()
	config := h.config(cfg)
	resp := h.planChange(state, config)
	planned := h.decode(resp.PlannedState)
	if causes := replaceCauses(state, config, planned, resp.RequiresReplace); len(causes) > 0 {
		h.t.Fatalf("update: the plan replaces the resource: %v", causes)
	}
	if planned.RawEquals(state) {
		return state
	}
	return h.apply(state, config, resp)
}

func (h *providerHarness) mustRefresh(state cty.Value) cty.Value {
	h.t.Helper()
	refreshed, errs := h.refresh(state)
	if len(errs) > 0 {
		h.t.Fatalf("refresh: %v", errs)
	}
	return refreshed
}

func (h *providerHarness) planChange(prior, config cty.Value) *tfprotov5.PlanResourceChangeResponse {
	h.t.Helper()
	valid, err := h.srv.ValidateResourceTypeConfig(context.Background(), &tfprotov5.ValidateResourceTypeConfigRequest{
		TypeName: h.name,
		Config:   h.encode(config),
	})
	if err != nil {
		h.t.Fatalf("validate: %s", err)
	}
	h.failOnError("validate", valid.Diagnostics)
	resp, err := h.srv.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
		TypeName:         h.name,
		PriorState:       h.encode(prior),
		Config:           h.encode(config),
		ProposedNewState: h.encode(proposedNewState(h.res.Schema, prior, config)),
		PriorPrivate:     h.private,
	})
	if err != nil {
		h.t.Fatalf("plan: %s", err)
	}
	h.failOnError("plan", resp.Diagnostics)
	return resp
}

func (h *providerHarness) apply(prior, config cty.Value, plan *tfprotov5.PlanResourceChangeResponse) cty.Value {
	h.t.Helper()
	resp, err := h.srv.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName:       h.name,
		PriorState:     h.encode(prior),
		Config:         h.encode(config),
		PlannedState:   plan.PlannedState,
		PlannedPrivate: plan.PlannedPrivate,
	})
	if err != nil {
		h.t.Fatalf("apply: %s", err)
	}
	h.failOnError("apply", resp.Diagnostics)
	h.private = resp.Private
	return h.decode(resp.NewState)
}

// config builds the configuration value: attributes that are not set are null
// and absent blocks are empty lists.
func (h *providerHarness) config(cfg map[string]any) cty.Value {
	h.t.Helper()
	full, err := withEmptyBlocks(h.res.Schema, cfg, "")
	if err != nil {
		h.t.Fatalf("config: %s", err)
	}
	b, err := json.Marshal(full)
	if err != nil {
		h.t.Fatalf("config: %s", err)
	}
	v, err := ctyjson.Unmarshal(b, h.ty)
	if err != nil {
		h.t.Fatalf("config: %s", err)
	}
	return v
}

func (h *providerHarness) encode(v cty.Value) *tfprotov5.DynamicValue {
	h.t.Helper()
	b, err := msgpack.Marshal(v, h.ty)
	if err != nil {
		h.t.Fatalf("encode: %s", err)
	}
	return &tfprotov5.DynamicValue{MsgPack: b}
}

func (h *providerHarness) decode(d *tfprotov5.DynamicValue) cty.Value {
	h.t.Helper()
	v, err := msgpack.Unmarshal(d.MsgPack, h.ty)
	if err != nil {
		h.t.Fatalf("decode: %s", err)
	}
	return v
}

func (h *providerHarness) failOnError(step string, diags []*tfprotov5.Diagnostic) {
	h.t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov5.DiagnosticSeverityError {
			h.t.Fatalf("%s: %s: %s", step, d.Summary, d.Detail)
		}
	}
}

func errorSummaries(diags []*tfprotov5.Diagnostic) []string {
	var errs []string
	for _, d := range diags {
		if d.Severity == tfprotov5.DiagnosticSeverityError {
			errs = append(errs, d.Summary)
		}
	}
	return errs
}

// blockElem returns the nested resource when the attribute is written as a block
// in a configuration.
func blockElem(s *schema.Schema) (*schema.Resource, bool) {
	sub, ok := s.Elem.(*schema.Resource)
	if !ok || s.ConfigMode == schema.SchemaConfigModeAttr || (s.Computed && !s.Optional) {
		return nil, false
	}
	return sub, true
}

func withEmptyBlocks(s map[string]*schema.Schema, cfg map[string]any, prefix string) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range cfg {
		out[k] = v
	}
	for name, attr := range s {
		sub, ok := blockElem(attr)
		if !ok {
			continue
		}
		var items []any
		if v, set := cfg[name]; set {
			if items, ok = v.([]any); !ok {
				return nil, fmt.Errorf("block %s%s must be []any, got %T", prefix, name, v)
			}
		}
		blocks := make([]any, len(items))
		for i, item := range items {
			path := fmt.Sprintf("%s%s[%d]", prefix, name, i)
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("block %s must be map[string]any, got %T", path, item)
			}
			var err error
			if blocks[i], err = withEmptyBlocks(sub.Schema, m, path+"."); err != nil {
				return nil, err
			}
		}
		out[name] = blocks
	}
	return out, nil
}

// proposedNewState does what Terraform does before it asks for a plan: a
// computed attribute that is not configured keeps its prior value.
func proposedNewState(s map[string]*schema.Schema, prior, config cty.Value) cty.Value {
	out := map[string]cty.Value{}
	for name, v := range config.AsValueMap() {
		previous := cty.NullVal(v.Type())
		if !prior.IsNull() {
			previous = prior.GetAttr(name)
		}
		attr := s[name]
		if attr == nil { // the implicit "id"
			attr = &schema.Schema{Computed: true}
		}
		// Set blocks are sent as configured: none of the tested resources has one.
		if sub, ok := blockElem(attr); ok && attr.Type == schema.TypeList && v.LengthInt() > 0 {
			var items []cty.Value
			for i, item := range v.AsValueSlice() {
				previousItem := cty.NullVal(item.Type())
				if !previous.IsNull() && i < previous.LengthInt() {
					previousItem = previous.AsValueSlice()[i]
				}
				items = append(items, proposedNewState(sub.Schema, previousItem, item))
			}
			out[name] = cty.ListVal(items)
			continue
		}
		if v.IsNull() && attr.Computed {
			v = previous
		}
		out[name] = v
	}
	return cty.ObjectVal(out)
}

// replaceCauses keeps, as Terraform does, only the paths of the SDK whose value
// changes. A value that is unknown and not configured does not count: it is
// unknown because of the replacement and does not cause it.
func replaceCauses(prior, config, planned cty.Value, paths []*tftypes.AttributePath) []string {
	var causes []string
	for _, path := range paths {
		after := valueAt(planned, path)
		if after.IsWhollyKnown() {
			if valueAt(prior, path).RawEquals(after) {
				continue
			}
		} else if !isConfigured(valueAt(config, path)) {
			continue
		}
		causes = append(causes, formatPath(path))
	}
	slices.Sort(causes)
	return causes
}

// valueAt returns the value at the path, null when there is none and unknown
// when a parent is unknown.
func valueAt(v cty.Value, path *tftypes.AttributePath) cty.Value {
	for _, step := range path.Steps() {
		if !v.IsKnown() || v.IsNull() {
			break
		}
		switch s := step.(type) {
		case tftypes.AttributeName:
			v = v.GetAttr(string(s))
		case tftypes.ElementKeyInt:
			if int(s) >= v.LengthInt() {
				return cty.NullVal(v.Type().ElementType())
			}
			v = v.Index(cty.NumberIntVal(int64(s)))
		case tftypes.ElementKeyString:
			key := cty.StringVal(string(s))
			if v.HasIndex(key).False() {
				return cty.NullVal(v.Type().ElementType())
			}
			v = v.Index(key)
		default: // a set element: compare the whole set
			return v
		}
	}
	return v
}

// isConfigured is false for a null and for an absent block, which is empty.
func isConfigured(v cty.Value) bool {
	if !v.IsKnown() {
		return true
	}
	return !v.IsNull() && (!v.CanIterateElements() || v.LengthInt() > 0)
}

func formatPath(path *tftypes.AttributePath) string {
	var b strings.Builder
	for _, step := range path.Steps() {
		switch s := step.(type) {
		case tftypes.AttributeName:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(string(s))
		case tftypes.ElementKeyInt:
			fmt.Fprintf(&b, "[%d]", int64(s))
		case tftypes.ElementKeyString:
			fmt.Fprintf(&b, "[%q]", string(s))
		default:
			b.WriteString("[*]")
		}
	}
	return b.String()
}
