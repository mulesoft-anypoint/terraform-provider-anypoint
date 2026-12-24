package anypoint

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/mulesoft-anypoint/anypoint-client-go/user"
)

// userTestAnswer holds the raw JSON values of the user that the API returns.
type userTestAnswer struct{ username, firstName, lastName, email string }

func userTestDefault() userTestAnswer {
	return userTestAnswer{username: `"un"`, firstName: `"Ada"`, lastName: `"Sample"`, email: `"ada.sample@example.com"`}
}

func (a userTestAnswer) body() string {
	return fmt.Sprintf(`{"id":"u1","organizationId":"o","username":%s,"firstName":%s,"lastName":%s,`+
		`"email":%s,"phoneNumber":"0600000000","enabled":true,"deleted":false}`,
		a.username, a.firstName, a.lastName, a.email)
}

func userTestConfig() map[string]any {
	return map[string]any{
		"org_id":       "o",
		"username":     "un",
		"first_name":   "Ada",
		"last_name":    "Sample",
		"email":        "ada.sample@example.com",
		"phone_number": "0600000000",
		"password":     "pw",
	}
}

func newUserHarness(t *testing.T, answer *userTestAnswer) *providerHarness {
	t.Helper()
	return newProviderHarness(t, "anypoint_user", 1, func(*http.Request) (int, string) {
		return http.StatusOK, answer.body()
	})
}

func assertUserNames(t *testing.T, state cty.Value, first, last, email string) {
	t.Helper()
	for name, want := range map[string]string{"first_name": first, "last_name": last, "email": email} {
		if got := state.GetAttr(name); !got.RawEquals(cty.StringVal(want)) {
			t.Errorf("%s: got %#v, want %q", name, got, want)
		}
	}
}

func TestUserSecondPlanIsEmpty(t *testing.T) {
	answer := userTestDefault()
	h := newUserHarness(t, &answer)
	state := h.create(userTestConfig())
	if p := h.plan(state, userTestConfig()); len(p.Changed) != 0 || len(p.Replace) != 0 {
		t.Fatalf("got %+v", p)
	}
}

func TestUserImportReadsNames(t *testing.T) {
	answer := userTestDefault()
	h := newUserHarness(t, &answer)
	state := h.importState("o/u1")
	assertUserNames(t, state, "Ada", "Sample", "ada.sample@example.com")
	// the API never returns the password
	p := h.plan(state, userTestConfig())
	if !slices.Equal(p.Changed, []string{"password"}) {
		t.Fatalf("got %+v", p)
	}
}

// v1.11.8 wrote empty first_name, last_name and email in the state.
func TestUserStateWithEmptyNamesIsFilledByRefresh(t *testing.T) {
	answer := userTestDefault()
	h := newUserHarness(t, &answer)
	values := h.create(userTestConfig()).AsValueMap()
	for _, name := range []string{"first_name", "last_name", "email"} {
		values[name] = cty.StringVal("")
	}

	state, errs := h.refresh(cty.ObjectVal(values))
	if len(errs) != 0 {
		t.Fatalf("refresh: %v", errs)
	}
	if p := h.plan(state, userTestConfig()); len(p.Changed) != 0 {
		t.Fatalf("got %+v", p)
	}
}

func TestUserNullFieldFromAPI(t *testing.T) {
	answer := userTestDefault()
	answer.email = "null"
	h := newUserHarness(t, &answer)
	assertUserNames(t, h.importState("o/u1"), "Ada", "Sample", "")
}

func assertUserChangeIsSent(t *testing.T, attr, value, sent string) {
	t.Helper()
	answer := userTestDefault()
	h := newUserHarness(t, &answer)
	state := h.create(userTestConfig())
	h.resetCalls()

	cfg := userTestConfig()
	cfg[attr] = value
	if attr == "username" {
		answer.username = fmt.Sprintf("%q", value)
	}
	h.update(state, cfg)

	var puts []string
	for _, c := range h.calls() {
		if c.Method == http.MethodPut {
			puts = append(puts, c.Body)
		}
	}
	if len(puts) != 1 || !strings.Contains(puts[0], sent) {
		t.Fatalf("got %d PUT requests %v, want one with %s", len(puts), puts, sent)
	}
}

func TestUserPasswordOnlyChangeIsSent(t *testing.T) {
	assertUserChangeIsSent(t, "password", "pw2", `"password":"pw2"`)
}

func TestUserUsernameOnlyChangeIsSent(t *testing.T) {
	assertUserChangeIsSent(t, "username", "un2", `"username":"un2"`)
}

// applyUser plans and applies as h.update does, but returns the error summaries
// instead of failing the test.
func applyUser(t *testing.T, h *providerHarness, state cty.Value, cfg map[string]any) (cty.Value, []string) {
	t.Helper()
	config := h.config(cfg)
	plan := h.planChange(state, config)
	resp, err := h.srv.ApplyResourceChange(context.Background(), &tfprotov5.ApplyResourceChangeRequest{
		TypeName:       h.name,
		PriorState:     h.encode(state),
		Config:         h.encode(config),
		PlannedState:   plan.PlannedState,
		PlannedPrivate: plan.PlannedPrivate,
	})
	if err != nil {
		t.Fatalf("apply: %s", err)
	}
	h.private = resp.Private
	return h.decode(resp.NewState), errorSummaries(resp.Diagnostics)
}

func TestUserRejectedPasswordIsPlannedAgain(t *testing.T) {
	answer := userTestDefault()
	h := newProviderHarness(t, "anypoint_user", 1, func(r *http.Request) (int, string) {
		if r.Method == http.MethodPut {
			return http.StatusBadRequest, `{"message":"password refused"}`
		}
		return http.StatusOK, answer.body()
	})
	state := h.create(userTestConfig())

	cfg := userTestConfig()
	cfg["password"] = "pw2"
	state, errs := applyUser(t, h, state, cfg)
	if !slices.Equal(errs, []string{"Unable to update user u1"}) {
		t.Fatalf("apply: got errors %v", errs)
	}
	if got := state.GetAttr("password"); !got.RawEquals(cty.StringVal("pw")) {
		t.Errorf("password: got %#v, want \"pw\"", got)
	}
	if p := h.plan(state, cfg); !slices.Equal(p.Changed, []string{"password"}) {
		t.Fatalf("got %+v", p)
	}
}

func TestUserDataSourceReadsNames(t *testing.T) {
	answer := userTestDefault()
	newUserHarness(t, &answer) // scripts the API answers
	res := dataSourceUser()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]any{"org_id": "o", "id": "u1"})
	if diags := res.ReadContext(context.Background(), d, newProviderConfOutput("tok", 1)); diags.HasError() {
		t.Fatalf("read: %v", diags)
	}
	for name, want := range map[string]string{"first_name": "Ada", "last_name": "Sample", "email": "ada.sample@example.com"} {
		if got := d.Get(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestFlattenUserDataNames(t *testing.T) {
	first, last, email := "Ada", "Sample", "ada.sample@example.com"
	got := flattenUserData(&user.User{FirstName: &first, LastName: &last, Email: &email})
	for name, want := range map[string]string{"first_name": first, "last_name": last, "email": email} {
		if got[name] != want {
			t.Errorf("%s: got %v, want %q", name, got[name], want)
		}
	}
}
