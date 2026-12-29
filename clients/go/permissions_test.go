package tinysesam

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegisterPermissions(t *testing.T) {
	var gotPath, gotKey string
	var gotBody map[string]any
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method %s", r.Method)
		}
		gotPath, gotKey = r.URL.Path, r.Header.Get("X-Api-Key")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"added":["docs.read"],"updated":[],"returned":[],"orphaned":[]}`))
	}))
	defer srv.Close()
	manifest := []any{map[string]any{"name": "docs.read", "label": map[string]any{"en": "Read"}}}
	out, err := RegisterPermissions(context.Background(), srv.Client(), srv.URL+"/", "docs", manifest, "tsk_probe")
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if gotPath != "/auth/api/apps/docs/permissions" || gotKey != "tsk_probe" || out["added"].([]any)[0] != "docs.read" {
		t.Fatalf("path %q key %q answer %v", gotPath, gotKey, out)
	}
	if list, _ := gotBody["permissions"].([]any); len(list) != 1 {
		t.Fatalf("body %v", gotBody)
	}
	status = http.StatusForbidden
	_, err = RegisterPermissions(context.Background(), srv.Client(), srv.URL, "docs", manifest, "tsk_probe")
	var re *RegistrationError
	if !errors.As(err, &re) || re.Status != http.StatusForbidden {
		t.Fatalf("a 403 answer: %v", err)
	}
	gotPath = ""
	for _, bad := range []struct {
		appID, key string
		list       []any
	}{{"Docs", "k", manifest}, {"docs", "", manifest}, {"docs", "k", []any{map[string]any{"name": "Docs"}}}} {
		if _, err := RegisterPermissions(context.Background(), srv.Client(), srv.URL, bad.appID, bad.list,
			bad.key); !errors.Is(err, ErrManifest) {
			t.Errorf("%v accepted: %v", bad, err)
		}
	}
	if gotPath != "" {
		t.Fatal("a refused manifest was sent")
	}
}

func TestFetchPermissionMap(t *testing.T) {
	var gotMethod, gotPath, gotKey string
	status := http.StatusOK
	answer := `{"app":"docs","permissions":["docs.admin","docs.read"],"roles":{"editors":["docs.read"],` +
		`"owners":["docs.admin","docs.read"]},"admin_implies_permissions":true,"administrators":["docs.admin","docs.read"]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotKey = r.Method, r.URL.Path, r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	m, err := FetchPermissionMap(context.Background(), srv.Client(), srv.URL+"/", "docs", "tsk_probe")
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/auth/api/apps/docs/permissions" || gotKey != "tsk_probe" {
		t.Fatalf("method %q path %q key %q", gotMethod, gotPath, gotKey)
	}
	if !m.AdminImpliesPermissions || len(m.Administrators) != 2 || len(m.Of("owners")) != 2 || m.Of("nobody") != nil {
		t.Fatalf("map %+v", m)
	}
	if got := m.RolesWith([]string{"editors", "owners", "Owners", "guests"}, "docs.admin"); len(got) != 1 ||
		got[0] != "owners" {
		t.Fatalf("RolesWith: %v", got)
	}
	// The group admin is the admin flag: with admin_implies_permissions it carries every permission, though no role
	// of that name is listed — an allowlist with admin must not pass as "no admin permission".
	if got := m.RolesWith([]string{"admin", "editors"}, "docs.admin"); len(got) != 1 || got[0] != AdminGroup {
		t.Fatalf("RolesWith with the admin group: %v", got)
	}
	if (&PermissionMap{App: "docs", Roles: map[string][]string{}}).Of(AdminGroup) != nil {
		t.Fatal("the admin group without admin_implies_permissions holds a permission")
	}
	for _, s := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests} {
		status = s
		var pe *PermissionMapError
		if _, err := FetchPermissionMap(context.Background(), srv.Client(), srv.URL, "docs", "tsk_probe"); !errors.As(err,
			&pe) || pe.Status != s || strings.Contains(err.Error(), "tsk_probe") {
			t.Fatalf("a %d answer: %v", s, err)
		}
	}
	status = http.StatusOK
	// An answer for another application (a misrouted request) or without roles is no mapping.
	for _, bad := range []string{`{"app":"wiki","roles":{}}`, `{"app":"docs"}`, `[]`, `{"app":"docs","app":"docs","roles":{}}`} {
		answer = bad
		var pe *PermissionMapError
		if _, err := FetchPermissionMap(context.Background(), srv.Client(), srv.URL, "docs", "k"); !errors.As(err, &pe) {
			t.Errorf("%s accepted: %v", bad, err)
		}
	}
	gotPath = ""
	for _, bad := range []struct{ base, app, key string }{
		{"http://auth.example.com", "docs", "k"}, {srv.URL, "Docs", "k"}, {srv.URL, "docs", ""}, {srv.URL, "docs", "k\n"},
	} {
		if _, err := FetchPermissionMap(context.Background(), srv.Client(), bad.base, bad.app, bad.key); !errors.Is(err,
			ErrManifest) {
			t.Errorf("%v accepted: %v", bad, err)
		}
	}
	if gotPath != "" {
		t.Fatal("a refused request was sent")
	}
}
