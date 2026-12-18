package openstack

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/terraform-provider-openstack/utils/v2/auth"
	"github.com/terraform-provider-openstack/utils/v2/mutexkv"
)

// testUnitKeystone starts a fake Identity v3 service that issues one kind of
// token. It counts the requests it receives.
func testUnitKeystone(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var requests atomic.Int32

	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)

		if r.URL.Path != "/v3/auth/tokens" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		w.Header().Set("X-Subject-Token", "issued-token")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token": {
		  "expires_at": "2099-01-01T00:00:00.000000Z",
		  "issued_at": "2026-01-01T00:00:00.000000Z",
		  "methods": ["password"],
		  "user": {"id": "u1", "name": "alice", "domain": {"id": "ud1", "name": "Users"}},
		  "project": {"id": "p1", "name": "demo", "domain": {"id": "pd1", "name": "Projects"}},
		  "roles": [{"id": "r1", "name": "member"}, {"id": "r2", "name": "reader"}],
		  "catalog": [
		    {"id": "s1", "type": "identity", "name": "keystone", "endpoints": [
		      {"id": "e1", "interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": "`+server.URL+`/v3"}
		    ]}
		  ]}}`)
	}))
	t.Cleanup(server.Close)

	return server, &requests
}

// testUnitConfig authenticates a provider configuration against the fake
// Identity service.
func testUnitConfig(t *testing.T, authURL string) *Config {
	t.Helper()

	// Keep the environment of the machine out of the provider settings.
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, "OS_") {
			t.Setenv(name, "")

			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}

	config := &Config{
		auth.Config{
			IdentityEndpoint: authURL,
			Username:         "alice",
			Password:         "secret",
			UserDomainName:   "Users",
			TenantID:         "p1",
			Region:           "RegionOne",
			MutexKV:          mutexkv.NewMutexKV(),
		},
	}

	if err := config.LoadAndValidate(context.Background()); err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	return config
}

// TestUnitProviderTokenHelpers checks that the provider reads the user,
// project, roles and catalog of its token from the result of its own
// authentication, without another request to the Identity service.
func TestUnitProviderTokenHelpers(t *testing.T) {
	server, requests := testUnitKeystone(t)
	ctx := context.Background()

	config := testUnitConfig(t, server.URL+"/v3")

	if got := requests.Load(); got != 1 {
		t.Fatalf("expected one token request, got %d requests", got)
	}

	client := &gophercloud.ServiceClient{ProviderClient: config.OsClient, Endpoint: server.URL + "/v3/"}

	info, err := getTokenInfo(ctx, client)
	if err != nil {
		t.Fatal(err)
	}

	if info.userID != "u1" || info.projectID != "p1" {
		t.Errorf("unexpected token info %+v", info)
	}

	project, err := getProjectFromToken(ctx, client)
	if err != nil {
		t.Fatal(err)
	}

	if project == nil || project.ID != "p1" || project.Name != "demo" || project.Domain.ID != "pd1" {
		t.Errorf("unexpected project %+v", project)
	}

	details, err := getTokenDetails(ctx, client)
	if err != nil {
		t.Fatal(err)
	}

	if details.user.ID != "u1" || details.user.Name != "alice" || details.user.Domain.Name != "Users" {
		t.Errorf("unexpected user %+v", details.user)
	}

	if details.domain != nil {
		t.Errorf("a project-scoped token has no domain, got %+v", details.domain)
	}

	if details.project == nil || details.project.Name != "demo" || details.project.Domain.Name != "Projects" {
		t.Errorf("unexpected project %+v", details.project)
	}

	if len(details.roles) != 2 || details.roles[1].Name != "reader" {
		t.Errorf("unexpected roles %+v", details.roles)
	}

	catalog := flattenIdentityAuthScopeV3ServiceCatalog(details.catalog)
	if len(catalog) != 1 || catalog[0]["type"] != "identity" || catalog[0]["id"] != "s1" {
		t.Fatalf("unexpected catalog %+v", catalog)
	}

	endpoints, ok := catalog[0]["endpoints"].([]map[string]string)
	if !ok || len(endpoints) != 1 || endpoints[0]["interface"] != "public" || endpoints[0]["region_id"] != "RegionOne" || endpoints[0]["id"] != "e1" {
		t.Errorf("unexpected endpoints %+v", catalog[0]["endpoints"])
	}

	if got := requests.Load(); got != 1 {
		t.Errorf("reading the token took %d more requests", got-1)
	}
}
