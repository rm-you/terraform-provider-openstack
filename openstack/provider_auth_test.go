package openstack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	gophercloudauth "github.com/gophercloud/gophercloud/v2/auth"
	"github.com/gophercloud/gophercloud/v2/auth/tokencache"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/go-cty/cty/msgpack"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/terraform-provider-openstack/utils/v2/auth"
	"github.com/terraform-provider-openstack/utils/v2/mutexkv"
)

// testUnitKeystone is a fake Identity v3 service. It issues one kind of token
// and records what it is asked.
type testUnitKeystone struct {
	*httptest.Server

	mu sync.Mutex
	// issued are the bodies of the token requests.
	issued []map[string]any
	// validated are the tokens the service was asked to validate.
	validated []string
	// other counts every other request.
	other int
}

func newTestUnitKeystone(t *testing.T) *testUnitKeystone {
	t.Helper()

	k := &testUnitKeystone{}

	k.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		defer k.mu.Unlock()

		if r.URL.Path != "/v3/auth/tokens" {
			k.other++

			w.WriteHeader(http.StatusNotFound)

			return
		}

		token := "issued-token"

		switch r.Method {
		case http.MethodGet:
			token = r.Header.Get("X-Subject-Token")
			k.validated = append(k.validated, token)
		case http.MethodPost:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("token request is not JSON: %v", err)
			}

			k.issued = append(k.issued, body)
		}

		w.Header().Set("X-Subject-Token", token)
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}

		_, _ = io.WriteString(w, `{"token": {
		  "expires_at": "2099-01-01T00:00:00.000000Z",
		  "issued_at": "2026-01-01T00:00:00.000000Z",
		  "methods": ["password"],
		  "user": {"id": "u1", "name": "alice", "domain": {"id": "ud1", "name": "Users"}},
		  "project": {"id": "p1", "name": "demo", "domain": {"id": "pd1", "name": "Projects"}},
		  "roles": [{"id": "r1", "name": "member"}, {"id": "r2", "name": "reader"}],
		  "catalog": [
		    {"id": "s1", "type": "identity", "name": "keystone", "endpoints": [
		      {"id": "e1", "interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": "`+k.URL+`/v3"}
		    ]}
		  ]}}`)
	}))
	t.Cleanup(k.Close)

	return k
}

func (k *testUnitKeystone) authURL() string {
	return k.URL + "/v3"
}

// testUnitCleanEnv keeps the OpenStack settings of the machine that runs the
// tests out of the provider.
func testUnitCleanEnv(t *testing.T) {
	t.Helper()

	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, "OS_") {
			t.Setenv(name, "")

			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}

	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Chdir(dir)
}

// testUnitObject returns an object of the type with the given attributes set
// and every other one null, as Terraform sends a configuration.
func testUnitObject(t *testing.T, ty cty.Type, attrs map[string]cty.Value) *tfprotov5.DynamicValue {
	t.Helper()

	values := map[string]cty.Value{}
	for name, attrType := range ty.AttributeTypes() {
		values[name] = cty.NullVal(attrType)
	}

	for name, value := range attrs {
		if _, ok := values[name]; !ok {
			t.Fatalf("the schema has no attribute %q", name)
		}

		values[name] = value
	}

	raw, err := msgpack.Marshal(cty.ObjectVal(values), ty)
	if err != nil {
		t.Fatal(err)
	}

	return &tfprotov5.DynamicValue{MsgPack: raw}
}

func testUnitDiagnostics(t *testing.T, step string, diags []*tfprotov5.Diagnostic) {
	t.Helper()

	for _, d := range diags {
		if d.Severity == tfprotov5.DiagnosticSeverityError {
			t.Fatalf("%s: %s: %s", step, d.Summary, d.Detail)
		}
	}
}

// testUnitAuthScope configures the provider over the plugin protocol, as
// Terraform does, and reads the openstack_identity_auth_scope_v3 data source.
func testUnitAuthScope(t *testing.T, config map[string]cty.Value) map[string]cty.Value {
	t.Helper()

	ctx := context.Background()
	provider := Provider()
	server := schema.NewGRPCProviderServer(provider)

	providerType := schema.InternalMap(provider.Schema).CoreConfigSchema().ImpliedType()

	prepared, err := server.PrepareProviderConfig(ctx, &tfprotov5.PrepareProviderConfigRequest{
		Config: testUnitObject(t, providerType, config),
	})
	if err != nil {
		t.Fatal(err)
	}

	testUnitDiagnostics(t, "prepare the provider configuration", prepared.Diagnostics)

	configured, err := server.ConfigureProvider(ctx, &tfprotov5.ConfigureProviderRequest{
		TerraformVersion: "1.0.0",
		Config:           prepared.PreparedConfig,
	})
	if err != nil {
		t.Fatal(err)
	}

	testUnitDiagnostics(t, "configure the provider", configured.Diagnostics)

	const dataSource = "openstack_identity_auth_scope_v3"

	dataSourceType := provider.DataSourcesMap[dataSource].CoreConfigSchema().ImpliedType()

	read, err := server.ReadDataSource(ctx, &tfprotov5.ReadDataSourceRequest{
		TypeName: dataSource,
		Config:   testUnitObject(t, dataSourceType, map[string]cty.Value{"name": cty.StringVal("scope")}),
	})
	if err != nil {
		t.Fatal(err)
	}

	testUnitDiagnostics(t, "read the data source", read.Diagnostics)

	state, err := msgpack.Unmarshal(read.State.MsgPack, dataSourceType)
	if err != nil {
		t.Fatal(err)
	}

	return state.AsValueMap()
}

func testUnitCheckAuthScope(t *testing.T, state map[string]cty.Value) {
	t.Helper()

	for name, want := range map[string]string{
		"user_name":           "alice",
		"user_id":             "u1",
		"user_domain_name":    "Users",
		"project_name":        "demo",
		"project_id":          "p1",
		"project_domain_name": "Projects",
		"project_domain_id":   "pd1",
		"domain_id":           "",
		"region":              "RegionOne",
	} {
		if got := state[name]; got.IsNull() || got.AsString() != want {
			t.Errorf("%s: expected %q, got %#v", name, want, got)
		}
	}

	if roles := state["roles"]; roles.IsNull() || roles.LengthInt() != 2 {
		t.Errorf("expected two roles, got %#v", roles)
	}

	catalog := state["service_catalog"]
	if catalog.IsNull() || catalog.LengthInt() != 1 {
		t.Fatalf("expected one service in the catalog, got %#v", catalog)
	}

	service := catalog.AsValueSlice()[0].AsValueMap()
	if service["type"].AsString() != "identity" || service["id"].AsString() != "s1" {
		t.Errorf("unexpected service %#v", service)
	}

	endpoints := service["endpoints"].AsValueSlice()
	if len(endpoints) != 1 {
		t.Fatalf("expected one endpoint, got %#v", endpoints)
	}

	if endpoint := endpoints[0].AsValueMap(); endpoint["interface"].AsString() != "public" || endpoint["id"].AsString() != "e1" {
		t.Errorf("unexpected endpoint %#v", endpoint)
	}
}

// TestUnitProviderPasswordAuth configures the provider with a password and
// reads its token back through a data source.
func TestUnitProviderPasswordAuth(t *testing.T) {
	testUnitCleanEnv(t)
	k := newTestUnitKeystone(t)

	state := testUnitAuthScope(t, map[string]cty.Value{
		"auth_url":    cty.StringVal(k.authURL()),
		"user_name":   cty.StringVal("alice"),
		"password":    cty.StringVal("secret"),
		"domain_name": cty.StringVal("Users"),
		"tenant_name": cty.StringVal("demo"),
		"region":      cty.StringVal("RegionOne"),
	})
	testUnitCheckAuthScope(t, state)

	if len(k.issued) != 1 || len(k.validated) != 0 || k.other != 0 {
		t.Fatalf("expected one token request and nothing else, got %d, %v and %d other requests", len(k.issued), k.validated, k.other)
	}

	body, err := json.Marshal(k.issued[0])
	if err != nil {
		t.Fatal(err)
	}

	// domain_name is the domain of both the user and the project.
	want := `{"auth":{"identity":{"methods":["password"],"password":{"user":{"domain":{"name":"Users"},"name":"alice","password":"secret"}}},"scope":{"project":{"domain":{"name":"Users"},"name":"demo"}}}}`
	if string(body) != want {
		t.Errorf("unexpected token request:\n got %s\nwant %s", body, want)
	}
}

// TestUnitProviderWebSSOTokenCache configures the provider for a browser
// login whose token an earlier run left in the file cache. The provider must
// reuse it instead of opening a browser.
func TestUnitProviderWebSSOTokenCache(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the test places the user's cache directory with XDG_CACHE_HOME")
	}

	for _, test := range []struct {
		name string
		// cloud is whether the settings come from clouds.yaml.
		cloud bool
		// namespace is the token_cache_namespace setting.
		namespace string
		// cached is the namespace the earlier run cached the token under.
		cached string
	}{
		{name: "provider settings", cached: "terraform"},
		{name: "provider settings and a namespace", namespace: "work", cached: "work"},
		{name: "clouds.yaml", cloud: true, cached: "mycloud"},
		{name: "clouds.yaml and a namespace", cloud: true, namespace: "work", cached: "work"},
	} {
		t.Run(test.name, func(t *testing.T) {
			testUnitCleanEnv(t)
			k := newTestUnitKeystone(t)

			cache, err := newTokenCache(tokenCacheFile)
			if err != nil {
				t.Fatal(err)
			}

			endpoint := k.authURL() + "/"
			key := gophercloudauth.WebSSOCacheKey(endpoint, &gophercloudauth.V3WebSSOOpts{
				IdentityProviderName: "idp",
				Protocol:             "openid",
				CacheNamespace:       test.cached,
			})
			tokencache.Persist(cache, key, endpoint, "cached-unscoped-token", time.Now().Add(time.Hour))

			config := map[string]cty.Value{
				"token_cache": cty.StringVal(tokenCacheFile),
				"region":      cty.StringVal("RegionOne"),
			}

			if test.namespace != "" {
				config["token_cache_namespace"] = cty.StringVal(test.namespace)
			}

			if test.cloud {
				path := filepath.Join(t.TempDir(), "clouds.yaml")
				content := "clouds:\n  mycloud:\n    auth_type: v3websso\n    auth:\n      auth_url: " + k.authURL() +
					"\n      identity_provider: idp\n      protocol: openid\n      project_id: p1\n"

				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}

				t.Setenv("OS_CLIENT_CONFIG_FILE", path)

				config["cloud"] = cty.StringVal("mycloud")
			} else {
				config["auth_url"] = cty.StringVal(k.authURL())
				config["auth_type"] = cty.StringVal("v3websso")
				config["identity_provider"] = cty.StringVal("idp")
				config["protocol"] = cty.StringVal("openid")
				config["tenant_id"] = cty.StringVal("p1")
			}

			state := testUnitAuthScope(t, config)
			testUnitCheckAuthScope(t, state)

			if len(k.validated) != 1 || k.validated[0] != "cached-unscoped-token" {
				t.Errorf("expected the cached token to be validated, got %v", k.validated)
			}

			if len(k.issued) != 1 {
				t.Fatalf("expected one token request, got %d", len(k.issued))
			}

			body, err := json.Marshal(k.issued[0])
			if err != nil {
				t.Fatal(err)
			}

			want := `{"auth":{"identity":{"methods":["token"],"token":{"id":"cached-unscoped-token"}},"scope":{"project":{"id":"p1"}}}}`
			if string(body) != want {
				t.Errorf("unexpected token request:\n got %s\nwant %s", body, want)
			}
		})
	}
}

// TestUnitProviderTokenHelpers checks that the provider reads the user and
// project of its token from the result of its own authentication, without
// another request to the Identity service.
func TestUnitProviderTokenHelpers(t *testing.T) {
	testUnitCleanEnv(t)
	k := newTestUnitKeystone(t)
	ctx := context.Background()

	config := &Config{
		auth.Config{
			IdentityEndpoint: k.authURL(),
			Username:         "alice",
			Password:         "secret",
			UserDomainName:   "Users",
			TenantID:         "p1",
			Region:           "RegionOne",
			MutexKV:          mutexkv.NewMutexKV(),
		},
	}

	if err := config.LoadAndValidate(ctx); err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	client := &gophercloud.ServiceClient{ProviderClient: config.OsClient, Endpoint: k.authURL() + "/"}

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

	if len(k.issued) != 1 || len(k.validated) != 0 || k.other != 0 {
		t.Errorf("expected one token request and nothing else, got %d, %v and %d other requests", len(k.issued), k.validated, k.other)
	}
}
