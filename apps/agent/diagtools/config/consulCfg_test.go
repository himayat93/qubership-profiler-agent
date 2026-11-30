package config

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Netcracker/qubership-profiler-agent/diagtools/constants"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConsulCfg_InitConfig(t *testing.T) {

	err := os.Setenv(constants.NcCloudNamespace, "ns")
	assert.NoError(t, err)
	err = os.Setenv(constants.NcMicroServiceName, "svc")
	assert.NoError(t, err)

	args := []string{testDir, "invalid", constants.NcDiagMode, constants.NcDiagDumpInterval}
	err = os.Setenv(constants.ConsulEnabled, "true")
	assert.NoError(t, err)
	err = os.Setenv(constants.ConsulAddress, "http://localhost:2082")
	assert.NoError(t, err)

	t.Run("default", func(t *testing.T) {
		consulCfg := &ConsulCfg{}
		err := consulCfg.Prepare(args)
		assert.Nil(t, err)
		assert.Equal(t, testDir, consulCfg.TargetFolder)
		assert.Equal(t, []string{"invalid", "NC_DIAGNOSTIC_MODE", "DIAGNOSTIC_DUMP_INTERVAL"}, consulCfg.Properties)

		err = consulCfg.InitConfig(testCtx)
		assert.Nil(t, err)

		assert.Equal(t, "http://localhost:2082", consulCfg.ConsulUrl)
		assert.Equal(t, "http://identity-provider:8080", consulCfg.IdpUrl)
		assert.Equal(t, "ns", consulCfg.Namespace)
		assert.Equal(t, "svc", consulCfg.ServiceName)
	})
}

const (
	k8sAuthMethod = "applications-k8s-m2m"
	saJwt         = "sa-jwt"
	idpJwt        = "idp-jwt"
	saSecretId    = "sa-secret-id"
	idpSecretId   = "idp-secret-id"
	// omitSecretId in fakeConsul.secretIds makes the login return 200 without the SecretID field.
	omitSecretId = "<omit>"
)

// fakeConsul serves /v1/acl/login and /v1/kv/ and records what the client sent. The handler
// appends to logins and kvTokens under mu, and tests read them through loginBodies,
// loginMethods, and kvTokenList, which take the same lock.
type fakeConsul struct {
	// secretIds maps an auth method to the SecretID that its login returns with 200, or to
	// omitSecretId. A method missing from the map gets 403.
	secretIds map[string]string
	// kv holds the values that GET /v1/kv/<key> returns; any other key gets 404.
	kv map[string]string
	// kvStatus, when non-zero, is returned for every KV request instead of a value.
	kvStatus int

	mu       sync.Mutex
	logins   []map[string]string
	kvTokens []string
}

func (f *fakeConsul) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == constants.ConsulAclPath:
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			f.logins = append(f.logins, body)
			f.mu.Unlock()
			secretId, ok := f.secretIds[body["AuthMethod"]]
			if !ok {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			resp := map[string]string{"AccessorID": "accessor"}
			if secretId != omitSecretId {
				resp["SecretID"] = secretId
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/kv/"):
			f.mu.Lock()
			f.kvTokens = append(f.kvTokens, r.Header.Get("X-Consul-Token"))
			f.mu.Unlock()
			if f.kvStatus != 0 {
				w.WriteHeader(f.kvStatus)
				return
			}
			key := strings.TrimPrefix(r.URL.Path, "/v1/kv/")
			value, ok := f.kv[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			// encoding/json writes []byte as base64, the encoding Consul uses for KV values
			_ = json.NewEncoder(w).Encode([]map[string]any{{"Key": key, "Value": []byte(value)}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeConsul) loginBodies() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.logins)
}

func (f *fakeConsul) loginMethods() []string {
	var methods []string
	for _, login := range f.loginBodies() {
		methods = append(methods, login["AuthMethod"])
	}
	return methods
}

func (f *fakeConsul) kvTokenList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.kvTokens)
}

// mockFiles makes readSecret return the given values for the given paths, and removes the
// "aclToken" entry so that getSecretIdByM2MToken sends a real login request. When the test
// ends, every entry it touched gets its previous value back, or is removed if it had none.
func mockFiles(t *testing.T, files map[string]string) {
	t.Helper()
	keys := append(slices.Collect(maps.Keys(files)), "aclToken")
	previous := map[string]string{}
	var absent []string
	for _, key := range keys {
		if value, has := testMockMap[key]; has {
			previous[key] = value
		} else {
			absent = append(absent, key)
		}
	}
	// Registered before the map changes, so the restore also runs when the test fails
	t.Cleanup(func() {
		for _, key := range absent {
			delete(testMockMap, key)
		}
		maps.Copy(testMockMap, previous)
	})

	delete(testMockMap, "aclToken")
	maps.Copy(testMockMap, files)
}

// idpMocks are the IDP credentials and token that the IDP login path reads.
var idpMocks = map[string]string{
	constants.UserSecret: "client-id",
	constants.PswdSecret: "client-secret",
	"m2mToken":           idpJwt,
}

func withSaToken(token string) map[string]string {
	files := map[string]string{constants.KubeSaTokenFilePath: token}
	for path, value := range idpMocks {
		files[path] = value
	}
	return files
}

func newTestConsulCfg(srv *httptest.Server) *ConsulCfg {
	return &ConsulCfg{
		CSConfig:  CSConfig{Config: Config{Namespace: "ns", ServiceName: "svc"}},
		ConsulUrl: srv.URL,
	}
}

func TestConsulCfg_prepareAclToken(t *testing.T) {
	t.Run("ServiceAccount login succeeds", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, " "+k8sAuthMethod+" ")
		mockFiles(t, withSaToken(" "+saJwt+" "))
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, saSecretId, token)
		assert.Equal(t, []map[string]string{{"AuthMethod": k8sAuthMethod, "BearerToken": saJwt}}, consul.loginBodies())
	})

	t.Run("auth method unset uses only IDP", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, "")
		mockFiles(t, withSaToken(saJwt))
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []map[string]string{{"AuthMethod": "ns", "BearerToken": idpJwt}}, consul.loginBodies())
	})

	t.Run("auth method blank uses only IDP", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, "   ")
		mockFiles(t, withSaToken(saJwt))
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []string{"ns"}, consul.loginMethods())
	})

	t.Run("ServiceAccount token missing falls back to IDP", func(t *testing.T) {
		if _, err := os.Stat(constants.KubeSaTokenFilePath); err == nil {
			t.Skipf("%s exists on this machine", constants.KubeSaTokenFilePath)
		}
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, idpMocks)
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []string{"ns"}, consul.loginMethods())
	})

	t.Run("ServiceAccount token blank falls back to IDP", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, withSaToken("  "))
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []string{"ns"}, consul.loginMethods())
	})

	t.Run("ServiceAccount login rejected falls back to IDP", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, withSaToken(saJwt))
		consul := &fakeConsul{secretIds: map[string]string{"ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []string{k8sAuthMethod, "ns"}, consul.loginMethods())
	})

	t.Run("ServiceAccount login without SecretID falls back to IDP", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, withSaToken(saJwt))
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: omitSecretId, "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []string{k8sAuthMethod, "ns"}, consul.loginMethods())
	})

	t.Run("ServiceAccount login with empty SecretID falls back to IDP", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, withSaToken(saJwt))
		consul := &fakeConsul{secretIds: map[string]string{k8sAuthMethod: "", "ns": idpSecretId}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		require.NoError(t, err)
		assert.Equal(t, idpSecretId, token)
		assert.Equal(t, []string{k8sAuthMethod, "ns"}, consul.loginMethods())
	})

	t.Run("both logins rejected returns an error", func(t *testing.T) {
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, withSaToken(saJwt))
		consul := &fakeConsul{secretIds: map[string]string{}}
		srv := consul.start(t)

		token, err := newTestConsulCfg(srv).prepareAclToken(testCtx)

		assert.Error(t, err)
		assert.Empty(t, token)
		assert.Equal(t, []string{k8sAuthMethod, "ns"}, consul.loginMethods())
	})
}

func TestConsulCfg_ExportConfig_ServiceAccountLogin(t *testing.T) {
	setup := func(t *testing.T, consul *fakeConsul) *ConsulCfg {
		t.Helper()
		srv := consul.start(t)
		t.Setenv(constants.NcCloudNamespace, "ns")
		t.Setenv(constants.NcMicroServiceName, "svc")
		t.Setenv(constants.ConsulAddress, srv.URL)
		t.Setenv(constants.ConsulAuthMethod, k8sAuthMethod)
		mockFiles(t, withSaToken(saJwt))
		consulCfg := &ConsulCfg{}
		require.NoError(t, consulCfg.Prepare([]string{t.TempDir(), constants.NcDiagMode, constants.NcDiagDumpInterval}))
		return consulCfg
	}

	t.Run("KV requests use the SecretID", func(t *testing.T) {
		consul := &fakeConsul{
			secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId},
			kv: map[string]string{
				"config/ns/svc/" + constants.NcDiagMode:                                     "dev",
				"config/ns/" + constants.ServerAppPath + "/" + constants.NcDiagDumpInterval: "5m",
			},
		}
		consulCfg := setup(t, consul)

		require.NoError(t, consulCfg.ExportConfig(testCtx))

		assert.Equal(t, []string{k8sAuthMethod}, consul.loginMethods(), "one login per run")
		kvTokens := consul.kvTokenList()
		assert.NotEmpty(t, kvTokens)
		for _, token := range kvTokens {
			assert.Equal(t, saSecretId, token)
		}
		data, err := os.ReadFile(filepath.Join(consulCfg.TargetFolder, constants.NcDiagMode))
		require.NoError(t, err)
		assert.Equal(t, "dev", string(data))
		data, err = os.ReadFile(filepath.Join(consulCfg.TargetFolder, constants.NcDiagDumpInterval))
		require.NoError(t, err)
		assert.Equal(t, "5m", string(data))
	})

	t.Run("KV denied after a successful login does not fall back to IDP", func(t *testing.T) {
		consul := &fakeConsul{
			secretIds: map[string]string{k8sAuthMethod: saSecretId, "ns": idpSecretId},
			kvStatus:  http.StatusForbidden,
		}
		consulCfg := setup(t, consul)

		_ = consulCfg.ExportConfig(testCtx)

		assert.Equal(t, []string{k8sAuthMethod}, consul.loginMethods())
		kvTokens := consul.kvTokenList()
		assert.NotEmpty(t, kvTokens)
		for _, token := range kvTokens {
			assert.Equal(t, saSecretId, token)
		}
		_, err := os.Stat(filepath.Join(consulCfg.TargetFolder, constants.NcDiagMode))
		assert.True(t, os.IsNotExist(err))
	})
}
