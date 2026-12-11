package kubelogin

import (
	"context"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/int128/kubelogin/pkg/infrastructure/clock"
	"github.com/int128/kubelogin/pkg/infrastructure/logger"
	kubeconfigloader "github.com/int128/kubelogin/pkg/kubeconfig/loader"
	"github.com/int128/kubelogin/pkg/kubeconfig/writer"
	"github.com/int128/kubelogin/pkg/oidc"
	"github.com/int128/kubelogin/pkg/usecases/authentication"
	"github.com/int128/kubelogin/pkg/usecases/standalone"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/clientcmd/api"
)

const testUser = "test-user"

type fakeAuthentication struct {
	calls []authentication.Input
	out   oidc.TokenSet
}

func (f *fakeAuthentication) Do(_ context.Context, in authentication.Input) (*authentication.Output, error) {
	f.calls = append(f.calls, in)
	return &authentication.Output{TokenSet: f.out}, nil
}

func testIDToken(t *testing.T, sub string, expiry time.Time) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	payload := fmt.Sprintf(`{"sub":%q,"exp":%d}`, sub, expiry.Unix())
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func writeKubeconfig(t *testing.T, authProviderConfig map[string]string) string {
	t.Helper()
	cfg := api.NewConfig()
	cfg.CurrentContext = "test-context"
	cfg.Contexts["test-context"] = &api.Context{Cluster: "test-cluster", AuthInfo: testUser}
	cfg.AuthInfos[testUser] = &api.AuthInfo{
		AuthProvider: &api.AuthProviderConfig{Name: "oidc", Config: authProviderConfig},
	}
	filename := filepath.Join(t.TempDir(), "config")
	require.NoError(t, clientcmd.WriteToFile(*cfg, filename))
	t.Setenv("KUBECONFIG", filename)
	return filename
}

func TestStandaloneDoForceRefresh(t *testing.T) {
	validCachedToken := testIDToken(t, "cached", time.Now().Add(time.Hour))
	newToken := testIDToken(t, "new", time.Now().Add(time.Hour))

	tests := []struct {
		name             string
		forceRefresh     bool
		cachedTokens     map[string]string
		wantAuthCalls    int
		wantIDToken      string
		wantRefreshToken string
	}{
		{
			name:             "valid cached token is reused without force refresh",
			cachedTokens:     map[string]string{"id-token": validCachedToken, "refresh-token": "cached-refresh-token"},
			wantAuthCalls:    0,
			wantIDToken:      validCachedToken,
			wantRefreshToken: "cached-refresh-token",
		},
		{
			name:             "force refresh replaces a valid cached token",
			forceRefresh:     true,
			cachedTokens:     map[string]string{"id-token": validCachedToken, "refresh-token": "cached-refresh-token"},
			wantAuthCalls:    1,
			wantIDToken:      newToken,
			wantRefreshToken: "new-refresh-token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authProviderConfig := map[string]string{
				"client-id":      "test-client",
				"idp-issuer-url": "https://dex.example.com",
			}
			for k, v := range tt.cachedTokens {
				authProviderConfig[k] = v
			}
			filename := writeKubeconfig(t, authProviderConfig)

			auth := &fakeAuthentication{out: oidc.TokenSet{IDToken: newToken, RefreshToken: "new-refresh-token"}}
			s := &Standalone{
				standalone: &standalone.Standalone{
					Authentication:   auth,
					KubeconfigLoader: &kubeconfigloader.Loader{},
					KubeconfigWriter: &writer.Writer{},
					Logger:           logger.New(),
					Clock:            &clock.Real{},
				},
			}

			require.NoError(t, s.Do(context.Background(), &AuthenticationOptions{ForceRefresh: tt.forceRefresh}))

			require.Len(t, auth.calls, tt.wantAuthCalls)
			if tt.forceRefresh {
				// A nil cached token set means kubelogin skips the refresh-token grant.
				assert.Nil(t, auth.calls[0].CachedTokenSet)
			}

			written, err := clientcmd.LoadFromFile(filename)
			require.NoError(t, err)
			got := written.AuthInfos[testUser].AuthProvider.Config
			assert.Equal(t, tt.wantIDToken, got["id-token"])
			assert.Equal(t, tt.wantRefreshToken, got["refresh-token"])
			assert.Equal(t, "test-client", got["client-id"])
		})
	}
}
