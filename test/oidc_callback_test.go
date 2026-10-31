package test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/OpenListTeam/OpenList/v4/server/common"
	"github.com/OpenListTeam/OpenList/v4/server/handles"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

func TestOIDCCallbackRejectsIncorrectNonce(t *testing.T) {
	gin.SetMode(gin.TestMode)
	conf.URL = &url.URL{Path: "/"}
	common.SecretKey = []byte("test-secret-key-for-binding")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	var issuer, challenge, receivedVerifier string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "key", "use": "sig", "alg": "RS256", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			receivedVerifier = r.Form.Get("code_verifier")
			sum := sha256.Sum256([]byte(receivedVerifier))
			if receivedVerifier == "" || enc(sum[:]) != challenge {
				t.Error("token exchange did not include matching PKCE verifier")
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": issuer, "aud": "client", "sub": "subject", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": "incorrect"})
			token.Header["kid"] = "key"
			signed, signErr := token.SignedString(key)
			if signErr != nil {
				t.Error(signErr)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": signed})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	defer op.Cache.ClearAll()
	for k, v := range map[string]string{conf.SSOLoginEnabled: "true", conf.SSOLoginPlatform: "OIDC", conf.SSOClientId: "client", conf.SSOClientSecret: "secret", conf.SSOEndpointName: issuer, conf.SSOExtraScopes: "", conf.SSOCompatibilityMode: "false"} {
		op.Cache.SetSetting(k, &model.SettingItem{Key: k, Value: v})
	}
	start := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(start)
	c.Request = httptest.NewRequest("GET", "https://site.example/api/auth/sso?method=get_sso_id", nil)
	handles.SSOLoginRedirect(c)
	if start.Code != http.StatusFound {
		t.Fatalf("start: %s", start.Body.String())
	}
	location, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	challenge = location.Query().Get("code_challenge")
	callback := httptest.NewRecorder()
	cc, _ := gin.CreateTestContext(callback)
	cc.Request = httptest.NewRequest("GET", "https://site.example/api/auth/sso_callback?method=get_sso_id&state="+url.QueryEscape(location.Query().Get("state"))+"&code=code", nil)
	for _, cookie := range start.Result().Cookies() {
		cc.Request.AddCookie(cookie)
	}
	handles.OIDCLoginCallback(cc)
	if receivedVerifier == "" {
		t.Fatal("token exchange was not reached")
	}
	if !strings.Contains(callback.Body.String(), "invalid ID token nonce") {
		t.Fatalf("incorrect nonce was not rejected: %s", callback.Body.String())
	}
}
