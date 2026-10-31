package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/OpenListTeam/OpenList/v4/server/handles"
	"github.com/gin-gonic/gin"
)

func TestOIDCStartAndBrowserBinding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	conf.URL = &url.URL{Path: "/"}
	var issuer string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			t.Errorf("unexpected provider path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
	}))
	defer provider.Close()
	issuer = provider.URL
	defer op.Cache.ClearAll()
	for key, value := range map[string]string{conf.SSOLoginEnabled: "true", conf.SSOLoginPlatform: "OIDC", conf.SSOClientId: "client", conf.SSOClientSecret: "secret", conf.SSOEndpointName: issuer, conf.SSOExtraScopes: "", conf.SSOCompatibilityMode: "false"} {
		op.Cache.SetSetting(key, &model.SettingItem{Key: key, Value: value})
	}
	for _, method := range []string{"sso_get_token", "get_sso_id"} {
		t.Run(method, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("GET", "https://site.example/api/auth/sso?method="+method, nil)
			handles.SSOLoginRedirect(c)
			if w.Code != http.StatusFound {
				t.Fatalf("start status %d: %s", w.Code, w.Body.String())
			}
			location, err := url.Parse(w.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			q := location.Query()
			if q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
				t.Fatal("missing authorization protections")
			}
			var cookie *http.Cookie
			for _, item := range w.Result().Cookies() {
				if strings.HasPrefix(item.Name, "openlist_oidc_") {
					cookie = item
				}
			}
			if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatal("invalid browser cookie")
			}
			callback := httptest.NewRecorder()
			cc, _ := gin.CreateTestContext(callback)
			cc.Request = httptest.NewRequest("GET", "https://site.example/api/auth/sso_callback?method="+method+"&state="+url.QueryEscape(q.Get("state"))+"&code=x", nil)
			handles.OIDCLoginCallback(cc)
			if !strings.Contains(callback.Body.String(), "incorrect or expired state") {
				t.Fatalf("missing cookie accepted: %s", callback.Body.String())
			}
		})
	}
}
