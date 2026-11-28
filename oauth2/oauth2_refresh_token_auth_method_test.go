// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	hydra "github.com/ory/hydra-client-go/v2"
	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/x/configx"
	"github.com/ory/x/ioutilx"
)

// When a client's token_endpoint_auth_method changes after a refresh token was
// issued, the refresh token chain must be rejected and revoked. Tokens issued to
// a public client must keep working without a secret.
func TestRefreshTokenAfterClientAuthMethodChange(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	for dbName, reg := range testhelpers.ConnectDatabases(t, true, driver.WithConfigOptions(configx.WithValues(map[string]any{
		config.KeyAccessTokenStrategy: "opaque",
		config.KeyRefreshTokenHook:    "",
	}))) {
		t.Run("registry="+dbName, func(t *testing.T) {
			t.Parallel()

			publicTS, adminTS := testhelpers.NewOAuth2Server(ctx, t, reg)

			adminClient := hydra.NewAPIClient(hydra.NewConfiguration())
			adminClient.GetConfig().Servers = hydra.ServerConfigurations{{URL: adminTS.URL}}

			subject := "auth-method-change-subject"

			refreshWithoutSecret := func(t *testing.T, clientID, refreshToken string) *http.Response {
				req, err := http.NewRequest("POST", publicTS.URL+"/oauth2/token", strings.NewReader(url.Values{
					"grant_type":    []string{"refresh_token"},
					"refresh_token": []string{refreshToken},
					"client_id":     []string{clientID},
				}.Encode()))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				resp, err := testhelpers.NewTestClient(t).Do(req)
				require.NoError(t, err)
				return resp
			}

			t.Run("case=refresh token of a client that was turned public is rejected and the chain revoked", func(t *testing.T) {
				c, conf := newOAuth2Client(t, reg, testhelpers.NewCallbackURL(t, "callback", testhelpers.HTTPServerNotImplementedHandler))
				testhelpers.NewLoginConsentUI(t, reg.Config(),
					acceptLoginHandler(t, c, adminClient, reg, subject, nil),
					acceptConsentHandler(t, c, adminClient, reg, subject, nil),
				)

				code, _ := getAuthorizeCode(t, conf, nil)
				require.NotEmpty(t, code)
				token, err := conf.Exchange(ctx, code)
				require.NoError(t, err)
				require.NotEmpty(t, token.RefreshToken)

				// Turn the confidential client into a public client. Existing
				// tokens are not touched by the update.
				c.TokenEndpointAuthMethod = "none"
				require.NoError(t, reg.ClientManager().UpdateClient(ctx, c))

				// A leaked refresh token must not be usable without a secret now.
				resp := refreshWithoutSecret(t, c.GetID(), token.RefreshToken)
				defer resp.Body.Close() //nolint:errcheck
				require.Equal(t, http.StatusBadRequest, resp.StatusCode)
				body := string(ioutilx.MustReadAll(resp.Body))
				assert.Contains(t, body, "invalid_grant")
				assert.Contains(t, body, "token endpoint authentication method changed")

				// The whole token chain must have been revoked.
				assert.False(t, testhelpers.IntrospectToken(t, token.RefreshToken, adminTS).Get("active").Bool(), "refresh token should be revoked")
				assert.False(t, testhelpers.IntrospectToken(t, token.AccessToken, adminTS).Get("active").Bool(), "access token should be revoked")
			})

			t.Run("case=public client can still refresh tokens issued to it", func(t *testing.T) {
				c, conf := newOAuth2Client(t, reg, testhelpers.NewCallbackURL(t, "callback", testhelpers.HTTPServerNotImplementedHandler), func(c *client.Client) {
					c.TokenEndpointAuthMethod = "none"
					c.Secret = ""
				})
				conf.ClientSecret = ""
				testhelpers.NewLoginConsentUI(t, reg.Config(),
					acceptLoginHandler(t, c, adminClient, reg, subject, nil),
					acceptConsentHandler(t, c, adminClient, reg, subject, nil),
				)

				code, _ := getAuthorizeCode(t, conf, nil)
				require.NotEmpty(t, code)
				token, err := conf.Exchange(ctx, code)
				require.NoError(t, err)
				require.NotEmpty(t, token.RefreshToken)

				// Refreshing without a secret keeps working for tokens that were
				// issued to a public client.
				token.Expiry = token.Expiry.AddDate(0, 0, -1)
				refreshedToken, err := conf.TokenSource(ctx, token).Token()
				require.NoError(t, err)
				require.NotEmpty(t, refreshedToken.RefreshToken)
				assert.NotEqual(t, token.RefreshToken, refreshedToken.RefreshToken)

				// And the rotated token can be refreshed as well.
				refreshedToken.Expiry = refreshedToken.Expiry.AddDate(0, 0, -1)
				secondToken, err := conf.TokenSource(ctx, refreshedToken).Token()
				require.NoError(t, err)
				require.NotEmpty(t, secondToken.RefreshToken)
			})

			t.Run("case=metadata-only client update does not affect existing refresh tokens", func(t *testing.T) {
				c, conf := newOAuth2Client(t, reg, testhelpers.NewCallbackURL(t, "callback", testhelpers.HTTPServerNotImplementedHandler))
				testhelpers.NewLoginConsentUI(t, reg.Config(),
					acceptLoginHandler(t, c, adminClient, reg, subject, nil),
					acceptConsentHandler(t, c, adminClient, reg, subject, nil),
				)

				code, _ := getAuthorizeCode(t, conf, nil)
				require.NotEmpty(t, code)
				token, err := conf.Exchange(ctx, code)
				require.NoError(t, err)
				require.NotEmpty(t, token.RefreshToken)

				// Update metadata only, the token endpoint auth method stays the same.
				c.Name = "renamed-client"
				c.Secret = "" // keep the previously stored secret
				require.NoError(t, reg.ClientManager().UpdateClient(ctx, c))

				token.Expiry = token.Expiry.AddDate(0, 0, -1)
				refreshedToken, err := conf.TokenSource(ctx, token).Token()
				require.NoError(t, err)
				require.NotEmpty(t, refreshedToken.RefreshToken)
			})
		})
	}
}
