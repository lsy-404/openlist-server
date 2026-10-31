# Findings

The deployed native version supports neither PKCE nor nonce. The identity provider requires PKCE S256 and nonce. Existing account-binding proof remains intact. A full handler-suite run failed the existing Windows path comparison test, outside the authentication change.
