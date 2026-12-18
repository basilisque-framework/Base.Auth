<!--
   Copyright 2026 Alexander Stärk

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
-->
# Local user authentication

ASP.NET Core Identity handles local credentials, password hashing, lockout, account
recovery tokens, and authenticator-based two-factor sign-in. OpenIddict handles the
authorization request, code exchange, and token issuance. The local admission service
resolves the account to a stable product user ID and, when assigned, an application context.

Local accounts use Argon2id through Geralt and libsodium. The default uses 64 MiB of memory
and three passes. The encoded password hash includes the salt and cost parameters.
Applications with hashes from pre-release builds can reset those passwords or
register a transition `IPasswordHasher<LocalUser>` before calling `AddBaseAuthLocalUsers()`.

## Integrate the host

Register [Base.Auth's OpenIddict server and API validation](m2m.md#integrate-an-aspnet-core-host)
and apply the database migrations for the selected provider. Enable the local account
module and choose an Identity store and a login UI.

```csharp
services.AddBaseAuthLocalUsers()
    .AddBaseAuthRelationalUserStore()
    .AddDefaultUI();
```

`AddDefaultUI()` comes from `Microsoft.AspNetCore.Identity.UI`. Add Razor Pages and
map them in the host. Protect Identity's account management pages with the Identity
application cookie scheme. The [reference host](../samples/MachineService/Program.cs)
shows that policy and disables the public registration page.

After `UseAuthentication()` and `UseAuthorization()`, call
`MapBaseAuthTokenEndpoint()` and `MapBaseAuthLocalUserAuthorization()`. Protect user
API endpoints with `RequireAuthorization(BaseAuthPolicies.User)` and read the product
identity through `User.GetBaseAuthActor()`. The Identity cookie is used by the login
UI. API requests use an access token.

Use the default Identity store with `AddBaseAuthRelationalUserStore()` or register an
application-specific Identity store. Register a custom `ILocalUserAdmission` before
calling `AddBaseAuthLocalUsers()` to resolve the user's product ID and context from an
existing product store. The admission service has no HTTP or OpenIddict dependency.
Provision accounts through trusted application code and assign a context when the
product uses one. The reference host disables public registration. User access tokens
omit `context_id` when no context is assigned. A product with users who belong to
multiple tenants can check their tenant-specific roles using the user ID and the
tenant requested by the API call.

### Database migrations

`LocalIdentityDbContext` uses the standard Identity model with Base.Auth table names,
an optional application context, account status, and a unique normalized email index.
New accounts use UUIDv7 `Guid` keys. Identity uses the same Basilisque provider
configuration and `AuthDbContext` connection settings as the protocol store.
Each provider assembly contains `Migrations/Auth` for `AuthDbContext` and
`Migrations/Identity` for `LocalIdentityDbContext`. Both contexts record
applied migration IDs in `__BASAuthMigrationsHistory`. Migration IDs must be unique
across the two Base.Auth contexts for each provider.

`AddBaseAuthRelationalPersistence()` registers the protocol initializer.
`AddBaseAuthRelationalUserStore()` adds the Identity initializer. A setup runner can
resolve `IEnumerable<IDbInitializer>` in a scope and apply each registered context
with `MigrateDatabase()`. The reference host uses this mechanism for
`--initialize-database`. When using a custom Identity store, its integration owns
the account schema and its migrations.

## Provision an account and a client

Run from the repository root. The reference host uses SQLite and a trusted development
HTTPS certificate by default. Set `BASE_AUTH_LOCAL_USER_PASSWORD` in the provisioning
process environment and remove it when the command completes.

```powershell
dotnet run --project samples/MachineService -f net10.0 -- --initialize-database true --create-user reader@example.test
dotnet run --project samples/MachineService -f net10.0 -- --register-user-client desktop-demo --redirect-uri http://127.0.0.1:8765/callback
dotnet run --project samples/MachineService -f net10.0
```

Pass `--context demo-installation` to `--create-user` to assign an application context.

Configure your OIDC client as a public client with authority `https://localhost:7443/`,
client ID `desktop-demo`, the registered redirect URI, response type `code`, S256 PKCE,
and scope `openid`. The sample registration grants `BaseAuthClientPermissions.UnscopedApiAccess`
so the server can issue an access token for the API with an empty static API scope list.
The client opens the system browser and handles the callback
at the registered redirect URI. Use the resulting access token to call
`https://localhost:7443/api/me`. The M2M sample client uses its separate client registration
and calls `/api/ping`.

For a product with custom API scopes, register the scopes that each browser client
may request through OpenIddict scope permissions. A request such as
`scope=openid reports` also requires the user to have an effective permission
bound to `reports`. Requesting only `openid` in this mode keeps the login separate from
product API access. See [API scopes](authorization.md#optional-api-scopes).

The Identity account UI is under `/Identity/Account`. Users can change their password
and enroll an authenticator from the account management pages. Configure an Identity
email sender and account confirmation policy in a host that uses email verification
or self-service password recovery. The reference host uses administrative password
reset and does not deliver email.

```powershell
dotnet run --project samples/MachineService -f net10.0 -- --reset-user-password reader@example.test
dotnet run --project samples/MachineService -f net10.0 -- --disable-user reader@example.test
dotnet run --project samples/MachineService -f net10.0 -- --enable-user reader@example.test
```

The password reset command also reads `BASE_AUTH_LOCAL_USER_PASSWORD`. Disabling an
account blocks sign-in, authorization code exchange and refresh. Already issued
access tokens can remain valid until expiry. The local user flow uses short-lived
access tokens and can reuse the browser session for repeat authorization.

### Register OpenID Connect clients from application code

Resolve `IOidcClientRegistry` from a service scope after applying the
authentication migrations. Client IDs and callback addresses are supplied by
the application. Keep confidential client secrets on the web host.

```csharp
await registry.RegisterWebClientAsync("product-web", webCallback, webClientSecret,
    apiScopes: ["product.staff"], cancellationToken: cancellationToken);
await registry.RegisterPublicClientAsync("product-desktop", desktopLoopbackCallback,
    apiScopes: ["product.partner"], cancellationToken: cancellationToken);
```

Public browser clients can register an HTTPS callback. Public desktop clients
can register an HTTP callback on a loopback IP address. For a product with no
custom API scopes, pass `allowUnscopedApiAccess: true` to an approved client
that should receive API tokens. Repeating the same registration is safe.
Use explicit administration for changes such as secret rotation.
Set `AuthServerOptions.EnableClientCredentials = false` on a server that only
accepts user sign-in flows.

### Enable user refresh tokens

Set `AuthServerOptions.EnableUserRefreshTokens = true` and pass
`allowRefreshTokens: true` when registering each approved first-party OIDC
client. This registration is the server-side approval for offline access.
For an existing registration, change its refresh grant permission using explicit
administration. The client requests `offline_access` alongside `openid` and any
required API scopes in its authorization-code request. Refresh tokens require
persistent OpenIddict token and authorization storage. The existing Base.Auth
authentication schema already contains these tables.

Exchange the refresh token at the token endpoint with `grant_type=refresh_token`
and the registered client ID. A confidential client also authenticates. Each
successful exchange replaces the token. Reuse invalidates the refresh token
family, so clients should serialize refresh requests for a session, store the
replacement and start a fresh sign-in flow after `invalid_grant`. The family
expires after `AuthServerOptions.UserRefreshTokenLifetime` (eight hours by default)
from initial issuance. Rotating a token preserves that deadline.

Refresh rechecks sign-in eligibility, the security stamp and the original scope
grants. A refresh request can narrow the scopes in the new access token within
that grant. If it explicitly narrows an API grant, the request must still
include scopes that permit API access. For a PWA with a backend-for-frontend,
keep the refresh token on the web host and give the browser a session cookie.

### Require a password change at next sign-in

From an authorized administration operation, call
`users.RequirePasswordChangeAsync(user)` on the registered
`UserManager<LocalUser>` and check its `IdentityResult`. The extension is in
`Basilisque.Base.Auth.Server.Identity`. The account must already have a password.
Apply the local Identity migrations before using this feature.

The next successful credential check creates a short-lived cookie for the
password-change page mapped by `MapBaseAuthLocalUserAuthorization()`. Base.Auth
completes the regular sign-in and resumes the local return URL after the user
chooses a different password. A successful Identity password reset also clears
the requirement. Requiring a change invalidates pending authorization codes
and rotates the account's security stamp. Already issued access tokens remain
valid until expiry.

Use a persistent, protected ASP.NET Core Data Protection key ring in production.
Share it across instances of the same host so Identity cookies and recovery tokens
can be validated across restarts and instances.
