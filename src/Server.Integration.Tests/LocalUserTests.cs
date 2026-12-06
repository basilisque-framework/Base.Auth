/*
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
*/

using Basilisque.Base.Auth.Abstractions.Identity;
using Basilisque.Base.Auth.Authorization;
using Basilisque.Base.Auth.Authorization.Abstractions;
using Basilisque.Base.Auth.Server.ClientAuth;
using Basilisque.Base.Auth.Server.Configuration;
using Basilisque.Base.Auth.Server.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Localization;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Basilisque.Base.Auth.Server.Integration.Tests;

/// <summary>Exercises Identity persistence and user authorization through the real OpenIddict endpoints.</summary>
[Category("Integration")]
public sealed class LocalUserTests
{
    internal const string Email = "reader@example.test";
    internal const string Password = "LocalIntegration!123";
    private const string ClientId = "user-client";
    private const string Redirect = "https://client.example/callback";
    private const string Verifier = "test-code-verifier-with-at-least-43-characters";
    private const string WebClientSecret = "first-party-web-integration-test-secret";

    /// <summary>Checks that an identical confidential client registration can be repeated.</summary>
    [Test]
    public async Task RegisterWebClientAsync_ShouldReuseRegistration_WhenTheConfigurationMatches()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        await using var scope = environment.CreateScope();
        var registry = scope.ServiceProvider.GetRequiredService<IOidcClientRegistry>();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var redirect = new Uri(Redirect);
        const string secret = "first-party-web-integration-test-secret";
        await registry.RegisterWebClientAsync(ClientId, redirect, secret, apiScopes: ["systemhaus.staff"]);
        var original = (await applications.FindByClientIdAsync(ClientId))!;

        // Act
        await registry.RegisterWebClientAsync(ClientId, redirect, secret, apiScopes: ["systemhaus.staff"]);

        // Assert
        var registered = (await applications.FindByClientIdAsync(ClientId))!;
        await Assert.That(await applications.GetIdAsync(registered)).IsEqualTo(await applications.GetIdAsync(original));
        await Assert.That(await applications.HasPermissionAsync(registered, Permissions.Prefixes.Scope + "systemhaus.staff")).IsTrue();
    }

    /// <summary>Checks that a user-only server rejects client credentials while retaining its authorization-code flow.</summary>
    [Test]
    public async Task ExchangeAsync_ShouldRejectClientCredentials_WhenOnlyUserSignInIsEnabled()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true,
            configureServices: services => services.Configure<AuthServerOptions>(options => options.EnableClientCredentials = false));

        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion());

        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo(Errors.UnsupportedGrantType);
    }

    /// <summary>Checks that the token carries the admitted internal identity.</summary>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task ExchangeCodeAsync_ShouldIssueUserToken_ForProvisionedLocalUser(bool hasContext)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        var contextId = hasContext ? ProtocolTestEnvironment.ContextId : null;
        var userId = await provisionAsync(environment, contextId);
        var code = await authorizeAsync(environment);
        // Act
        using var response = await exchangeAsync(environment, code, Verifier);
        // Assert
        var body = await response.Content.ReadAsStringAsync();
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK).Because(body);
        using var tokens = JsonDocument.Parse(body);
        var jwt = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.RootElement.GetProperty("access_token").GetString());
        await Assert.That(jwt.Subject).IsEqualTo(userId);
        await Assert.That(Guid.Parse(jwt.Subject).Version).IsEqualTo(7);
        await Assert.That(jwt.GetClaim("actor_type").Value).IsEqualTo("user");
        await Assert.That(jwt.TryGetClaim("context_id", out var contextClaim) ? contextClaim.Value : null).IsEqualTo(contextId);
        await Assert.That(jwt.TryGetClaim("base_auth.local_security_stamp", out _)).IsFalse();
    }

    /// <summary>Checks that both public and confidential user clients can rotate an opted-in refresh token.</summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RefreshAsync_ShouldReturnNewToken_ForAnOptedInClient(bool confidential)
    {
        // Arrange
        await using var environment = await createRefreshEnvironmentAsync();
        var refreshToken = await issueRefreshTokenAsync(environment, confidential);

        // Act
        using var response = await refreshAsync(environment, refreshToken, confidential);

        // Assert
        response.EnsureSuccessStatusCode();
        var rotated = await readRefreshTokenAsync(response);
        await Assert.That(rotated == refreshToken).IsFalse();
    }

    /// <summary>Checks that a reused refresh token invalidates its active successor.</summary>
    [Test]
    public async Task RefreshAsync_ShouldInvalidateSuccessor_WhenPreviousTokenIsReused()
    {
        // Arrange
        await using var environment = await createRefreshEnvironmentAsync();
        var refreshToken = await issueRefreshTokenAsync(environment);
        using var rotation = await refreshAsync(environment, refreshToken);
        var successor = await readRefreshTokenAsync(rotation);
        using var replay = await refreshAsync(environment, refreshToken);
        await Assert.That(replay.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

        // Act
        using var response = await refreshAsync(environment, successor);

        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo(Errors.InvalidGrant);
    }

    /// <summary>Checks that concurrent requests can redeem a refresh token at most once.</summary>
    [Test]
    public async Task RefreshAsync_ShouldSucceedOnce_WhenTwoRequestsReachRedemptionTogether()
    {
        // Arrange
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var arrivals = 0;
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true,
            configureServices: services =>
            {
                services.Configure<AuthServerOptions>(options => options.EnableUserRefreshTokens = true);
                services.AddOpenIddict().AddServer(options =>
                    options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(handler => handler
                        .SetOrder(OpenIddictServerHandlers.RedeemTokenEntry.Descriptor.Order - 500)
                        .UseInlineHandler(async context =>
                        {
                            if (context.Request?.IsRefreshTokenGrantType() != true)
                                return;
                            if (Interlocked.Increment(ref arrivals) == 2)
                                ready.SetResult();
                            await ready.Task.WaitAsync(TimeSpan.FromSeconds(15), context.CancellationToken);
                        })));
            });
        var refreshToken = await issueRefreshTokenAsync(environment);

        // Act
        var responses = await Task.WhenAll(refreshAsync(environment, refreshToken), refreshAsync(environment, refreshToken));

        // Assert
        using var first = responses[0];
        using var second = responses[1];
        await Assert.That(responses.Count(response => response.StatusCode == HttpStatusCode.OK)).IsEqualTo(1);
        await Assert.That(responses.Count(response => response.StatusCode == HttpStatusCode.BadRequest)).IsEqualTo(1);
    }

    /// <summary>Checks that a refresh token grant uses the current permissions of the user.</summary>
    [Test]
    public async Task RefreshAsync_ShouldRejectGrant_WhenScopePermissionWasRevoked()
    {
        // Arrange
        await using var environment = await createRefreshEnvironmentAsync(apiScopes: true);
        var userId = await provisionAsync(environment, apiScope: "reports", allowRefreshTokens: true);
        await configureReportScope(environment, userId);
        var code = await authorizeAsync(environment, "openid offline_access reports");
        using var initial = await exchangeAsync(environment, code, Verifier);
        var refreshToken = await readRefreshTokenAsync(initial);
        await using var scope = environment.CreateScope();
        await scope.ServiceProvider.GetRequiredService<IPermissionManagement>().DeleteRole("reader");

        // Act
        using var response = await refreshAsync(environment, refreshToken);

        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo(Errors.InvalidGrant);
    }

    /// <summary>Checks that both the server and the client have to opt in to offline access.</summary>
    [Test]
    [Arguments(false, true)]
    [Arguments(true, false)]
    public async Task AuthorizeAsync_ShouldRejectOfflineAccess_WithoutBothOptIns(bool serverEnabled, bool clientEnabled)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true,
            configureServices: services => services.Configure<AuthServerOptions>(options => options.EnableUserRefreshTokens = serverEnabled));
        await provisionAsync(environment, allowRefreshTokens: clientEnabled);
        using var request = new HttpRequestMessage(HttpMethod.Get, authorizationUrl("openid offline_access"));
        request.Headers.Add("Cookie", await signInAsync(environment));

        // Act
        using var response = await environment.Http.SendAsync(request);

        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.BadRequest)
            .Because(await response.Content.ReadAsStringAsync());
    }

    /// <summary>Checks that a token with a user identity can authorize the API without a context claim.</summary>
    [Test]
    public async Task UserPolicy_ShouldAcceptUserToken_WithoutContextClaim()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        await provisionAsync(environment, contextId: null);
        var code = await authorizeAsync(environment);
        using var exchange = await exchangeAsync(environment, code, Verifier);
        exchange.EnsureSuccessStatusCode();
        using var tokens = JsonDocument.Parse(await exchange.Content.ReadAsStringAsync());
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/me");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.RootElement.GetProperty("access_token").GetString());

        // Act
        using var response = await environment.Http.SendAsync(request);

        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    /// <summary>Checks that an explicit scope must be allowed for the OAuth client and for the user.</summary>
    [Test]
    [Arguments(true, true, true)]
    [Arguments(true, false, false)]
    [Arguments(false, true, false)]
    public async Task Authorize_ShouldGrantApiScope_WhenBothTheUserAndClientAreAuthorized(
        bool userAllowed, bool clientAllowed, bool expected)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true, apiScopes: true);
        var userId = await provisionAsync(environment, apiScope: clientAllowed ? "reports" : null);
        await configureReportScope(environment, userAllowed ? userId : null);
        using var request = new HttpRequestMessage(HttpMethod.Get, authorizationUrl("openid reports"));
        request.Headers.Add("Cookie", await signInAsync(environment));
        // Act
        using var response = await environment.Http.SendAsync(request);
        // Assert
        var result = QueryHelpers.ParseQuery(response.Headers.Location?.Query);
        await Assert.That(result.ContainsKey("code")).IsEqualTo(expected);
        await Assert.That(result.TryGetValue("error", out var error) ? error.ToString() : null)
            .IsEqualTo(expected ? null : Errors.InvalidScope);
    }

    /// <summary>Checks that OpenID Connect login does not implicitly grant API access with dynamic scopes.</summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ExchangeCodeAsync_ShouldOmitApiAudience_WhenOnlyOpenIdIsRequested(bool configureDefaultScope)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true, apiScopes: true);
        var userId = await provisionAsync(environment, apiScope: "reports");
        if (configureDefaultScope)
            await configureReportScope(environment, userId);
        var code = await authorizeAsync(environment);
        // Act
        using var response = await exchangeAsync(environment, code, Verifier);
        // Assert
        response.EnsureSuccessStatusCode();
        using var tokens = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var jwt = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.RootElement.GetProperty("access_token").GetString());
        await Assert.That(jwt.Audiences.Contains(ProtocolTestEnvironment.Audience)).IsFalse();
    }

    /// <summary>Checks that a granted custom scope reaches the API access token.</summary>
    [Test]
    public async Task ExchangeCodeAsync_ShouldIssueScopedApiToken_ForAnAuthorizedUserAndClient()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true, apiScopes: true);
        var userId = await provisionAsync(environment, apiScope: "reports");
        await configureReportScope(environment, userId);
        var code = await authorizeAsync(environment, "openid reports");
        // Act
        using var response = await exchangeAsync(environment, code, Verifier);
        // Assert
        response.EnsureSuccessStatusCode();
        using var tokens = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var jwt = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.RootElement.GetProperty("access_token").GetString());
        await Assert.That(jwt.Audiences.Contains(ProtocolTestEnvironment.Audience) && jwt.GetClaim("scope").Value.Split(' ').Contains("reports")).IsTrue();
    }

    /// <summary>Checks that an outstanding code cannot authorize a scope after the role has been revoked.</summary>
    [Test]
    public async Task ExchangeCodeAsync_ShouldRejectCode_WhenTheUserLosesTheRequestedApiScope()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true, apiScopes: true);
        var userId = await provisionAsync(environment, apiScope: "reports");
        await configureReportScope(environment, userId);
        var code = await authorizeAsync(environment, "openid reports");
        await using var services = environment.CreateScope();
        await services.ServiceProvider.GetRequiredService<IPermissionManagement>().DeleteRole("reader");
        // Act
        using var response = await exchangeAsync(environment, code, Verifier);
        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo(Errors.InvalidGrant);
    }

    /// <summary>Checks that a browser login cannot bypass the code verifier.</summary>
    [Test]
    public async Task ExchangeCodeAsync_ShouldRejectWrongVerifier_ForAuthorizationCode()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        await provisionAsync(environment);
        var code = await authorizeAsync(environment);
        // Act
        using var response = await exchangeAsync(environment, code, Verifier + "-wrong");
        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
    }

    /// <summary>Checks that disabling a user invalidates a pending code.</summary>
    [Test]
    public async Task ExchangeCodeAsync_ShouldRejectCode_WhenAccountWasDisabled()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        var userId = await provisionAsync(environment);
        var code = await authorizeAsync(environment);
        await using var scope = environment.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<LocalUser>>();
        var user = await users.FindByIdAsync(userId) ?? throw new InvalidOperationException("Test user is missing.");
        user.Enabled = false;
        await ensureSuccessAsync(users.UpdateSecurityStampAsync(user));
        // Act
        using var response = await exchangeAsync(environment, code, Verifier);
        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
    }

    /// <summary>A pending password change uses a restricted cookie until the password is changed.</summary>
    [Test]
    public async Task AuthorizeAsync_ShouldIssueCodeOnlyAfterPasswordChange_WhenChangeIsRequired()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        var userId = await provisionAsync(environment);
        await requireChangeAsync(environment, userId);
        using var login = await environment.Http.PostAsync("/test/sign-in", content: null);
        login.EnsureSuccessStatusCode();
        var pendingCookie = readCookie(login, "__Host-Base.Auth.PasswordChange");
        var authorizeUrl = authorizationUrl();
        using var protectedAccount = await sendAsync(environment, HttpMethod.Get, new Uri("/test/account", UriKind.Relative), pendingCookie);
        await Assert.That(new Uri(ProtocolTestEnvironment.Issuer, protectedAccount.Headers.Location!).AbsolutePath)
            .IsEqualTo("/Identity/Account/RequiredPasswordChange");
        using var pending = await sendAsync(environment, HttpMethod.Get, new Uri(authorizeUrl, UriKind.Relative), pendingCookie);
        var changeUrl = pending.Headers.Location ?? throw new InvalidOperationException("The password-change redirect is missing.");
        await Assert.That(new Uri(ProtocolTestEnvironment.Issuer, changeUrl).AbsolutePath)
            .IsEqualTo("/Identity/Account/RequiredPasswordChange");
        using var page = await sendAsync(environment, HttpMethod.Get, changeUrl, pendingCookie);
        page.EnsureSuccessStatusCode();
        var antiforgeryCookie = page.Headers.GetValues("Set-Cookie").Select(value => value.Split(';')[0]).Single();
        var html = await page.Content.ReadAsStringAsync();
        var token = WebUtility.HtmlDecode(Regex.Match(html, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"").Groups[1].Value);
        var cookies = $"{pendingCookie}; {antiforgeryCookie}";
        const string newPassword = "ChangedIntegration!456";

        // Act
        using var change = await sendAsync(environment, HttpMethod.Post, changeUrl, cookies,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = token, ["currentPassword"] = Password,
                ["newPassword"] = newPassword, ["confirmPassword"] = newPassword
            }));

        // Assert
        await Assert.That(change.Headers.Location?.OriginalString).IsEqualTo(authorizeUrl);
        var session = readCookie(change, ".AspNetCore.Identity.Application");
        using var authorized = await sendAsync(environment, HttpMethod.Get, change.Headers.Location!, session);
        var code = QueryHelpers.ParseQuery(authorized.Headers.Location?.Query)["code"].ToString();
        await Assert.That(code).IsNotNullOrEmpty();
        using var exchange = await exchangeAsync(environment, code, Verifier);
        await Assert.That(exchange.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    /// <summary>A code issued before the switch cannot be exchanged after the account requires a password change.</summary>
    [Test]
    public async Task ExchangeCodeAsync_ShouldRejectExistingCode_WhenPasswordChangeBecomesRequired()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        var userId = await provisionAsync(environment);
        var code = await authorizeAsync(environment);
        await requireChangeAsync(environment, userId);

        // Act
        using var response = await exchangeAsync(environment, code, Verifier);

        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
    }

    /// <summary>An account can finish the requirement using a verified password-reset link.</summary>
    [Test]
    public async Task ResetPasswordAsync_ShouldClearRequirement_WhenResetSucceeds()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        var userId = await provisionAsync(environment);
        await requireChangeAsync(environment, userId);
        await using var scope = environment.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<LocalUser>>();
        var user = (await users.FindByIdAsync(userId))!;
        var token = await users.GeneratePasswordResetTokenAsync(user);

        // Act
        await ensureSuccessAsync(users.ResetPasswordAsync(user, token, "RecoveredIntegration!456"));

        // Assert
        await using var verification = environment.CreateScope();
        var saved = await verification.ServiceProvider.GetRequiredService<UserManager<LocalUser>>().FindByIdAsync(userId);
        await Assert.That(saved!.PasswordChangeRequired).IsFalse();
    }

    /// <summary>Checks that an application cookie alone cannot authorize a bearer API call.</summary>
    [Test]
    public async Task UserPolicy_ShouldRejectCookie_WhenAccessTokenIsMissing()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        await provisionAsync(environment);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/me");
        request.Headers.Add("Cookie", await signInAsync(environment));
        // Act
        using var response = await environment.Http.SendAsync(request);
        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
    }

    /// <summary>Checks that password failures persist and lock out the account.</summary>
    [Test]
    public async Task PasswordSignInAsync_ShouldRejectCorrectPassword_AfterRepeatedFailures()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true);
        await provisionAsync(environment);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var failure = await environment.Http.PostAsync("/test/sign-in?wrong-password=true", content: null);
        }
        // Act
        using var response = await environment.Http.PostAsync("/test/sign-in", content: null);
        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
    }

    /// <summary>Verifies that hosts can override a protocol description and retain the built-in translations for unhandled keys.</summary>
    [Test]
    [Arguments(false, "en", "Sign in to continue.")]
    [Arguments(true, "de", "Melden Sie sich an, um fortzufahren.")]
    [Arguments(true, "en", "Sign in to the staff portal.")]
    public async Task Authorize_ShouldUseHostTextOrSatelliteFallback_WhenSignInIsRequired(bool replaceLocalizer,
        string culture, string expected)
    {
        // Arrange
        var custom = Substitute.For<IStringLocalizer<AuthProtocolMessages>>();
        custom[AuthProtocolMessages.SignInRequired].Returns(_ => culture == "en"
            ? new LocalizedString(AuthProtocolMessages.SignInRequired, "Sign in to the staff portal.")
            : new LocalizedString(AuthProtocolMessages.SignInRequired, AuthProtocolMessages.SignInRequired, resourceNotFound: true));
        await using var environment = await ProtocolTestEnvironment.CreateAsync(localUsers: true,
            configureServices: replaceLocalizer ? services => services.AddSingleton(custom) : null);
        await provisionAsync(environment);
        using var request = new HttpRequestMessage(HttpMethod.Get, QueryHelpers.AddQueryString("/connect/authorize",
            new Dictionary<string, string?>
            {
                ["client_id"] = ClientId,
                ["redirect_uri"] = Redirect,
                ["response_type"] = "code",
                ["scope"] = "openid",
                ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier))),
                ["code_challenge_method"] = "S256",
                ["prompt"] = "none"
            }));
        request.Headers.AcceptLanguage.ParseAdd(culture);

        // Act
        using var response = await environment.Http.SendAsync(request);

        // Assert
        var parameters = QueryHelpers.ParseQuery(response.Headers.Location?.Query);
        await Assert.That(parameters["error"].ToString()).IsEqualTo(Errors.LoginRequired);
        await Assert.That(parameters["error_description"].ToString()).IsEqualTo(expected);
    }

    private static async Task<string> provisionAsync(ProtocolTestEnvironment environment,
        string? contextId = ProtocolTestEnvironment.ContextId, string? apiScope = null, bool allowRefreshTokens = false,
        bool confidential = false)
    {
        await using var scope = environment.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<LocalUser>>();
        var user = new LocalUser { UserName = Email, Email = Email, ContextId = contextId };
        await ensureSuccessAsync(users.CreateAsync(user, Password));
        var registry = scope.ServiceProvider.GetRequiredService<IOidcClientRegistry>();
        string[] apiScopes = apiScope is null ? [] : [apiScope];
        if (confidential)
            await registry.RegisterWebClientAsync(ClientId, new Uri(Redirect), WebClientSecret, apiScopes,
                allowUnscopedApiAccess: true, allowRefreshTokens: allowRefreshTokens);
        else
            await registry.RegisterPublicClientAsync(ClientId, new Uri(Redirect), apiScopes,
                allowUnscopedApiAccess: true, allowRefreshTokens: allowRefreshTokens);
        return user.Id.ToString("D");
    }

    private static async Task configureReportScope(ProtocolTestEnvironment environment, string? userId)
    {
        await using var services = environment.CreateScope();
        var scopes = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
        var permissions = services.ServiceProvider.GetRequiredService<IPermissionManagement>();
        await scopes.SaveScope(new ApiScope("reports", isDefault: true));
        await permissions.CreateObjectType(new PermissionObjectType("report-type", ["read"]));
        await permissions.CreateObject(new PermissionObject("report", "report-type"));
        await scopes.SetScopes("report", "read", ["reports"]);
        if (userId is not null)
        {
            await permissions.SaveRole(new PermissionRole("reader", [new RolePermissionRule("report", "read", PermissionEffect.Allow)]));
            await permissions.AssignRole(new RoleAssignment("reader", BaseAuthClaims.User, userId, ProtocolTestEnvironment.ApplicationScope));
        }
    }

    private static async Task requireChangeAsync(ProtocolTestEnvironment environment, string userId)
    {
        await using var scope = environment.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<LocalUser>>();
        var user = (await users.FindByIdAsync(userId))!;
        await ensureSuccessAsync(users.RequirePasswordChangeAsync(user));
    }

    private static async Task<HttpResponseMessage> sendAsync(ProtocolTestEnvironment environment, HttpMethod method, Uri url,
        string cookie, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(method, url) { Content = content };
        request.Headers.Add("Cookie", cookie);
        return await environment.Http.SendAsync(request);
    }

    private static string authorizationUrl(string scopes = "openid")
    {
        var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));
        return QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = ClientId,
            ["redirect_uri"] = Redirect,
            ["response_type"] = "code",
            ["scope"] = scopes,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["state"] = "test-state",
            ["nonce"] = "test-nonce"
        });
    }

    private static async Task<string> authorizeAsync(ProtocolTestEnvironment environment, string scopes = "openid")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, authorizationUrl(scopes));
        request.Headers.Add("Cookie", await signInAsync(environment));
        using var response = await environment.Http.SendAsync(request);
        var location = response.Headers.Location ?? throw new InvalidOperationException(await response.Content.ReadAsStringAsync());
        var parameters = QueryHelpers.ParseQuery(location.Query);
        if (!parameters.TryGetValue("code", out var code))
            throw new InvalidOperationException("Authorization did not return a code. " + location);
        return code.ToString();
    }

    private static async Task<string> signInAsync(ProtocolTestEnvironment environment)
    {
        using var response = await environment.Http.PostAsync("/test/sign-in", content: null);
        response.EnsureSuccessStatusCode();
        return readCookie(response, ".AspNetCore.Identity.Application");
    }

    private static string readCookie(HttpResponseMessage response, string name)
        => response.Headers.GetValues("Set-Cookie").Select(value => value.Split(';')[0])
            .Single(value => value.StartsWith(name + "=", StringComparison.Ordinal) && value.Length > name.Length + 1);

    private static Task<HttpResponseMessage> exchangeAsync(ProtocolTestEnvironment environment, string code, string verifier,
        bool confidential = false)
        => postUserGrantAsync(environment, confidential, new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = ClientId,
            ["redirect_uri"] = Redirect,
            ["code"] = code,
            ["code_verifier"] = verifier
        });

    private static Task<ProtocolTestEnvironment> createRefreshEnvironmentAsync(bool apiScopes = false)
        => ProtocolTestEnvironment.CreateAsync(localUsers: true, apiScopes: apiScopes,
            configureServices: services => services.Configure<AuthServerOptions>(options => options.EnableUserRefreshTokens = true));

    private static async Task<string> issueRefreshTokenAsync(ProtocolTestEnvironment environment, bool confidential = false)
    {
        await provisionAsync(environment, allowRefreshTokens: true, confidential: confidential);
        var code = await authorizeAsync(environment, "openid offline_access");
        using var response = await exchangeAsync(environment, code, Verifier, confidential);
        return await readRefreshTokenAsync(response);
    }

    private static async Task<string> readRefreshTokenAsync(HttpResponseMessage response)
    {
        var content = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException(content);
        using var body = JsonDocument.Parse(content);
        return body.RootElement.GetProperty("refresh_token").GetString()!;
    }

    private static Task<HttpResponseMessage> refreshAsync(ProtocolTestEnvironment environment, string refreshToken, bool confidential = false)
        => postUserGrantAsync(environment, confidential, new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = ClientId,
            ["refresh_token"] = refreshToken
        });

    private static async Task<HttpResponseMessage> postUserGrantAsync(ProtocolTestEnvironment environment, bool confidential,
        Dictionary<string, string> parameters)
    {
        if (confidential)
            parameters["client_secret"] = WebClientSecret;
        using var content = new FormUrlEncodedContent(parameters);
        return await environment.Http.PostAsync("/connect/token", content);
    }

    private static async Task ensureSuccessAsync(Task<IdentityResult> operation)
    {
        var result = await operation;
        if (!result.Succeeded)
            throw new InvalidOperationException(string.Join(" ", result.Errors.Select(error => error.Description)));
    }
}
