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

using Basilisque.Base.Auth.Authorization;
using Basilisque.Base.Auth.Authorization.Abstractions;
using Basilisque.Base.Auth.Server.Configuration;
using Basilisque.Base.Auth.Server.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Server;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Basilisque.Base.Auth.Server.Integration.Tests;

/// <summary>Exercises runtime scope definitions, token issuance, and permission checks on scoped endpoints.</summary>
[Category("Integration")]
public sealed class ApiScopeTests
{
    /// <summary>Checks that a dynamic server requires a permitted scope even if its catalog is empty.</summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ExchangeAsync_ShouldRejectUnspecifiedScope_WhenDynamicCatalogIsEmpty(bool deletedLastScope)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        if (deletedLastScope)
        {
            await using var services = environment.CreateScope();
            var catalog = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
            await catalog.SaveScope(new ApiScope("reports", isDefault: true));
            await catalog.DeleteScope("reports");
        }
        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion());
        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo("invalid_scope");
    }

    /// <summary>Checks that stored definitions do not activate scopes in the static configuration.</summary>
    [Test]
    public async Task ExchangeAsync_ShouldIssueUnscopedToken_WhenStaticScopeListIsEmpty()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true, dynamicApiScopes: false);
        await configureScopes(environment);
        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion());
        // Assert
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var token = new JsonWebToken(body.RootElement.GetProperty("access_token").GetString());
        await Assert.That(token.TryGetClaim("scope", out _)).IsFalse();
    }

    /// <summary>Checks that the configured defaults take precedence over defaults stored for the bindings.</summary>
    [Test]
    public async Task ExchangeAsync_ShouldUseFixedDefaults_WithoutSavingTheStaticScopeSeparately()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true, dynamicApiScopes: false,
            configureServices: services => services.Configure<AuthServerOptions>(options =>
                options.StaticApiScopes.Add(new ApiScope("reports-admin", isDefault: true))));
        await configureScopes(environment, saveAdminScope: false);
        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion());
        // Assert
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var token = new JsonWebToken(body.RootElement.GetProperty("access_token").GetString());
        await Assert.That(token.GetClaim("scope").Value).IsEqualTo("reports-admin");
    }

    /// <summary>Checks that automatically stored static binding references stay out of dynamic discovery and issuance.</summary>
    [Test]
    public async Task GetScopes_ShouldExcludeStaticScope_WhenOnlyItsBindingWasStored()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true, dynamicApiScopes: false,
            configureServices: services => services.Configure<AuthServerOptions>(options =>
                options.StaticApiScopes.Add(new ApiScope("reports-admin", isDefault: true))));
        await configureScopes(environment, saveAdminScope: false);
        await using var services = environment.CreateScope();
        var catalog = services.ServiceProvider.GetRequiredService<IApiScopeCatalog>();
        // Act
        var scopes = await catalog.GetScopes();
        // Assert
        await Assert.That(scopes.Any(scope => scope.Name == "reports-admin")).IsFalse();
    }

    /// <summary>Checks that defining an existing static reference accepts either default status and preserves the binding.</summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SaveScope_ShouldDefineScopeAndKeepBindings_WhenAStaticReferenceAlreadyExists(bool isDefault)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true, dynamicApiScopes: false,
            configureServices: services => services.Configure<AuthServerOptions>(options =>
                options.StaticApiScopes.Add(new ApiScope("reports-admin", isDefault: true))));
        await configureScopes(environment, saveAdminScope: false);
        await using var services = environment.CreateScope();
        var management = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
        var catalog = services.ServiceProvider.GetRequiredService<IApiScopeCatalog>();
        // Act
        await management.SaveScope(new ApiScope("reports-admin", isDefault));
        // Assert
        var scope = (await catalog.GetScopes()).Single(scope => scope.Name == "reports-admin");
        await Assert.That(scope.IsDefault).IsEqualTo(isDefault);
        var bindings = await management.GetBindingsForScope("reports-admin");
        await Assert.That(bindings.Single()).IsEqualTo(("report", "manage"));
    }

    /// <summary>Checks that management can find an object default after all actions override it.</summary>
    [Test]
    public async Task GetBindingsForScope_ShouldIncludeObjectDefault_WhenEveryActionOverridesIt()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await configureScopes(environment);
        await using var services = environment.CreateScope();
        var management = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
        await management.SetScopes("report", "run", ["reports-admin"]);
        await management.SetScopes("folder", "run", ["reports"]);
        // Act
        var bindings = await management.GetBindingsForScope("reports");
        // Assert
        await Assert.That(bindings.ToHashSet().SetEquals([("report", null), ("folder", "run")])).IsTrue();
    }

    /// <summary>Checks that removing a binding preserves other scopes and the same scope at a different level.</summary>
    [Test]
    [Arguments(null, "run")]
    [Arguments("run", null)]
    public async Task RemoveScopeBinding_ShouldPreserveOtherBindings_WhenTheScopeIsBoundAtBothLevels(
        string? actionId, string? otherLevel)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await configureScopes(environment);
        await using var services = environment.CreateScope();
        var management = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
        await management.SetScopes("report", "run", ["reports", "operations"]);
        // Act
        var removed = await management.RemoveScopeBinding("report", actionId, "reports");
        // Assert
        await Assert.That(removed).IsTrue();
        var reports = await management.GetBindingsForScope("reports");
        var operations = await management.GetBindingsForScope("operations");
        await Assert.That(reports.ToHashSet().SetEquals([("report", otherLevel)])).IsTrue();
        await Assert.That(operations.ToHashSet().SetEquals([("report", null), ("report", "run")])).IsTrue();
    }

    /// <summary>Checks that removing an absent direct binding leaves the inherited scope alone.</summary>
    [Test]
    public async Task RemoveScopeBinding_ShouldReturnFalse_WhenTheScopeComesFromTheObjectDefault()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await configureScopes(environment);
        await using var services = environment.CreateScope();
        var management = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
        // Act
        var removed = await management.RemoveScopeBinding("report", "run", "reports");
        // Assert
        await Assert.That(removed).IsFalse();
    }

    /// <summary>Checks that discovery publishes the static definitions when a dynamic store is also registered.</summary>
    [Test]
    public async Task Discovery_ShouldAdvertiseFixedScopes_WhenStaticScopesAreConfigured()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true, dynamicApiScopes: false,
            configureServices: services => services.Configure<AuthServerOptions>(options =>
                options.StaticApiScopes.Add(new ApiScope("fixed"))));
        await configureScopes(environment);
        // Act
        var scopes = await getDiscoveryScopes(environment);
        // Assert
        await Assert.That(string.Join(' ', scopes.Order(StringComparer.Ordinal))).IsEqualTo("fixed openid");
    }

    /// <summary>Checks that discovery uses the catalog for custom scopes and preserves protocol scopes.</summary>
    [Test]
    [Arguments(true, "openid profile reports")]
    [Arguments(false, "openid profile")]
    public async Task Discovery_ShouldAdvertiseCatalogScopesAccordingToPublicationOption(bool publish, string expected)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true, configureServices: services =>
        {
            services.Configure<AuthServerOptions>(options => options.PublishApiScopesInDiscovery = publish);
            services.Configure<OpenIddictServerOptions>(options => options.Scopes.UnionWith(["profile", "stale"]));
        });
        await using var services = environment.CreateScope();
        await services.ServiceProvider.GetRequiredService<IApiScopeManagement>().SaveScope(new ApiScope("reports"));
        // Act
        var scopes = await getDiscoveryScopes(environment);
        // Assert
        await Assert.That(string.Join(' ', scopes.Order(StringComparer.Ordinal))).IsEqualTo(expected);
    }

    /// <summary>Checks that repeated requests do not retain deleted catalog scopes.</summary>
    [Test]
    public async Task Discovery_ShouldOmitDeletedScope_WhenTheCatalogChanges()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await using var services = environment.CreateScope();
        var catalog = services.ServiceProvider.GetRequiredService<IApiScopeManagement>();
        await catalog.SaveScope(new ApiScope("reports"));
        _ = await getDiscoveryScopes(environment);
        await catalog.DeleteScope("reports");
        // Act
        var scopes = await getDiscoveryScopes(environment);
        // Assert
        await Assert.That(scopes.Contains("reports")).IsFalse();
    }

    /// <summary>Checks defaults and explicit scope requests against effective role permissions.</summary>
    [Test]
    [Arguments(null, "operations reports")]
    [Arguments("reports", "reports")]
    [Arguments("reports-admin", "reports-admin")]
    public async Task ExchangeAsync_ShouldGrantExpectedScopes_WhenTheClientIsAuthorized(string? requested, string expected)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await configureScopes(environment);
        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion(), requested);
        // Assert
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var token = new JsonWebToken(body.RootElement.GetProperty("access_token").GetString());
        var scopes = token.GetClaim("scope").Value.Split(' ').Order(StringComparer.Ordinal);
        await Assert.That(string.Join(' ', scopes)).IsEqualTo(expected);
    }

    /// <summary>Checks that default scopes with no effective permission and invalid explicit requests are rejected.</summary>
    [Test]
    [Arguments("reports billing")]
    [Arguments("reports unknown")]
    [Arguments("openid")]
    public async Task ExchangeAsync_ShouldRejectTheEntireRequest_WhenOneScopeIsUnavailable(string requested)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await configureScopes(environment);
        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion(), requested);
        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo("invalid_scope");
    }

    /// <summary>Checks that an action's explicit binding replaces the object-wide default.</summary>
    [Test]
    [Arguments("reports", "run", HttpStatusCode.NoContent)]
    [Arguments("reports", "manage", HttpStatusCode.Forbidden)]
    [Arguments("reports-admin", "manage", HttpStatusCode.NoContent)]
    [Arguments("reports", "archive", HttpStatusCode.Forbidden)]
    public async Task HasRequiredApiScope_ShouldUseTheActionBinding_WhenTheObjectAlsoHasDefaults(
        string requested, string action, HttpStatusCode expected)
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await configureScopes(environment);
        using var token = await environment.ExchangeAsync(environment.CreateAssertion(), requested);
        token.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await token.Content.ReadAsStringAsync());
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/reports/" + action);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", body.RootElement.GetProperty("access_token").GetString());
        // Act
        using var response = await environment.Http.SendAsync(request);
        // Assert
        await Assert.That(response.StatusCode).IsEqualTo(expected);
    }

    /// <summary>Checks that machine clients cannot fall back to an unscoped token when scope policy is in use.</summary>
    [Test]
    public async Task ExchangeAsync_ShouldRejectUnspecifiedScope_WhenNoAuthorizedDefaultExists()
    {
        // Arrange
        await using var environment = await ProtocolTestEnvironment.CreateAsync(apiScopes: true);
        await using var services = environment.CreateScope();
        await services.ServiceProvider.GetRequiredService<IApiScopeManagement>().SaveScope(new ApiScope("reports", isDefault: true));
        // Act
        using var response = await environment.ExchangeAsync(environment.CreateAssertion());
        // Assert
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await Assert.That(body.RootElement.GetProperty("error").GetString()).IsEqualTo("invalid_scope");
    }

    private static async Task<string[]> getDiscoveryScopes(ProtocolTestEnvironment environment)
    {
        using var response = await environment.Http.GetAsync(".well-known/openid-configuration");
        response.EnsureSuccessStatusCode();
        using var metadata = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return metadata.RootElement.GetProperty("scopes_supported").EnumerateArray().Select(scope => scope.GetString()!).ToArray();
    }

    private static async Task configureScopes(ProtocolTestEnvironment environment, bool saveAdminScope = true)
    {
        await using var services = environment.CreateScope();
        var provider = services.ServiceProvider;
        var scopes = provider.GetRequiredService<IApiScopeManagement>();
        var permissions = provider.GetRequiredService<IPermissionManagement>();
        var actors = provider.GetRequiredService<IServiceActorFactory>();
        var actor = (await actors.CreateAsync(ProtocolTestEnvironment.ClientId)).GetBaseAuthActor();

        await scopes.SaveScope(new ApiScope("reports", isDefault: true));
        await scopes.SaveScope(new ApiScope("operations", isDefault: true));
        await scopes.SaveScope(new ApiScope("billing", isDefault: true));
        if (saveAdminScope)
            await scopes.SaveScope(new ApiScope("reports-admin"));
        await permissions.CreateObjectType(new PermissionObjectType("report-type", ["run", "manage", "archive"]));
        await permissions.CreateObject(new PermissionObject("folder", "report-type"));
        await permissions.CreateObject(new PermissionObject("report", "report-type", "folder"));
        await scopes.SetScopes("report", null, ["reports", "operations"]);
        await scopes.SetScopes("report", "manage", ["reports-admin"]);
        await scopes.SetScopes("report", "archive", ["billing"]);

        await permissions.SaveRole(new PermissionRole("operator", [
            new RolePermissionRule("folder", "run", PermissionEffect.Allow),
            new RolePermissionRule("report", "manage", PermissionEffect.Allow),
            new RolePermissionRule("report", "archive", PermissionEffect.Allow)
        ]));
        await permissions.SaveRole(new PermissionRole("restriction", [
            new RolePermissionRule("folder", "archive", PermissionEffect.Deny)
        ]));
        await permissions.AssignRole(new RoleAssignment("operator", actor.Kind, actor.SubjectId, ProtocolTestEnvironment.ApplicationScope));
        await permissions.AssignRole(new RoleAssignment("restriction", actor.Kind, actor.SubjectId, ProtocolTestEnvironment.ApplicationScope));
    }
}
