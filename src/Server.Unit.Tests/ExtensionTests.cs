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

using Basilisque.Base.Auth.Authorization.Abstractions;
using Basilisque.Base.Auth.Server.Configuration;
using Basilisque.Base.Auth.Server.Extensions;
using Basilisque.Base.Auth.Server.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Basilisque.Base.Auth.Server.Unit.Tests;

/// <summary>Verifies default registration does not replace an application identity mapper.</summary>
[Category("Unit")]
public sealed class ExtensionTests
{
    /// <summary>Confirms that the local account module installs the Argon2id password hasher.</summary>
    [Test]
    public async Task AddBaseAuthLocalUsers_ShouldUseArgon2id_ByDefault()
    {
        var services = new ServiceCollection();
        services.AddBaseAuthLocalUsers();
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<LocalUser>>();

        await Assert.That(hasher is Argon2idPasswordHasher).IsTrue();
    }

    /// <summary>Confirms a local password survives the Argon2id hash and verification round trip.</summary>
    [Test]
    public async Task HashPassword_ShouldProduceVerifiableArgon2idHash_ForLocalUsers()
    {
        var hasher = new Argon2idPasswordHasher();
        var user = new LocalUser();
        const string password = "Base.Auth test password & Grüße";

        var hash = hasher.HashPassword(user, password);

        await Assert.That(hash.StartsWith("$argon2id$v=19$m=65536,t=3,p=1$", StringComparison.Ordinal)).IsTrue();
        await Assert.That(hasher.VerifyHashedPassword(user, hash, password)).IsEqualTo(PasswordVerificationResult.Success);
    }

    /// <summary>Confirms that Geralt can read the encoded hashes written by the previous binding.</summary>
    [Test]
    public async Task VerifyHashedPassword_ShouldAcceptArgon2idHash_FromPreviousBinding()
    {
        var hasher = new Argon2idPasswordHasher();
        var user = new LocalUser();
        const string password = "Base.Auth test password & Grüße";
        const string hash = "$argon2id$v=19$m=65536,t=3,p=1$BlC0hNdy+TAeU6YuQMJQRA$PMCG1UkeFA6THN0BqRoKlTnFI/Ji1/kLMAGUhbs61k4";

        var result = hasher.VerifyHashedPassword(user, hash, password);

        await Assert.That(result).IsEqualTo(PasswordVerificationResult.Success);
    }

    /// <summary>Preserves a product mapper supplied before the Base.Auth defaults.</summary>
    [Test]
    public async Task AddBaseAuthServer_ShouldPreserveProductMapper_InExplicitRegistration()
    {
        // Arrange
        var mapper = Substitute.For<IServiceActorFactory>();
        var services = new ServiceCollection();
        services.AddSingleton(mapper);
        services.AddBaseAuthServer(options =>
        {
            options.Issuer = new Uri("https://issuer.example/");
            options.Audience = "api";
        },
            options => options.AddEphemeralSigningKey().AddEphemeralEncryptionKey());
        using var provider = services.BuildServiceProvider();
        // Act
        var resolved = provider.GetRequiredService<IServiceActorFactory>();
        // Assert
        await Assert.That(ReferenceEquals(mapper, resolved)).IsTrue();
    }

    /// <summary>Checks that scoped configurations name each required service that is missing.</summary>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task AddBaseAuthServer_ShouldReportMissingScopeServices_WhenScopesAreRequired(bool dynamicScopes)
    {
        // Arrange
        var services = new ServiceCollection();
        services.AddBaseAuthServer(options =>
        {
            options.Issuer = new Uri("https://issuer.example/");
            options.Audience = "api";
            options.UseDynamicApiScopes = dynamicScopes;
            if (!dynamicScopes)
                options.StaticApiScopes.Add(new ApiScope("reports"));
        },
        options => options.AddEphemeralSigningKey().AddEphemeralEncryptionKey());
        using var provider = services.BuildServiceProvider();
        // Act
        var validation = () => _ = provider.GetRequiredService<IOptions<AuthServerOptions>>().Value;
        // Assert
        var error = await Assert.That(validation).Throws<OptionsValidationException>();
        var expectedNames = new[] { nameof(IApiScopeCatalog), nameof(IPermissionEvaluator), nameof(IPermissionScopeResolver) };
        await Assert.That(expectedNames.All(name => error!.Message.Contains(name, StringComparison.Ordinal))).IsTrue();
    }
}
