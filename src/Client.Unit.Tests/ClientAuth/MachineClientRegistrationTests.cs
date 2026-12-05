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

using Basilisque.Base.Auth.Client.Credentials;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;

namespace Basilisque.Base.Auth.Client.Unit.Tests.ClientAuth;

/// <summary>Checks name rules across fixed and runtime registrations.</summary>
[Category("Unit")]
public sealed class MachineClientRegistrationTests
{
    /// <summary>Rejects a duplicate fixed registration before the provider is built.</summary>
    [Test]
    public async Task AddBaseAuthClient_ShouldRejectDuplicateName_WithDifferentCasing()
    {
        // Arrange
        var services = new ServiceCollection();
        services.AddBaseAuthClient("partner", configure, _ => throw new InvalidOperationException());

        // Act / Assert
        await Assert.That(() => services.AddBaseAuthClient("Partner", configure, _ => throw new InvalidOperationException()))
            .Throws<InvalidOperationException>();
    }

    /// <summary>Rejects the separators reserved by the client registration infrastructure.</summary>
    [Test]
    [Arguments("partner\u001ereports")]
    [Arguments("partner\u001freports")]
    public async Task AddBaseAuthClient_ShouldRejectName_WithReservedSeparator(string name)
    {
        // Arrange
        var services = new ServiceCollection();

        // Act / Assert
        await Assert.That(() => services.AddBaseAuthClient(name, configure, _ => throw new InvalidOperationException()))
            .Throws<ArgumentException>();
    }

    /// <summary>Rejects a runtime name that would collide with a fixed registration.</summary>
    [Test]
    public async Task RegisterOrUpdate_ShouldRejectName_WhenFixedRegistrationDiffersOnlyByCase()
    {
        // Arrange
        var services = new ServiceCollection();
        services.AddBaseAuthClient("partner", configure, _ => throw new InvalidOperationException());
        services.AddBaseAuthRuntimeClients();
        await using var provider = services.BuildServiceProvider();
        var registry = provider.GetRequiredService<IRuntimeMachineClientRegistry>();

        // Act / Assert
        await Assert.That(() => registry.RegisterOrUpdate("Partner", configure, () => throw new NotSupportedException()))
            .Throws<InvalidOperationException>();
    }

    /// <summary>Rejects a case-only variant instead of replacing an existing runtime registration.</summary>
    [Test]
    public async Task RegisterOrUpdate_ShouldRejectName_WhenRuntimeRegistrationDiffersOnlyByCase()
    {
        // Arrange
        await using var provider = new ServiceCollection().AddBaseAuthRuntimeClients().BuildServiceProvider();
        var registry = provider.GetRequiredService<IRuntimeMachineClientRegistry>();
        using var key = RSA.Create(2048);
        registry.RegisterOrUpdate("partner", configure, () => ClientSigningCredential.FromRsa(key, "key"));

        // Act / Assert
        await Assert.That(() => registry.RegisterOrUpdate("Partner", configure, () => ClientSigningCredential.FromRsa(key, "key")))
            .Throws<InvalidOperationException>();
    }

    private static void configure(MachineClientOptions options)
    {
        options.Authority = new Uri("https://issuer.example/");
        options.ClientId = "client";
    }
}
