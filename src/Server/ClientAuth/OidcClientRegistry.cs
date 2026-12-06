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
using OpenIddict.Abstractions;
using System.Net;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Basilisque.Base.Auth.Server.ClientAuth;

internal sealed class OidcClientRegistry : IOidcClientRegistry
{
    private readonly IOpenIddictApplicationManager _applications;

    public OidcClientRegistry(IOpenIddictApplicationManager applications)
    {
        _applications = applications;
    }

    public ValueTask RegisterWebClientAsync(string clientId, Uri redirectUri, string clientSecret,
        IEnumerable<string>? apiScopes = null, bool allowUnscopedApiAccess = false, CancellationToken cancellationToken = default,
        bool allowRefreshTokens = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientSecret);
        return registerAsync(clientId, redirectUri, clientSecret, apiScopes, allowUnscopedApiAccess, allowRefreshTokens, cancellationToken);
    }

    public ValueTask RegisterPublicClientAsync(string clientId, Uri redirectUri,
        IEnumerable<string>? apiScopes = null, bool allowUnscopedApiAccess = false, CancellationToken cancellationToken = default,
        bool allowRefreshTokens = false)
        => registerAsync(clientId, redirectUri, null, apiScopes, allowUnscopedApiAccess, allowRefreshTokens, cancellationToken);

    private async ValueTask registerAsync(string clientId, Uri redirectUri, string? clientSecret,
        IEnumerable<string>? apiScopes, bool allowUnscopedApiAccess, bool allowRefreshTokens, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentNullException.ThrowIfNull(redirectUri);
        var native = clientSecret is null && redirectUri.IsAbsoluteUri && redirectUri.Scheme == Uri.UriSchemeHttp &&
            IPAddress.TryParse(redirectUri.IdnHost.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
        if (!redirectUri.IsAbsoluteUri || (!native && redirectUri.Scheme != Uri.UriSchemeHttps) ||
            !string.IsNullOrEmpty(redirectUri.Fragment) || !string.IsNullOrEmpty(redirectUri.UserInfo))
            throw new ArgumentException(Messages.InvalidOidcRedirectUri, nameof(redirectUri));

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = clientSecret is null ? ClientTypes.Public : ClientTypes.Confidential,
            ApplicationType = native ? ApplicationTypes.Native : ApplicationTypes.Web,
            ConsentType = ConsentTypes.Implicit,
            ClientSecret = clientSecret,
            DisplayName = clientId
        };
        descriptor.RedirectUris.Add(redirectUri);
        descriptor.Permissions.UnionWith([Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code]);
        if (allowUnscopedApiAccess)
            descriptor.Permissions.Add(BaseAuthClientPermissions.UnscopedApiAccess);
        if (allowRefreshTokens)
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
        foreach (var name in apiScopes ?? [])
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + new ApiScope(name).Name);

        var existing = await _applications.FindByClientIdAsync(clientId, cancellationToken);
        if (existing is null)
        {
            await _applications.CreateAsync(descriptor, cancellationToken);
            return;
        }

        var registered = new OpenIddictApplicationDescriptor();
        await _applications.PopulateAsync(registered, existing, cancellationToken);
        if (registered.ClientId != clientId || registered.ClientType != descriptor.ClientType ||
            registered.ApplicationType != descriptor.ApplicationType || registered.ConsentType != descriptor.ConsentType ||
            !registered.RedirectUris.SetEquals(descriptor.RedirectUris) || !registered.Permissions.SetEquals(descriptor.Permissions) ||
            (clientSecret is not null && !await _applications.ValidateClientSecretAsync(existing, clientSecret, cancellationToken)))
            throw new InvalidOperationException(Messages.ConflictingOidcClientRegistration);
    }
}
