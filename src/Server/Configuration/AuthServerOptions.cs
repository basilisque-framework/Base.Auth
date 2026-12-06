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

namespace Basilisque.Base.Auth.Server.Configuration;

/// <summary>
/// Configures the authorization server.
/// </summary>
public sealed class AuthServerOptions
{
    /// <summary>
    /// Gets or sets the canonical HTTPS issuer, including its deployment path base.
    /// </summary>
    public Uri Issuer { get; set; } = null!;

    /// <summary>
    /// Gets or sets the resource identifier accepted by the product API.
    /// </summary>
    public string Audience { get; set; } = "";

    /// <summary>Gets or sets whether to enable the client credentials grant. Defaults to true.</summary>
    public bool EnableClientCredentials { get; set; } = true;

    /// <summary>Gets or sets whether explicitly authorized OpenID Connect clients can refresh user tokens.</summary>
    public bool EnableUserRefreshTokens { get; set; }

    /// <summary>Gets or sets the absolute lifetime of a refresh token family. Defaults to eight hours.</summary>
    public TimeSpan UserRefreshTokenLifetime { get; set; } = TimeSpan.FromHours(8);

    /// <summary>
    /// Gets or sets whether to read API scope definitions from the runtime catalog. Defaults to false.
    /// </summary>
    public bool UseDynamicApiScopes { get; set; }

    /// <summary>
    /// Gets the fixed API scope definitions used when dynamic scopes are disabled.
    /// An empty list permits API access without a custom scope.
    /// </summary>
    public ICollection<ApiScope> StaticApiScopes { get; } = [];

    /// <summary>
    /// Gets or sets whether to publish custom API scope names in discovery metadata. Defaults to true.
    /// </summary>
    public bool PublishApiScopesInDiscovery { get; set; } = true;

    /// <summary>
    /// Gets or sets the token endpoint path relative to the application root.
    /// </summary>
    public string TokenEndpointPath { get; set; } = "/connect/token";

    /// <summary>
    /// Gets or sets the token lifetime; defaults to five minutes.
    /// </summary>
    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(5);

    internal bool IsValid() => Issuer is { IsAbsoluteUri: true } && Issuer.Scheme == Uri.UriSchemeHttps &&
        string.IsNullOrEmpty(Issuer.Query) && string.IsNullOrEmpty(Issuer.Fragment) && string.IsNullOrEmpty(Issuer.UserInfo) &&
        !string.IsNullOrWhiteSpace(Audience) &&
        TokenEndpointPath.StartsWith("/", StringComparison.Ordinal) && !TokenEndpointPath.StartsWith("//", StringComparison.Ordinal) &&
        !TokenEndpointPath.Contains('?') && !TokenEndpointPath.Contains('#') &&
        AccessTokenLifetime > TimeSpan.Zero && AccessTokenLifetime <= TimeSpan.FromMinutes(15) &&
        (!EnableUserRefreshTokens || UserRefreshTokenLifetime > TimeSpan.Zero);
}
