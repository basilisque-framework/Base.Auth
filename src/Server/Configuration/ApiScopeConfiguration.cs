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
using Microsoft.Extensions.Options;

namespace Basilisque.Base.Auth.Server.Configuration;

internal sealed class ApiScopeConfiguration : IStaticApiScopeSource
{
    private readonly bool _useDynamicScopes;

    public ApiScopeConfiguration(IOptions<AuthServerOptions> options)
    {
        _useDynamicScopes = options.Value.UseDynamicApiScopes;
        StaticScopes = Array.AsReadOnly(options.Value.StaticApiScopes.ToArray());
        PublishInDiscovery = options.Value.PublishApiScopesInDiscovery;
    }

    internal bool AllowsUnscopedAccess => !_useDynamicScopes && StaticScopes.Count == 0;

    public IReadOnlyList<ApiScope> StaticScopes { get; }

    internal bool PublishInDiscovery { get; }

    internal Task<IReadOnlyList<ApiScope>> GetScopes(IApiScopeCatalog? catalog, CancellationToken cancellationToken)
        => _useDynamicScopes
            ? catalog?.GetScopes(cancellationToken) ?? Task.FromResult<IReadOnlyList<ApiScope>>([])
            : Task.FromResult(StaticScopes);
}
