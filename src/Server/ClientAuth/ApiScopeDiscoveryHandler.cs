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
using OpenIddict.Server;

namespace Basilisque.Base.Auth.Server.ClientAuth;

internal sealed class ApiScopeDiscoveryHandler : IOpenIddictServerHandler<OpenIddictServerEvents.HandleConfigurationRequestContext>
{
    private readonly ApiScopeConfiguration _configuration;
    private readonly IApiScopeCatalog? _catalog;

    public ApiScopeDiscoveryHandler(ApiScopeConfiguration configuration, IApiScopeCatalog? catalog = null)
    {
        _configuration = configuration;
        _catalog = catalog;
    }

    public async ValueTask HandleAsync(OpenIddictServerEvents.HandleConfigurationRequestContext context)
    {
        context.Scopes.ExceptWith(context.Scopes.Where(scope => !ApiScope.IsReserved(scope)).ToArray());
        if (!_configuration.PublishInDiscovery)
            return;

        var scopes = await _configuration.GetScopes(_catalog, context.CancellationToken);
        context.Scopes.UnionWith(scopes.Select(scope => scope.Name));
    }
}
