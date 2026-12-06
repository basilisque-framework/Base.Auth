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
using Basilisque.Base.Auth.Authorization.Abstractions;
using Basilisque.Base.Auth.Server.Configuration;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Basilisque.Base.Auth.Server.ClientAuth;

internal sealed class ApiScopeGrantService
{
    private readonly IOpenIddictApplicationManager _applications;
    private readonly IOptionsMonitor<OpenIddictServerOptions> _protocol;
    private readonly ApiScopeConfiguration _configuration;
    private readonly IApiScopeCatalog? _catalog;
    private readonly IPermissionEvaluator? _permissions;
    private readonly IPermissionScopeResolver? _resolver;

    public ApiScopeGrantService(IOpenIddictApplicationManager applications, IOptionsMonitor<OpenIddictServerOptions> protocol,
        ApiScopeConfiguration configuration,
        IApiScopeCatalog? catalog = null, IPermissionEvaluator? permissions = null, IPermissionScopeResolver? resolver = null)
    {
        _applications = applications;
        _protocol = protocol;
        _configuration = configuration;
        _catalog = catalog;
        _permissions = permissions;
        _resolver = resolver;
    }

    public async Task<IReadOnlySet<string>?> GetMachineGrant(Actor actor, IReadOnlyCollection<string> requested,
        CancellationToken cancellationToken)
    {
        if (requested.Count == 0 && _configuration.AllowsUnscopedAccess)
            return new HashSet<string>(StringComparer.Ordinal);

        var catalog = await _configuration.GetScopes(_catalog, cancellationToken);
        var candidates = requested.Count == 0
            ? catalog.Where(scope => scope.IsDefault).Select(scope => scope.Name).ToHashSet(StringComparer.Ordinal)
            : requested.ToHashSet(StringComparer.Ordinal);
        var known = catalog.Select(scope => scope.Name).ToHashSet(StringComparer.Ordinal);
        if (!candidates.IsSubsetOf(known))
            return null;

        var allowed = await getEffectiveScopes(actor, candidates, cancellationToken);
        return (requested.Count == 0 ? allowed.Count > 0 : candidates.SetEquals(allowed)) ? allowed : null;
    }

    public async Task<bool?> GetUserApiGrant(Actor actor, object application, IReadOnlyCollection<string> requested,
        CancellationToken cancellationToken)
    {
        var catalog = await _configuration.GetScopes(_catalog, cancellationToken);
        var known = catalog.Select(scope => scope.Name).ToHashSet(StringComparer.Ordinal);
        var candidates = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in requested)
        {
            if (name == Scopes.OpenId)
                continue;
            if (name == Scopes.OfflineAccess)
            {
                if (!_protocol.CurrentValue.GrantTypes.Contains(GrantTypes.RefreshToken) ||
                    !await _applications.HasPermissionAsync(application, Permissions.GrantTypes.RefreshToken, cancellationToken))
                    return null;
                continue;
            }
            if (known.Contains(name))
                candidates.Add(name);
            else if (!ApiScope.IsReserved(name) || !_protocol.CurrentValue.Scopes.Contains(name))
                return null;

            if (!await _applications.HasPermissionAsync(application, Permissions.Prefixes.Scope + name, cancellationToken))
                return null;
        }

        if (candidates.Count == 0)
        {
            return _configuration.AllowsUnscopedAccess && requested.Contains(Scopes.OpenId, StringComparer.Ordinal) &&
                await _applications.HasPermissionAsync(application, BaseAuthClientPermissions.UnscopedApiAccess, cancellationToken);
        }

        var allowed = await getEffectiveScopes(actor, candidates, cancellationToken);
        return candidates.SetEquals(allowed) ? true : null;
    }

    private async Task<HashSet<string>> getEffectiveScopes(Actor actor, IReadOnlySet<string> candidates, CancellationToken cancellationToken)
    {
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        if (candidates.Count == 0 || _catalog is null || _permissions is null || _resolver is null)
            return allowed;

        var targets = await _catalog.GetTargets(candidates, cancellationToken);
        if (targets.Count == 0)
            return allowed;

        var checks = await _resolver.Resolve(actor, targets.Keys.ToArray(), cancellationToken);
        var keyedChecks = checks.Where(check => targets.ContainsKey((check.ObjectId, check.ActionId)))
            .Select((check, index) => KeyValuePair.Create(index.ToString(System.Globalization.CultureInfo.InvariantCulture), check))
            .ToDictionary(StringComparer.Ordinal);

        var decisions = await _permissions.AreAllowed(actor, keyedChecks, cancellationToken);
        foreach (var (key, check) in keyedChecks)
        {
            if (decisions.TryGetValue(key, out var granted) && granted)
                allowed.UnionWith(targets[(check.ObjectId, check.ActionId)].Where(candidates.Contains));
        }

        return allowed;
    }
}
