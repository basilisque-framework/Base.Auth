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
using System.Security.Claims;

namespace Basilisque.Base.Auth.Server.Extensions;

/// <summary>Checks an API token against dynamic OAuth scope bindings.</summary>
public static class ApiScopePrincipalExtensions
{
    /// <summary>Returns whether the authenticated principal has any scope bound to this object and action.</summary>
    /// <remarks>Use after access token validation. The caller also checks the actor's current business permission.</remarks>
    public static async ValueTask<bool> HasRequiredApiScope(this ClaimsPrincipal principal, IApiScopeCatalog catalog,
        string objectId, string actionId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(catalog);
        if (principal.Identity?.IsAuthenticated != true)
            return false;

        var scopes = await catalog.GetScopesForAction(objectId, actionId, cancellationToken);
        return scopes.Overlaps(principal.GetScopes());
    }
}
