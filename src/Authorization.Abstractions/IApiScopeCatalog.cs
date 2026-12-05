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

namespace Basilisque.Base.Auth.Authorization.Abstractions;

/// <summary>Reads application OAuth scope definitions and their bindings to permission objects.</summary>
public interface IApiScopeCatalog
{
    /// <summary>Lists the API scopes defined for dynamic use.</summary>
    Task<IReadOnlyList<ApiScope>> GetScopes(CancellationToken cancellationToken = default);

    /// <summary>Returns the effective scope names for each object and action covered by the requested scopes.</summary>
    Task<IReadOnlyDictionary<(string ObjectId, string ActionId), IReadOnlySet<string>>> GetTargets(
        IReadOnlySet<string> scopeNames, CancellationToken cancellationToken = default);

    /// <summary>Returns the explicit scope names of an action, or its object's defaults when none are specified.</summary>
    Task<IReadOnlySet<string>> GetScopesForAction(string objectId, string actionId, CancellationToken cancellationToken = default);
}
