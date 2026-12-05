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

namespace Basilisque.Base.Auth.Authorization;

/// <summary>Manages the application OAuth scope catalog from trusted application code.</summary>
public interface IApiScopeManagement
{
    /// <summary>Defines the named scope for dynamic use and sets its default status.</summary>
    /// <remarks>An existing static binding reference keeps its bindings when the scope is defined.</remarks>
    Task SaveScope(ApiScope scope, CancellationToken cancellationToken = default);

    /// <summary>Deletes a scope after its object and action bindings have been removed.</summary>
    Task<bool> DeleteScope(string name, CancellationToken cancellationToken = default);

    /// <summary>Lists direct bindings to a scope, including overridden object defaults.</summary>
    /// <returns>Object IDs and optional action IDs. A null action ID identifies an object default.</returns>
    Task<IReadOnlyList<(string ObjectId, string? ActionId)>> GetBindingsForScope(string name,
        CancellationToken cancellationToken = default);

    /// <summary>Removes one directly stored scope binding, or returns false if it does not exist.</summary>
    /// <param name="objectId">The permission object ID.</param>
    /// <param name="actionId">The action ID, or null for the object defaults.</param>
    /// <param name="scopeName">The API scope name to remove.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <remarks>Removing the last explicit binding for an action restores the object defaults for that action.</remarks>
    Task<bool> RemoveScopeBinding(string objectId, string? actionId, string scopeName, CancellationToken cancellationToken = default);

    /// <summary>Replaces all scope bindings for an action or the default bindings of an object.</summary>
    /// <param name="objectId">The permission object ID.</param>
    /// <param name="actionId">The action ID, or null for the object defaults.</param>
    /// <param name="scopeNames">The new scope names. An empty collection clears the bindings.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    Task SetScopes(string objectId, string? actionId, IEnumerable<string> scopeNames, CancellationToken cancellationToken = default);
}
