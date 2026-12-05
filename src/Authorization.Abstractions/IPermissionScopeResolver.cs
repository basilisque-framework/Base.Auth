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

namespace Basilisque.Base.Auth.Authorization.Abstractions;

/// <summary>Resolves business scope IDs for permission checks used to grant OAuth scopes.</summary>
public interface IPermissionScopeResolver
{
    /// <summary>Resolves permission checks for the supplied object and action pairs using trusted application data.</summary>
    /// <remarks>
    /// Return a separate check for each applicable resource context. Combine ancestor scopes within a context.
    /// </remarks>
    ValueTask<IReadOnlyList<PermissionCheck>> Resolve(Actor actor,
        IReadOnlyCollection<(string ObjectId, string ActionId)> targets, CancellationToken cancellationToken = default);
}
