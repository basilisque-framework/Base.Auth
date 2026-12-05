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

/// <summary>Resolves every OAuth scope target against one application-wide role assignment scope.</summary>
public sealed class ApplicationPermissionScopeResolver : IPermissionScopeResolver
{
    private readonly string _scopeId;

    /// <summary>Creates a resolver using the application's business scope ID.</summary>
    public ApplicationPermissionScopeResolver(string scopeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scopeId);
        _scopeId = scopeId;
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<PermissionCheck>> Resolve(Actor actor,
        IReadOnlyCollection<(string ObjectId, string ActionId)> targets, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<IReadOnlyList<PermissionCheck>>(
            targets.Select(target => new PermissionCheck(target.ObjectId, target.ActionId, [_scopeId])).ToArray());
    }
}
