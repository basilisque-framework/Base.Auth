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
using Microsoft.EntityFrameworkCore;

namespace Basilisque.Base.Auth.Authorization.EntityFramework;

internal sealed class EfApiScopeCatalog : IApiScopeCatalog, IApiScopeManagement
{
    private readonly IDbContextFactory<PermissionDbContext> _factory;
    private readonly PermissionDatabase _database;
    private readonly IStaticApiScopeSource? _staticScopes;

    public EfApiScopeCatalog(IDbContextFactory<PermissionDbContext> factory, IStaticApiScopeSource? staticScopes = null)
    {
        _factory = factory;
        _database = new PermissionDatabase(factory);
        _staticScopes = staticScopes;
    }

    public async Task<IReadOnlyList<ApiScope>> GetScopes(CancellationToken cancellationToken = default)
    {
        await using var database = await _factory.CreateDbContextAsync(cancellationToken);
        return await database.ApiScopes.AsNoTracking().Where(scope => scope.IsDefault.HasValue).OrderBy(scope => scope.Name)
            .Select(scope => new ApiScope(scope.Name, scope.IsDefault == true)).ToArrayAsync(cancellationToken);
    }

    public async Task<IReadOnlyDictionary<(string ObjectId, string ActionId), IReadOnlySet<string>>> GetTargets(
        IReadOnlySet<string> scopeNames, CancellationToken cancellationToken = default)
    {
        var result = new Dictionary<(string ObjectId, string ActionId), IReadOnlySet<string>>();
        if (scopeNames.Count == 0)
            return result;

        var names = scopeNames.ToArray();
        await using var database = await _factory.CreateDbContextAsync(cancellationToken);
        var objects = await objectsWithBindings(database)
            .Where(item => item.ApiScopeBindings.Any(binding => names.Contains(binding.Scope.Name)))
            .ToListAsync(cancellationToken);

        foreach (var item in objects)
        {
            var bindings = item.ApiScopeBindings.ToLookup(binding => binding.ActionId);
            foreach (var action in item.Type.Actions)
            {
                var scopes = resolveBindings(bindings, action.Id);
                if (scopes.Overlaps(scopeNames))
                    result.Add((item.Key, action.Key), scopes);
            }
        }

        return result;
    }

    public async Task<IReadOnlySet<string>> GetScopesForAction(string objectId, string actionId, CancellationToken cancellationToken = default)
    {
        await using var database = await _factory.CreateDbContextAsync(cancellationToken);
        var item = await objectsWithBindings(database).SingleOrDefaultAsync(value => value.Key == objectId, cancellationToken);
        var action = item?.Key == objectId ? item.Type.Actions.SingleOrDefault(value => value.Key == actionId) : null;
        return action is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : resolveBindings(item!.ApiScopeBindings.ToLookup(binding => binding.ActionId), action.Id);
    }

    public Task SaveScope(ApiScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _database.InTransaction(async database =>
        {
            var stored = await database.ApiScopes.SingleOrDefaultAsync(value => value.Name == scope.Name, cancellationToken);
            if (stored is null)
                database.ApiScopes.Add(new StoredApiScope { Id = Guid.CreateVersion7(), Name = scope.Name, IsDefault = scope.IsDefault });
            else if (stored.Name == scope.Name)
                stored.IsDefault = scope.IsDefault;
            else
                throw new InvalidOperationException(Messages.ApiScopeNameConflict);

            return await database.SaveChangesAsync(cancellationToken);
        }, cancellationToken);
    }

    public Task<bool> DeleteScope(string name, CancellationToken cancellationToken = default)
    {
        _ = new ApiScope(name);
        return _database.InTransaction(async database =>
        {
            var scope = await database.ApiScopes.SingleOrDefaultAsync(value => value.Name == name, cancellationToken);
            if (scope?.Name != name)
                return false;
            if (await database.ApiScopeBindings.AnyAsync(binding => binding.ScopeId == scope.Id, cancellationToken))
                throw new InvalidOperationException(Messages.RemoveBindingsBeforeDeletingScope);

            database.ApiScopes.Remove(scope);
            await database.SaveChangesAsync(cancellationToken);
            return true;
        }, cancellationToken);
    }

    public async Task<IReadOnlyList<(string ObjectId, string? ActionId)>> GetBindingsForScope(string name,
        CancellationToken cancellationToken = default)
    {
        _ = new ApiScope(name);
        await using var database = await _factory.CreateDbContextAsync(cancellationToken);
        var bindings = await database.ApiScopeBindings.AsNoTracking()
            .Where(binding => binding.Scope.Name == name)
            .Select(binding => new
            {
                ScopeName = binding.Scope.Name,
                ObjectId = binding.Object.Key,
                ActionId = database.Actions.Where(action => action.Id == binding.ActionId).Select(action => action.Key).FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        return bindings.Where(binding => binding.ScopeName == name)
            .Select(binding => (binding.ObjectId, binding.ActionId)).ToArray();
    }

    public Task<bool> RemoveScopeBinding(string objectId, string? actionId, string scopeName,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(objectId);
        if (actionId is not null)
            ArgumentException.ThrowIfNullOrWhiteSpace(actionId);
        _ = new ApiScope(scopeName);

        return _database.InTransaction(async database =>
        {
            var candidates = await database.ApiScopeBindings
                .Where(binding => binding.Object.Key == objectId && binding.Scope.Name == scopeName)
                .Select(binding => new
                {
                    Binding = binding,
                    ObjectId = binding.Object.Key,
                    ScopeName = binding.Scope.Name,
                    ActionId = database.Actions.Where(action => action.Id == binding.ActionId).Select(action => action.Key).FirstOrDefault()
                })
                .Where(binding => binding.ActionId == actionId)
                .ToArrayAsync(cancellationToken);

            var bindings = candidates.Where(binding => binding.ObjectId == objectId && binding.ScopeName == scopeName &&
                binding.ActionId == actionId).Select(binding => binding.Binding).ToArray();
            if (bindings.Length == 0)
                return false;

            database.ApiScopeBindings.RemoveRange(bindings);
            await database.SaveChangesAsync(cancellationToken);
            return true;
        }, cancellationToken);
    }

    public Task SetScopes(string objectId, string? actionId, IEnumerable<string> scopeNames, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(objectId);
        if (actionId is not null)
            ArgumentException.ThrowIfNullOrWhiteSpace(actionId);

        ArgumentNullException.ThrowIfNull(scopeNames);
        var names = scopeNames.Select(name => new ApiScope(name).Name).ToHashSet(StringComparer.Ordinal);

        return _database.InTransaction(async database =>
        {
            var item = await database.Objects.Include(value => value.Type).ThenInclude(type => type.Actions)
                .Include(value => value.ApiScopeBindings)
                .SingleOrDefaultAsync(value => value.Key == objectId, cancellationToken);
            if (item?.Key != objectId)
                throw new ArgumentException(Messages.PermissionObjectNotFound, nameof(objectId));

            var targetAction = actionId is null ? null : item.Type.Actions.SingleOrDefault(action => action.Key == actionId);
            if (actionId is not null && targetAction is null)
                throw new ArgumentOutOfRangeException(nameof(actionId));

            var scopes = await database.ApiScopes.Where(scope => names.Contains(scope.Name)).ToListAsync(cancellationToken);
            if (scopes.Any(scope => !names.Contains(scope.Name)))
                throw new InvalidOperationException(Messages.ApiScopeNameConflict);
            var missing = names.Except(scopes.Select(scope => scope.Name), StringComparer.Ordinal).ToArray();
            var staticNames = _staticScopes?.StaticScopes.Select(scope => scope.Name).ToHashSet(StringComparer.Ordinal);
            if (missing.Concat(scopes.Where(scope => !scope.IsDefault.HasValue).Select(scope => scope.Name))
                .Any(name => staticNames?.Contains(name) != true))
                throw new ArgumentOutOfRangeException(nameof(scopeNames));

            foreach (var name in missing)
            {
                var scope = new StoredApiScope { Id = Guid.CreateVersion7(), Name = name };
                database.ApiScopes.Add(scope);
                scopes.Add(scope);
            }

            var desired = scopes.Select(scope => scope.Id).ToHashSet();
            var existing = item.ApiScopeBindings.Where(binding => binding.ActionId == targetAction?.Id).ToArray();
            database.ApiScopeBindings.RemoveRange(existing.Where(binding => !desired.Contains(binding.ScopeId)));
            desired.ExceptWith(existing.Select(binding => binding.ScopeId));
            foreach (var scopeId in desired)
            {
                database.ApiScopeBindings.Add(new StoredApiScopeBinding
                {
                    Id = Guid.CreateVersion7(), ObjectId = item.Id, ActionId = targetAction?.Id, ScopeId = scopeId
                });
            }

            return await database.SaveChangesAsync(cancellationToken);
        }, cancellationToken);
    }

    private static IQueryable<StoredObject> objectsWithBindings(PermissionDbContext database)
        => database.Objects.AsNoTracking().Include(item => item.Type).ThenInclude(type => type.Actions)
            .Include(item => item.ApiScopeBindings).ThenInclude(binding => binding.Scope).AsSingleQuery();

    private static IReadOnlySet<string> resolveBindings(ILookup<Guid?, StoredApiScopeBinding> bindings, Guid actionId)
        => (bindings.Contains(actionId) ? bindings[actionId] : bindings[null])
            .Select(binding => binding.Scope.Name).ToHashSet(StringComparer.Ordinal);
}
