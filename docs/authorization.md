<!--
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
-->
# Business permissions

Reference the Base.Auth persistence package for SQLite, PostgreSQL, or SQL Server.
Register its services using the same Basilisque provider configuration as for the
[authentication stores](m2m.md#configure-persistence), then enable the permission store.

```csharp
using Basilisque.Base.Auth.DataAccess.EntityFramework.Relational;

builder.Services.AddBaseAuthRelationalAuthorization();
```

This registers scoped `IPermissionEvaluator` and `IPermissionManagement` services.
`PermissionDbContext` uses the configured Basilisque provider and ships with its
own migrations for all three providers. Apply them through the same
`IDbInitializer` startup flow as the authentication stores. The permission tables
use the `Auth_Permission` prefix. Contexts in the same database share the
`__BASAuthMigrationsHistory` table. Keep migration IDs distinct by including
`Auth_`, `Identity_`, or `Permissions_` after the EF Core timestamp.
The connection can be overridden for `PermissionDbContext` through the Basilisque
connection configuration.

For design-time checks, run EF Core commands from `samples/MachineService` so
the generated factory can load the sample's `appsettings.json`. Set
`Database__Provider` to the selected provider and supply the corresponding
`Database__ConnectionStrings__<Provider>__ConnectionString` as needed. For example,
to check the SQLite snapshot:

```powershell
$env:Database__Provider = 'SQLite'
dotnet ef migrations has-pending-model-changes --project ../../src/DataAccess.EntityFramework.SQLite/Base.Auth.DataAccess.EntityFramework.SQLite.csproj --startup-project Base.Auth.MachineService.csproj --framework net11.0 --context PermissionDbContext
```

Use the matching provider project for PostgreSQL or SQL Server. The provider
project supplies the generated design-time factory.

## Manage permissions

Use `CreateObjectType` to register the actions available on objects of that type.
Use `SetObjectTypeActions` to replace that list when the application catalog
changes. The operation preserves action metadata and leaves actions available to
other types. Remove explicit rules and API scope bindings for the affected objects
before detaching an action they use.
Use `CreateObject` from application code when a business resource becomes available
for authorization. Allocate a new key for each new resource.
`MoveObject` changes inherited rules. `DeleteObject` removes
a leaf and its explicit rules. Move or delete its children before deleting a parent.

`SaveRole` creates a role or replaces all its explicit rules. Existing assignments
continue to apply. `AssignRole` returns an ID that callers can pass to
`RevokeAssignment`. Use `SetPermanentRoleAssignments` when an administrative
form replaces a set of permanent roles for one actor and scope. Provide the
roles managed by the form and the desired subset. The change runs in one
transaction and preserves timed assignments and assignments outside the managed set.
Use `GetCatalog`, `GetRoles`, and `GetAssignments` to build
application-owned administration. The application authorizes these operations.
Objects, object types, actions, and roles can have optional display labels up to
256 characters. Use the key when a label is missing. Update or clear a label with
the corresponding `Set...DisplayName` method. `GetCatalog` includes the action
labels. `SaveRole` preserves the existing label when the supplied label is null.
Objects, types, and actions also expose an optional `SourceKey` and a `Hidden`
flag. The application uses them to identify entries it supplies and control
visibility in its administration UI. Both fields are metadata for the application.
Roles, rules, and assignments record Basilisque creation and modification stamps.
User stamps use the application's Basilisque `IUserContext<string>` when available.
Stored string IDs are limited to 128 characters. Use stable IDs that are distinct
under the database's collation and use their exact spelling in checks.

The stored catalog and roles use GUID primary keys. Business keys have unique
indexes and can be changed with `RenameObjectType`, `RenameObject`, `RenameAction`,
and `RenameRole`. Existing relationships continue to use the same GUIDs. After a
rename, use the new key in application calls. An action rename applies to every
type and rule that references that action. Actor subject and scope IDs remain
application-defined strings.

## Evaluate permissions

Build each `PermissionCheck` from the target object, action, and applicable scope IDs
resolved by the application. Call `IsAllowed` for one decision or `AreAllowed` with
a dictionary of caller-defined keys. The evaluator reads current assignments and
rules on each call. It loads object paths in groups by depth and uses one evaluation
instant for the batch.

Use `IPermissionDiagnostics.Explain` in administrative tools to return each
decision with its applicable rules, including the source role, the rule's scope
matches, and whether the rule was inherited from an ancestor. The EF diagnostics
come from the registered evaluator when it implements `IPermissionDiagnostics`.
Applications can also register a separate matching diagnostic implementation.
Resolving diagnostics requires one of these two implementations.

## Optional API scopes

Choose the API scope mode when configuring `AddBaseAuthServer`:

- By default, `StaticApiScopes` defines the supported names and defaults. An empty
  list permits API access tokens without a custom scope. Add fixed scopes with
  `options.StaticApiScopes.Add(new ApiScope("reports", isDefault: true))`.
- Set `options.UseDynamicApiScopes = true` to read names and defaults from
  `IApiScopeCatalog` at runtime. Leave `StaticApiScopes` empty in this mode. While
  the catalog is empty, the server issues no access tokens for the product API.
  An OpenID Connect login can still complete without granting product API access.

The EF store registers `IApiScopeCatalog` and `IApiScopeManagement`. Trusted
application code can manage the catalog and bindings. In static mode, the server
configuration supplies the names and defaults. Set bindings directly with
`SetScopes`. The EF store creates a reference when a configured scope is first
bound. If you switch to dynamic mode with the same database, call `SaveScope` for
each formerly static scope you want to make available, with its intended default
status. This keeps its existing bindings. In dynamic mode, define new scope names
with `SaveScope` before binding them.
The API scope name is case-sensitive and must be distinct under the database collation.
Base.Auth reserves the OpenID Connect names `openid`, `profile`, `email`, `address`,
`phone`, and `offline_access` for their protocol purposes.

OpenID Connect discovery publishes custom names from the selected scope source as
`scopes_supported`. Configured OpenID Connect protocol scopes are also advertised.
Set `AuthServerOptions.PublishApiScopesInDiscovery` to `false` to omit custom names.
This setting only affects discovery metadata. The token endpoint still uses the
configured scope source and the caller's effective permissions.

For an application with a single business scope, register a resolver using that
scope ID. For an organization tree, implement `IPermissionScopeResolver` to resolve
the applicable business scope IDs from server-side resource data. Return separate
checks for distinct resource contexts and include the applicable ancestors in each
check.

```csharp
using Basilisque.Base.Auth.Authorization.Abstractions;

builder.Services.AddSingleton<IPermissionScopeResolver>(
    new ApplicationPermissionScopeResolver("~"));

// In trusted application code, after creating the permission object:
await apiScopes.SaveScope(new ApiScope("reports", isDefault: true), cancellationToken);
await apiScopes.SetScopes(reportId, "run", ["reports"], cancellationToken);
```

`SetScopes` replaces the bindings at the requested level. A null action ID sets
the default bindings for that object. An action's explicit bindings replace those
defaults for that action. Several bindings at the same level are alternatives.
Scope bindings belong to the object itself. Permission rules can still be inherited
from its ancestors. Register the target action on the object's permission type.
Use `GetBindingsForScope` to list the directly stored object and action bindings
before deleting a scope. The list includes overridden object defaults.
Use `RemoveScopeBinding` to remove one listed binding. Removing the last explicit
binding for an action restores the object defaults for that action.

When issuing a token, Base.Auth checks the requested scopes against the actor's
effective permissions. A scope is eligible if the actor can perform at least one
action bound to it in an applicable business context. A machine client requesting
specific scopes must qualify for all of them. A new machine-client request without
a scope receives all eligible defaults. If scopes are required and no default is
eligible, the request fails with `invalid_scope`. Scope-free API access tokens are
available only with an empty static scope list.

For a scoped dynamic endpoint, call
`context.User.HasRequiredApiScope(catalog, objectId, actionId, cancellationToken)`
after authenticating the API access token. Then call `IPermissionEvaluator.IsAllowed`
for the concrete resource context. The scope helper denies when the binding is
missing. Endpoints that intentionally operate without OAuth scopes can apply
authentication and business authorization directly. In a product with configured
API scopes, callers still need an access token for the API, issued under the
product's scope policy.

A product with its own permission implementation can supply `IApiScopeCatalog`,
`IPermissionScopeResolver`, and `IPermissionEvaluator` through DI without the EF
permission store. The server validates these registrations at startup whenever
dynamic scopes or a nonempty static list are configured.

Assignment bounds are stored in UTC `ValidFromUtc` and `ValidUntilUtc` columns.
The provider uses `datetime2` on SQL Server, `timestamp with time zone` on
PostgreSQL, and date-time text on SQLite. The public API accepts
`DateTimeOffset?` bounds and returns them in UTC.

Applications with their own authorization can reference
`Basilisque.Base.Auth.Authorization.Abstractions` and provide their own
`IPermissionEvaluator`.
