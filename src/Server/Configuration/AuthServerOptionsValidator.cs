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
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Basilisque.Base.Auth.Server.Configuration;

internal sealed class AuthServerOptionsValidator : IValidateOptions<AuthServerOptions>
{
    private static readonly Type[] RequiredScopeServices =
        [typeof(IApiScopeCatalog), typeof(IPermissionEvaluator), typeof(IPermissionScopeResolver)];

    private readonly IServiceProviderIsService _services;

    public AuthServerOptionsValidator(IServiceProviderIsService services)
    {
        _services = services;
    }

    public ValidateOptionsResult Validate(string? name, AuthServerOptions options)
    {
        if (name != Options.DefaultName)
            return ValidateOptionsResult.Skip;
        if (!options.IsValid())
            return ValidateOptionsResult.Fail(Messages.InvalidAuthServerOptions);
        if (options.UseDynamicApiScopes && options.StaticApiScopes.Count != 0 ||
            options.StaticApiScopes.Any(scope => scope is null) ||
            options.StaticApiScopes.DistinctBy(scope => scope.Name, StringComparer.Ordinal).Count() != options.StaticApiScopes.Count)
        {
            return ValidateOptionsResult.Fail(Messages.InvalidApiScopeOptions);
        }

        if (!options.UseDynamicApiScopes && options.StaticApiScopes.Count == 0)
            return ValidateOptionsResult.Success;

        var missing = RequiredScopeServices.Where(service => !_services.IsService(service))
            .Select(service => service.Name).ToArray();
        return missing.Length == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(Messages.MissingApiScopeServices(string.Join(", ", missing)));
    }
}
