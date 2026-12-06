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
using Basilisque.Base.Auth.Server.ClientAuth;
using Basilisque.Base.Auth.Server.Configuration;
using Basilisque.Base.Auth.Server.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Options;
using OpenIddict.Core;
using OpenIddict.Server;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Basilisque.Base.Auth.Server.Extensions;

/// <summary>
/// Configures standards-based protocol handling and product identity boundaries.
/// </summary>
public static class ServiceCollectionExtensions
{
    extension(IServiceCollection services)
    {
        /// <summary>
        /// Adds an M2M server. Configure persistent stores and production signing/encryption credentials separately.
        /// </summary>
        public IServiceCollection AddBaseAuthServer(
            Action<AuthServerOptions> configure,
            Action<OpenIddictServerBuilder> configureOpenIddict)
        {
            ArgumentNullException.ThrowIfNull(configure);
            ArgumentNullException.ThrowIfNull(configureOpenIddict);
            services.AddOptions<AuthServerOptions>().Configure(configure)
                .ValidateOnStart();
            services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<AuthServerOptions>, AuthServerOptionsValidator>());
            services.TryAddScoped<IMachineClientRegistry, MachineClientRegistry>();
            services.TryAddScoped<IOidcClientRegistry, OidcClientRegistry>();
            services.TryAddScoped<IServiceActorFactory, RegisteredServiceActorFactory>();
            services.TryAddSingleton<ApiScopeConfiguration>();
            services.AddSingleton<IStaticApiScopeSource>(provider => provider.GetRequiredService<ApiScopeConfiguration>());
            services.TryAddScoped<ApiScopeGrantService>();
            services.TryAddSingleton<IStringLocalizer<AuthProtocolMessages>, AuthProtocolMessageLocalizer>();
            services.AddOpenIddict().AddServer(options =>
            {
                options.AllowClientCredentialsFlow();
                // Custom scopes are resolved at request time by Base.Auth.
                options.DisableScopeValidation();
                options.IgnoreScopePermissions();
                options.DisableAccessTokenEncryption();
                options.UseAspNetCore().EnableTokenEndpointPassthrough();
                options.AddEventHandler<OpenIddictServerEvents.HandleConfigurationRequestContext>(handler => handler
                    .UseScopedHandler<ApiScopeDiscoveryHandler>()
                    .SetOrder(OpenIddictServerHandlers.Discovery.AttachScopes.Descriptor.Order + 500));
                options.AddEventHandler<OpenIddictServerEvents.ProcessAuthenticationContext>(handler => handler
                    .AddFilter<OpenIddictServerHandlerFilters.RequireClientAssertionPrincipal>()
                    .UseScopedHandler<ClientAssertionReplayHandler>()
                    .SetOrder(int.MaxValue - 100_000));
                options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(handler => handler
                    .AddFilter<OpenIddictServerHandlerFilters.RequireDegradedModeDisabled>()
                    .AddFilter<OpenIddictServerHandlerFilters.RequireTokenStorageEnabled>()
                    .UseScopedHandler<UserRefreshTokenRedemption>()
                    .SetOrder(OpenIddictServerHandlers.RedeemTokenEntry.Descriptor.Order));
                options.AddEventHandler<OpenIddictServerEvents.ValidateTokenContext>(handler => handler
                    .AddFilter<OpenIddictServerHandlerFilters.RequireDegradedModeDisabled>()
                    .AddFilter<OpenIddictServerHandlerFilters.RequireTokenStorageEnabled>()
                    .AddFilter<OpenIddictServerHandlerFilters.RequireTokenIdResolved>()
                    .UseScopedHandler<UserRefreshTokenRedemption>()
                    .SetOrder(OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 500));
                configureOpenIddict(options);
            });
            services.AddOptions<OpenIddictCoreOptions>().PostConfigure<IOptions<AuthServerOptions>>((core, settings) =>
            {
                if (settings.Value.EnableUserRefreshTokens)
                    core.DisableEntityCaching = true;
            });
            services.AddOptions<OpenIddictServerOptions>().Configure<IOptions<AuthServerOptions>>((protocol, settings) =>
            {
                protocol.Issuer = settings.Value.Issuer;
                protocol.TokenEndpointUris.Add(new Uri(settings.Value.TokenEndpointPath.TrimStart('/'), UriKind.Relative));
                protocol.AccessTokenLifetime = settings.Value.AccessTokenLifetime;
                if (!settings.Value.EnableClientCredentials)
                    protocol.GrantTypes.Remove(GrantTypes.ClientCredentials);
                if (settings.Value.EnableUserRefreshTokens)
                {
                    if (protocol.EnableDegradedMode || protocol.DisableTokenStorage || protocol.DisableAuthorizationStorage)
                    {
                        throw new InvalidOperationException(Messages.RefreshTokenStorageRequired);
                    }

                    protocol.GrantTypes.Add(GrantTypes.RefreshToken);
                    protocol.Scopes.Add(Scopes.OfflineAccess);
                    protocol.RefreshTokenLifetime = settings.Value.UserRefreshTokenLifetime;
                    protocol.RefreshTokenReuseLeeway = null;
                    protocol.DisableRollingRefreshTokens = false;
                    protocol.DisableSlidingRefreshTokenExpiration = true;
                    protocol.Handlers.Remove(OpenIddictServerHandlers.RedeemTokenEntry.Descriptor);
                }
            }).Validate<IOptions<AuthServerOptions>>((protocol, settings) =>
                !settings.Value.EnableUserRefreshTokens || protocol.GrantTypes.Contains(GrantTypes.AuthorizationCode),
                Messages.RefreshTokenStorageRequired);
            return services;
        }

        /// <summary>
        /// Adds access-token validation for an API hosted alongside its Base.Auth authorization server.
        /// </summary>
        public IServiceCollection AddBaseAuthLocalApi(string audience)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(audience);
            services.AddOpenIddict().AddValidation(options =>
            {
                options.UseLocalServer();
                options.AddAudiences(audience);
                options.UseAspNetCore();
            });
            return addApiIdentity(services);
        }

        /// <summary>
        /// Adds discovery/JWKS-based access-token validation for an API with a remote authorization server.
        /// </summary>
        public IServiceCollection AddBaseAuthRemoteApi(
            Uri authority, string audience,
            Action<OpenIddictValidationBuilder>? configureOpenIddict = null)
        {
            ArgumentNullException.ThrowIfNull(authority);
            if (!authority.IsAbsoluteUri || authority.Scheme != Uri.UriSchemeHttps)
                throw new ArgumentException(Messages.HttpsAuthorityRequired, nameof(authority));
            ArgumentException.ThrowIfNullOrWhiteSpace(audience);
            services.AddOpenIddict().AddValidation(options =>
            {
                options.SetIssuer(authority);
                options.AddAudiences(audience);
                options.UseSystemNetHttp();
                options.UseAspNetCore();
                configureOpenIddict?.Invoke(options);
            });
            return addApiIdentity(services);
        }
    }

    private static IServiceCollection addApiIdentity(IServiceCollection services)
    {
        services.AddAuthentication(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        services.AddAuthorization(options =>
        {
            addActorPolicy(options, BaseAuthPolicies.Service, BaseAuthClaims.Service);
            addActorPolicy(options, BaseAuthPolicies.User, BaseAuthClaims.User);
        });
        return services;
    }

    private static void addActorPolicy(AuthorizationOptions options, string policyName, string actorKind)
        => options.AddPolicy(policyName, policy => policy
            .AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .RequireClaim(BaseAuthClaims.ActorKind, actorKind)
            .RequireAssertion(context =>
            {
                try
                {
                    return context.User.GetBaseAuthActor().Kind == actorKind;
                }
                catch (InvalidOperationException)
                {
                    return false;
                }
            }));
}
