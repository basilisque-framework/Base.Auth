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

using Basilisque.Base.Auth.Server.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Basilisque.Base.Auth.Server.Extensions;

/// <summary>Configures local accounts alongside the Base.Auth token server.</summary>
public static class LocalUserServiceCollectionExtensions
{
    /// <param name="services">The service collection that receives the local-account services.</param>
    extension(IServiceCollection services)
    {
        /// <summary>
        /// Enables local Identity accounts and the authorization code grant. The host must supply an Identity user store
        /// and a login UI, and map the Base.Auth authorization endpoint.
        /// </summary>
        public IdentityBuilder AddBaseAuthLocalUsers(Action<IdentityOptions>? configure = null)
        {
            services.TryAddScoped<ILocalUserAdmission, LocalUserAdmission>();
            services.TryAddScoped<IPasswordHasher<LocalUser>, Argon2idPasswordHasher>();
            services.AddAntiforgery();
            var authentication = services.AddAuthentication();
            authentication.AddIdentityCookies();
            authentication.AddCookie(RequiredPasswordChange.Scheme, options =>
            {
                options.Cookie.Name = "__Host-Base.Auth.PasswordChange";
                options.Cookie.Path = "/";
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.ExpireTimeSpan = TimeSpan.FromMinutes(10);
                options.SlidingExpiration = false;
            });
            services.ConfigureApplicationCookie(options =>
            {
                options.LoginPath = "/Identity/Account/Login";
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.SlidingExpiration = false;
                var redirectToLogin = options.Events.OnRedirectToLogin;
                options.Events.OnRedirectToLogin = async context =>
                {
                    if (context.Request.Path != LocalUserEndpointRouteBuilderExtensions.AuthorizationPath &&
                        context.Request.Path != RequiredPasswordChange.Path &&
                        (await context.HttpContext.AuthenticateAsync(RequiredPasswordChange.Scheme)).Succeeded)
                    {
                        var destination = context.Properties.RedirectUri ??
                            (context.Request.PathBase + context.Request.Path + context.Request.QueryString).ToString();
                        context.Response.Redirect(RequiredPasswordChange.Redirect(context.HttpContext, destination));
                        return;
                    }

                    await redirectToLogin(context);
                };
            });
            services.AddOpenIddict().AddServer(options =>
            {
                options.SetAuthorizationEndpointUris(LocalUserEndpointRouteBuilderExtensions.AuthorizationPath.TrimStart('/'));
                options.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange();
                options.UseAspNetCore().EnableAuthorizationEndpointPassthrough();
            });
            return services.AddIdentityCore<LocalUser>(options =>
            {
                options.User.RequireUniqueEmail = true;
                configure?.Invoke(options);
            })
                .AddUserValidator<LocalUserContextValidator>()
                .AddUserManager<LocalUserManager>()
                .AddSignInManager<LocalUserSignInManager>()
                .AddDefaultTokenProviders();
        }
    }
}
