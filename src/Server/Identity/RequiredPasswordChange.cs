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

using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Localization;
using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;

namespace Basilisque.Base.Auth.Server.Identity;

internal static class RequiredPasswordChange
{
    internal const string Scheme = "Base.Auth.RequiredPasswordChange";
    internal const string Path = "/Identity/Account/RequiredPasswordChange";
    internal const string Persistent = "persistent";

    internal static string Redirect(HttpContext context, string? returnUrl)
        => QueryHelpers.AddQueryString(context.Request.PathBase + Path, "returnUrl", localReturnUrl(returnUrl));

    internal static async Task<IResult> HandleAsync(HttpContext context, SignInManager<LocalUser> signIn,
        IAntiforgery antiforgery, IStringLocalizer<AuthProtocolMessages> localizer, string? returnUrl)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        var destination = localReturnUrl(returnUrl);
        var pending = await context.AuthenticateAsync(Scheme);
        var user = await signIn.ValidateSecurityStampAsync(pending.Principal);
        if (user is not { PasswordChangeRequired: true } || !await signIn.CanSignInAsync(user) ||
            (signIn.UserManager.SupportsUserLockout && await signIn.UserManager.IsLockedOutAsync(user)))
        {
            if (pending.Succeeded)
                await context.SignOutAsync(Scheme);
            return Results.Challenge(new AuthenticationProperties { RedirectUri = destination }, [IdentityConstants.ApplicationScheme]);
        }

        if (HttpMethods.IsGet(context.Request.Method))
            return render(context, antiforgery, localizer, destination);
        if (!await antiforgery.IsRequestValidAsync(context))
            return Results.BadRequest();

        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        var current = form["currentPassword"].ToString();
        var password = form["newPassword"].ToString();
        if (current.Length is 0 or > 1024 || password.Length is 0 or > 1024 ||
            !string.Equals(password, form["confirmPassword"].ToString(), StringComparison.Ordinal))
            return render(context, antiforgery, localizer, destination, [message(localizer, AuthProtocolMessages.PasswordChangeInvalidInput)]);

        var changed = await signIn.UserManager.ChangePasswordAsync(user, current, password);
        if (!changed.Succeeded)
            return render(context, antiforgery, localizer, destination, changed.Errors.Select(error => error.Description));

        var identityClaims = pending.Principal!.Claims.Where(claim => claim.Type is "amr" or ClaimTypes.AuthenticationMethod);
        var persistent = pending.Properties?.Items.TryGetValue(Persistent, out var value) == true && value == "1";
        await signIn.SignInWithClaimsAsync(user,
            new AuthenticationProperties { IsPersistent = persistent },
            identityClaims);
        return Results.LocalRedirect(destination);
    }

    private static IResult render(HttpContext context, IAntiforgery antiforgery, IStringLocalizer<AuthProtocolMessages> localizer,
        string destination, IEnumerable<string>? errors = null)
    {
        var token = antiforgery.GetAndStoreTokens(context);
        var title = encode(message(localizer, AuthProtocolMessages.PasswordChangeTitle));
        var errorList = errors is null ? "" : $"<ul role=\"alert\">{string.Concat(errors.Select(error => $"<li>{encode(error)}</li>"))}</ul>";
        var html = $"""
            <!doctype html>
            <html lang="{encode(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName)}">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <title>{title}</title>
            </head>
            <body>
              <main>
                <h1>{title}</h1>
                <p>{encode(message(localizer, AuthProtocolMessages.PasswordChangeHelp))}</p>
                {errorList}
                <form method="post" action="{encode(Redirect(context, destination))}">
                  <input type="hidden" name="{encode(token.FormFieldName)}" value="{encode(token.RequestToken!)}">
                  <p><label for="currentPassword">{encode(message(localizer, AuthProtocolMessages.CurrentPassword))}</label>
                  <input id="currentPassword" name="currentPassword" type="password" autocomplete="current-password" maxlength="1024" required></p>
                  <p><label for="newPassword">{encode(message(localizer, AuthProtocolMessages.NewPassword))}</label>
                  <input id="newPassword" name="newPassword" type="password" autocomplete="new-password" maxlength="1024" required></p>
                  <p><label for="confirmPassword">{encode(message(localizer, AuthProtocolMessages.ConfirmNewPassword))}</label>
                  <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" maxlength="1024" required></p>
                  <button type="submit">{encode(message(localizer, AuthProtocolMessages.SavePasswordAndContinue))}</button>
                </form>
              </main>
            </body>
            </html>
            """;
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private static string localReturnUrl(string? url)
        => url is { Length: > 0 } && url[0] == '/' && RedirectHttpResult.IsLocalUrl(url) ? url : "/";

    private static string message(IStringLocalizer<AuthProtocolMessages> localizer, string key)
        => AuthProtocolMessageLocalizer.Resolve(localizer, key);

    private static string encode(string value) => HtmlEncoder.Default.Encode(value);
}
