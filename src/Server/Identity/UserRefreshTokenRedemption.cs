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

using Basilisque.Base.Auth.Server.Configuration;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Basilisque.Base.Auth.Server.Identity;

internal sealed class UserRefreshTokenRedemption : IOpenIddictServerHandler<ProcessSignInContext>,
    IOpenIddictServerHandler<ValidateTokenContext>
{
    private readonly IOpenIddictTokenManager _tokens;
    private readonly IOpenIddictAuthorizationManager _authorizations;
    private readonly IOptions<AuthServerOptions> _settings;
    private readonly IStringLocalizer<AuthProtocolMessages> _localizer;

    /// <summary>Creates a handler that enforces single-use refresh tokens using the OpenIddict stores.</summary>
    public UserRefreshTokenRedemption(IOpenIddictTokenManager tokens, IOpenIddictAuthorizationManager authorizations,
        IOptions<AuthServerOptions> settings, IStringLocalizer<AuthProtocolMessages> localizer)
    {
        _tokens = tokens;
        _authorizations = authorizations;
        _settings = settings;
        _localizer = localizer;
    }

    /// <inheritdoc />
    public async ValueTask HandleAsync(ProcessSignInContext context)
    {
        if (!_settings.Value.EnableUserRefreshTokens)
            return;

        if (context.EndpointType != OpenIddictServerEndpointType.Token || !context.Request.IsRefreshTokenGrantType())
        {
            await new OpenIddictServerHandlers.RedeemTokenEntry(_tokens).HandleAsync(context);
            return;
        }

        if (context.Principal is { } principal &&
            principal.GetAuthorizationId() is { } familyId && principal.GetTokenId() is { } tokenId &&
            await _tokens.FindByIdAsync(tokenId, context.CancellationToken) is { } token)
        {
            // The store's optimistic concurrency check lets only one request redeem the same entry.
            if (await _tokens.HasStatusAsync(token, Statuses.Valid, context.CancellationToken) &&
                await _tokens.TryRedeemAsync(token, context.CancellationToken))
            {
                return;
            }

            await revokeFamilyAsync(familyId);
        }

        context.Reject(Errors.InvalidGrant,
            AuthProtocolMessageLocalizer.Resolve(_localizer, AuthProtocolMessages.InvalidRefreshToken));
    }

    /// <inheritdoc />
    public async ValueTask HandleAsync(ValidateTokenContext context)
    {
        if (_settings.Value.EnableUserRefreshTokens &&
            context.EndpointType == OpenIddictServerEndpointType.Token &&
            context.Principal is { } principal && principal.HasTokenType(TokenTypeIdentifiers.RefreshToken) &&
            context.AuthorizationId is { } familyId && context.TokenId is { } tokenId &&
            await _tokens.FindByIdAsync(tokenId, context.CancellationToken) is { } token &&
            await _tokens.HasStatusAsync(token, Statuses.Redeemed, context.CancellationToken))
        {
            await revokeFamilyAsync(familyId);
        }
    }

    private async ValueTask revokeFamilyAsync(string familyId)
    {
        // Revoking the authorization also covers descendants that a concurrent request is still issuing.
        if (await _authorizations.FindByIdAsync(familyId) is { } authorization &&
            await _authorizations.HasStatusAsync(authorization, Statuses.Valid))
        {
            await _authorizations.TryRevokeAsync(authorization);
        }
    }
}
