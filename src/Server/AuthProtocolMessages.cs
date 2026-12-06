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

namespace Basilisque.Base.Auth.Server;

/// <summary>Identifies the localizer and stable keys for Base.Auth protocol and sign-in messages.</summary>
public sealed class AuthProtocolMessages
{
    private AuthProtocolMessages()
    {
    }

    /// <summary>The account no longer qualifies for authorization.</summary>
    public const string AccountNoLongerAuthorized = nameof(AccountNoLongerAuthorized);

    /// <summary>A requested API scope is not available for this grant.</summary>
    public const string ApiScopeUnavailable = nameof(ApiScopeUnavailable);

    /// <summary>The client assertion could not be accepted.</summary>
    public const string ClientAssertionInvalidOrReplayed = nameof(ClientAssertionInvalidOrReplayed);

    /// <summary>The client is not provisioned for local sign-in.</summary>
    public const string ClientNotProvisionedForFirstPartySignIn = nameof(ClientNotProvisionedForFirstPartySignIn);

    /// <summary>Interactive consent is unavailable.</summary>
    public const string InteractiveConsentUnavailable = nameof(InteractiveConsentUnavailable);

    /// <summary>The authorization code could not be accepted.</summary>
    public const string InvalidAuthorizationCode = nameof(InvalidAuthorizationCode);

    /// <summary>The refresh token could not be accepted.</summary>
    public const string InvalidRefreshToken = nameof(InvalidRefreshToken);

    /// <summary>The account lacks access to the product.</summary>
    public const string ProductAccessDenied = nameof(ProductAccessDenied);

    /// <summary>The request requires sign-in.</summary>
    public const string SignInRequired = nameof(SignInRequired);

    /// <summary>The required password change page heading.</summary>
    public const string PasswordChangeTitle = nameof(PasswordChangeTitle);

    /// <summary>Instructions on the required password change page.</summary>
    public const string PasswordChangeHelp = nameof(PasswordChangeHelp);

    /// <summary>A submitted password is missing or the confirmation does not match.</summary>
    public const string PasswordChangeInvalidInput = nameof(PasswordChangeInvalidInput);

    /// <summary>The current password label.</summary>
    public const string CurrentPassword = nameof(CurrentPassword);

    /// <summary>The new password label.</summary>
    public const string NewPassword = nameof(NewPassword);

    /// <summary>The password confirmation label.</summary>
    public const string ConfirmNewPassword = nameof(ConfirmNewPassword);

    /// <summary>The button to submit a password change and finish sign-in.</summary>
    public const string SavePasswordAndContinue = nameof(SavePasswordAndContinue);

    internal static IReadOnlyList<string> Keys { get; } =
    [
        AccountNoLongerAuthorized, ApiScopeUnavailable, ClientAssertionInvalidOrReplayed, ClientNotProvisionedForFirstPartySignIn,
        InteractiveConsentUnavailable, InvalidAuthorizationCode, InvalidRefreshToken, ProductAccessDenied, SignInRequired,
        PasswordChangeTitle, PasswordChangeHelp, PasswordChangeInvalidInput, CurrentPassword, NewPassword,
        ConfirmNewPassword, SavePasswordAndContinue
    ];
}
