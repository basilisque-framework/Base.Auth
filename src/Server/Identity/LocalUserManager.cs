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

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Basilisque.Base.Auth.Server.Identity;

internal sealed class LocalUserManager : UserManager<LocalUser>
{
    public LocalUserManager(IUserStore<LocalUser> store, IOptions<IdentityOptions> options, IPasswordHasher<LocalUser> hasher,
        IEnumerable<IUserValidator<LocalUser>> userValidators, IEnumerable<IPasswordValidator<LocalUser>> passwordValidators,
        ILookupNormalizer normalizer, IdentityErrorDescriber errors, IServiceProvider services, ILogger<UserManager<LocalUser>> logger)
        : base(store, options, hasher, userValidators, passwordValidators, normalizer, errors, services, logger)
    {
    }

    public override async Task<IdentityResult> ChangePasswordAsync(LocalUser user, string currentPassword, string newPassword)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (await reusesCurrentPasswordAsync(user, newPassword))
        {
            var verified = await VerifyPasswordAsync((IUserPasswordStore<LocalUser>)Store, user, currentPassword);
            return verified == PasswordVerificationResult.Failed
                ? IdentityResult.Failed(ErrorDescriber.PasswordMismatch())
                : passwordMustDiffer();
        }

        return await changeAsync(user, () => base.ChangePasswordAsync(user, currentPassword, newPassword));
    }

    public override async Task<IdentityResult> ResetPasswordAsync(LocalUser user, string token, string newPassword)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (await reusesCurrentPasswordAsync(user, newPassword))
        {
            return await VerifyUserTokenAsync(user, Options.Tokens.PasswordResetTokenProvider, ResetPasswordTokenPurpose, token)
                ? passwordMustDiffer()
                : IdentityResult.Failed(ErrorDescriber.InvalidToken());
        }

        return await changeAsync(user, () => base.ResetPasswordAsync(user, token, newPassword));
    }

    private async Task<bool> reusesCurrentPasswordAsync(LocalUser user, string newPassword)
        => user.PasswordChangeRequired && Store is IUserPasswordStore<LocalUser> passwords &&
            await VerifyPasswordAsync(passwords, user, newPassword) != PasswordVerificationResult.Failed;

    private static IdentityResult passwordMustDiffer() => IdentityResult.Failed(new IdentityError
    {
        Code = nameof(Messages.PasswordMustDiffer),
        Description = Messages.PasswordMustDiffer
    });

    private static async Task<IdentityResult> changeAsync(LocalUser user, Func<Task<IdentityResult>> change)
    {
        if (!user.PasswordChangeRequired)
            return await change();

        // Identity persists the flag and password hash in the same user update.
        user.PasswordChangeRequired = false;
        var succeeded = false;
        try
        {
            var result = await change();
            succeeded = result.Succeeded;
            return result;
        }
        finally
        {
            if (!succeeded)
                user.PasswordChangeRequired = true;
        }
    }
}
