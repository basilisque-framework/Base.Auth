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

namespace Basilisque.Base.Auth.Server.Identity;

/// <summary>Provides trusted operations on passwords for local accounts.</summary>
public static class LocalUserPasswordExtensions
{
    /// <summary>Requires a different password the next time a local account signs in.</summary>
    /// <remarks>The calling application authorizes this operation. Existing access tokens retain their configured lifetime.</remarks>
    public static async Task<IdentityResult> RequirePasswordChangeAsync(this UserManager<LocalUser> users, LocalUser user)
    {
        ArgumentNullException.ThrowIfNull(users);
        ArgumentNullException.ThrowIfNull(user);
        if (!await users.HasPasswordAsync(user))
            return IdentityResult.Failed(new IdentityError
            {
                Code = nameof(Messages.PasswordChangeRequiresPassword),
                Description = Messages.PasswordChangeRequiresPassword
            });
        if (user.PasswordChangeRequired)
            return IdentityResult.Success;

        var previousStamp = user.SecurityStamp;
        user.PasswordChangeRequired = true;
        var succeeded = false;
        try
        {
            var result = await users.UpdateSecurityStampAsync(user);
            succeeded = result.Succeeded;
            return result;
        }
        finally
        {
            if (!succeeded)
            {
                user.PasswordChangeRequired = false;
                user.SecurityStamp = previousStamp;
            }
        }
    }
}
