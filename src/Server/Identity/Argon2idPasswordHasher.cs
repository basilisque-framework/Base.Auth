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

using System.Security.Cryptography;
using System.Text;
using Geralt;
using Microsoft.AspNetCore.Identity;

namespace Basilisque.Base.Auth.Server.Identity;

/// <summary>Hashes local account passwords with the libsodium Argon2id password storage format.</summary>
public class Argon2idPasswordHasher : IPasswordHasher<LocalUser>
{
    private const int Passes = 3;
    private const int MemoryBytes = 64 * 1024 * 1024;
    private const string Prefix = "$argon2id$";

    /// <inheritdoc />
    public virtual string HashPassword(LocalUser user, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            Span<char> hash = stackalloc char[Argon2id.HashSize];
            Argon2id.ComputeHash(hash, passwordBytes, Passes, MemoryBytes);
            return ((ReadOnlySpan<char>)hash).TrimEnd('\0').ToString();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    /// <inheritdoc />
    public virtual PasswordVerificationResult VerifyHashedPassword(LocalUser user, string hashedPassword, string providedPassword)
    {
        ArgumentNullException.ThrowIfNull(hashedPassword);
        ArgumentNullException.ThrowIfNull(providedPassword);
        if (hashedPassword.Length >= Argon2id.HashSize || hashedPassword.Contains('\0') ||
            !hashedPassword.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return PasswordVerificationResult.Failed;
        }

        var passwordBytes = Encoding.UTF8.GetBytes(providedPassword);
        try
        {
            return Argon2id.VerifyHash(hashedPassword, passwordBytes)
                ? PasswordVerificationResult.Success : PasswordVerificationResult.Failed;
        }
        catch (Exception exception) when (exception is FormatException or ArgumentOutOfRangeException)
        {
            return PasswordVerificationResult.Failed;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}
