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

namespace Basilisque.Base.Auth.Authorization.Abstractions;

/// <summary>Defines an application OAuth scope for access tokens.</summary>
public sealed class ApiScope
{
    private static readonly HashSet<string> ReservedNames = new(StringComparer.Ordinal)
    {
        "openid", "profile", "email", "address", "phone", "offline_access"
    };

    /// <summary>Creates a custom scope with an optional default for new client credentials requests.</summary>
    public ApiScope(string name, bool isDefault = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(name.Length, 128, nameof(name));
        if (ReservedNames.Contains(name) || name.Any(character => character is < '!' or > '~' or '"' or '\\'))
            throw new ArgumentOutOfRangeException(nameof(name), name, null);

        Name = name;
        IsDefault = isDefault;
    }

    /// <summary>Gets the case-sensitive OAuth scope name.</summary>
    public string Name { get; }

    /// <summary>Gets whether to consider this scope for new client credentials requests without a scope parameter.</summary>
    public bool IsDefault { get; }

    /// <summary>Returns whether the scope name is reserved for OpenID Connect.</summary>
    public static bool IsReserved(string name) => ReservedNames.Contains(name);
}
