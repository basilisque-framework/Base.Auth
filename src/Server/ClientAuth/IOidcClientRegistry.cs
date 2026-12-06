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

namespace Basilisque.Base.Auth.Server.ClientAuth;

/// <summary>Provisions first-party OpenID Connect clients from trusted application code.</summary>
public interface IOidcClientRegistry
{
    /// <summary>Registers a confidential web client with an HTTPS callback and a server-held secret.</summary>
    /// <remarks>An identical registration is accepted. Changes require explicit administration.</remarks>
    ValueTask RegisterWebClientAsync(string clientId, Uri redirectUri, string clientSecret,
        IEnumerable<string>? apiScopes = null, bool allowUnscopedApiAccess = false, CancellationToken cancellationToken = default,
        bool allowRefreshTokens = false);

    /// <summary>Registers a public browser client with an HTTPS callback or a native client with an HTTP loopback callback.</summary>
    /// <remarks>Use an IP literal for loopback callbacks. An identical registration is accepted.</remarks>
    ValueTask RegisterPublicClientAsync(string clientId, Uri redirectUri,
        IEnumerable<string>? apiScopes = null, bool allowUnscopedApiAccess = false, CancellationToken cancellationToken = default,
        bool allowRefreshTokens = false);
}
