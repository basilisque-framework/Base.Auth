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

/// <summary>Additional permissions that can be assigned to an OpenIddict client registration.</summary>
public static class BaseAuthClientPermissions
{
    /// <summary>Allows a user-facing client to receive API tokens when the product has no custom API scopes.</summary>
    public const string UnscopedApiAccess = "base_auth:unscoped_api_access";
}
