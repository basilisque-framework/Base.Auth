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

using Microsoft.IdentityModel.Tokens;
using OpenIddict.Client;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Basilisque.Base.Auth.Client.ClientAuth;

internal static class MachineClientRegistration
{
    internal static StringComparer NameUniquenessComparer => StringComparer.OrdinalIgnoreCase;

    internal static void ValidateName(string registrationName)
    {
        if (string.IsNullOrWhiteSpace(registrationName))
            throw new ArgumentException(Messages.RegistrationNameRequired, nameof(registrationName));
        if (registrationName.Any(character => character is '\u001e' or '\u001f'))
            throw new ArgumentException(Messages.ValidRegistrationNameRequired, nameof(registrationName));
    }

    internal static OpenIddictClientRegistration Create(string registrationName, MachineClientOptions settings,
        SigningCredentials signing)
    {
        var registration = new OpenIddictClientRegistration
        {
            RegistrationId = registrationName,
            Issuer = settings.Authority,
            ClientId = settings.ClientId,
            ClientType = ClientTypes.Confidential
        };
        registration.ClientAuthenticationMethods.Add(ClientAuthenticationMethods.PrivateKeyJwt);
        registration.SigningCredentials.Add(signing);
        registration.Scopes.UnionWith(settings.Scopes);
        return registration;
    }
}
