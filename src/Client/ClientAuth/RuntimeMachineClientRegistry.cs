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

using Basilisque.Base.Auth.Client.Credentials;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Client;

namespace Basilisque.Base.Auth.Client.ClientAuth;

internal sealed class RuntimeMachineClientRegistry : IRuntimeMachineClientRegistry, IDisposable
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(MachineClientRegistration.NameUniquenessComparer);
    private readonly HashSet<string> _fixedNames;
    private readonly OpenIddictClientService _openIddict;
    private bool _disposed;

    /// <summary>
    /// Creates an in-memory registry for the host.
    /// </summary>
    public RuntimeMachineClientRegistry(OpenIddictClientService openIddict, IEnumerable<FixedMachineClientName> fixedNames)
    {
        _openIddict = openIddict;
        _fixedNames = new HashSet<string>(fixedNames.Select(name => name.Value), MachineClientRegistration.NameUniquenessComparer);
    }

    /// <inheritdoc />
    public void RegisterOrUpdate(string registrationName, Action<MachineClientOptions> configure,
        Func<ClientSigningCredential> createCredential)
    {
        MachineClientRegistration.ValidateName(registrationName);
        if (_fixedNames.Contains(registrationName))
            throw new InvalidOperationException(Messages.FixedMachineClientNameExists);
        if (configure is null)
            throw new ArgumentNullException(nameof(configure));
        if (createCredential is null)
            throw new ArgumentNullException(nameof(createCredential));

        var settings = new MachineClientOptions();
        configure(settings);
        if (!settings.IsValid())
            throw new ArgumentException(Messages.InvalidMachineClientOptions, nameof(configure));

        var credential = createCredential() ?? throw new InvalidOperationException(Messages.SigningCredentialMissing);
        Entry entry;
        try
        {
            var signing = credential.Credentials;
            var cryptoFactory = signing.CryptoProviderFactory ?? signing.Key.CryptoProviderFactory;
            if (cryptoFactory.GetType() == typeof(CryptoProviderFactory))
            {
                // A cached signature provider can retain a key after its registration has been retired.
                signing.CryptoProviderFactory = new CryptoProviderFactory(cryptoFactory) { CacheSignatureProviders = false };
            }
            var registration = MachineClientRegistration.Create(registrationName, settings, signing);
            registration.ConfigurationEndpoint = new Uri(settings.Authority.AbsoluteUri.TrimEnd('/') + "/.well-known/openid-configuration");
            registration.ConfigurationManager = new ConfigurationManager<OpenIddictConfiguration>(
                registration.ConfigurationEndpoint.AbsoluteUri, new OpenIddictClientRetriever(_openIddict, registration));
            entry = new Entry(registration, credential, settings.CacheAccessTokens, settings.RefreshMargin);
        }
        catch
        {
            credential.Dispose();
            throw;
        }

        Entry? previous;
        bool disposed;
        bool nameConflict;
        lock (_gate)
        {
            disposed = _disposed;
            _entries.TryGetValue(registrationName, out previous);
            nameConflict = previous is not null && previous.Registration.RegistrationId != registrationName;
            if (!disposed && !nameConflict)
                _entries[registrationName] = entry;
        }
        if (disposed || nameConflict)
        {
            entry.Release();
            if (disposed)
                throw new ObjectDisposedException(nameof(RuntimeMachineClientRegistry));
            throw new InvalidOperationException(Messages.MachineClientRegistrationExists);
        }
        previous?.Release();
    }

    /// <inheritdoc />
    public bool Remove(string registrationName)
    {
        MachineClientRegistration.ValidateName(registrationName);

        Entry? entry;
        lock (_gate)
        {
            if (!_entries.TryGetValue(registrationName, out entry) || entry.Registration.RegistrationId != registrationName)
                return false;
            _entries.Remove(registrationName);
        }
        entry.Release();
        return true;
    }

    internal Entry? Acquire(string registrationName)
    {
        lock (_gate)
        {
            if (!_entries.TryGetValue(registrationName, out var entry) || entry.Registration.RegistrationId != registrationName)
                return null;
            entry.Retain();
            return entry;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Entry[] entries;
        lock (_gate)
        {
            _disposed = true;
            entries = _entries.Values.ToArray();
            _entries.Clear();
        }
        foreach (var entry in entries)
            entry.Release();
    }

    internal sealed class Entry
    {
        private readonly ClientSigningCredential _credential;
        private int _references = 1;

        internal Entry(OpenIddictClientRegistration registration, ClientSigningCredential credential, bool cache, TimeSpan refreshMargin)
        {
            Registration = registration;
            _credential = credential;
            Cache = cache;
            RefreshMargin = refreshMargin;
        }

        internal OpenIddictClientRegistration Registration { get; }
        internal bool Cache { get; }
        internal TimeSpan RefreshMargin { get; }
        internal TokenCacheEntry Tokens { get; } = new();

        internal void Retain() => Interlocked.Increment(ref _references);

        internal void Release()
        {
            if (Interlocked.Decrement(ref _references) != 0)
                return;

            Tokens.Dispose();
            _credential.Dispose();
        }
    }
}
