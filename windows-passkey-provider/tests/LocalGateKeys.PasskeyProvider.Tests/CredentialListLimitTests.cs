using LocalGateKeys.PasskeyProvider.Interop;
using LocalGateKeys.PasskeyProvider.Provider;
using LocalGateKeys.PasskeyProvider.Tests.Fakes;

namespace LocalGateKeys.PasskeyProvider.Tests;

/// <summary>The provider's allow/exclude list limit matches the app's (passkeys.py MAX_CREDENTIAL_LIST = 64).</summary>
public unsafe class CredentialListLimitTests
{
    private static readonly byte[] RpIdBytes = "example.test"u8.ToArray();

    private static GetAssertionInput ReadGetWith(int count)
    {
        fixed (byte* rpId = RpIdBytes)
        fixed (byte* cdh = ProviderHarness.ClientDataHash)
        fixed (byte* credId = ProviderHarness.CredentialId)
        fixed (char* publicKey = "public-key")
        {
            var allow = new WebAuthnCredentialEx
            {
                dwVersion = 1, cbId = (uint)ProviderHarness.CredentialId.Length, pbId = credId,
                pwszCredentialType = publicKey,
            };
            var list = stackalloc WebAuthnCredentialEx*[count];
            for (var i = 0; i < count; i++)
                list[i] = &allow;
            var request = new WebAuthnCtapCborGetAssertionRequest
            {
                dwVersion = 1, cbRpId = (uint)RpIdBytes.Length, pbRpId = rpId, cbClientDataHash = 32,
                pbClientDataHash = cdh, CredentialList = new() { cCredentials = (uint)count, ppCredentials = list },
            };
            return CtapMapping.ReadGetAssertion(&request);
        }
    }

    [Fact]
    public void SixtyFourEntriesAreAccepted() => Assert.Equal(64, ReadGetWith(64).AllowCredentials.Count);

    [Fact]
    public void SixtyFiveEntriesAreRefused() =>
        Assert.Throws<CtapMappingException>(() => ReadGetWith(65));
}
