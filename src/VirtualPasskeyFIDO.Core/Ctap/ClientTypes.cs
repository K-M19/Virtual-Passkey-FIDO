using VirtualPasskeyFIDO.Cose;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.WebAuthn;

namespace VirtualPasskeyFIDO.Ctap;

public enum ClientAction : byte { U2FRegister = 0, U2FAuthenticate = 1, FIDOMakeCredential = 2, FIDOGetAssertion = 3, ManageAuthenticator = 4 }

public sealed record ClientActionRequestParams(
    string RelyingPartyID = "", string RelyingParty = "", string UserName = "", string CredentialTitle = "", string Message = "");

public sealed record CredentialSelectionOption(string Title, string UserName, string DisplayName);

public interface ICtapClient
{
    bool SupportsResidentKey();
    bool SupportsPIN();
    bool SupportsUserVerification();

    CredentialSource? NewCredentialSource(List<PublicKeyCredentialParams> pubKeyCredParams, List<PublicKeyCredentialDescriptor>? excludeList,
        PublicKeyCredentialRPEntity rp, PublicKeyCredentialUserEntity user);
    List<CredentialSource> GetAssertionSources(string rpId, List<PublicKeyCredentialDescriptor>? allowList);
    byte[] CreateAttestationCertificate(SupportedCOSEPrivateKey privateKey);

    byte[]? PINHash();
    void SetPINHash(byte[] hash);
    int PINRetries();
    void SetPINRetries(int retries);
    ECDHKey PINKeyAgreement();
    void RotatePINKeyAgreement();
    byte[] PINToken();
    void RotatePINToken();

    bool VerifyUser(ClientAction action, ClientActionRequestParams p);
    bool ApproveAccountCreation(CancellationToken ct, PublicKeyCredentialRPEntity rp, PublicKeyCredentialUserEntity user);
    CredentialSource? SelectAndApproveAccountLogin(CancellationToken ct, string rpId,
        IReadOnlyList<CredentialSource> sources, Func<CredentialSource, bool>? beforeApproval);
    bool ApproveAccountLogin(CancellationToken ct, CredentialSource source);

    void UpdateCredential(Action update);
    bool UseCredentialIfActive(CredentialSource source, Action use);
    bool DeleteIdentity(byte[] id);

    List<CredentialSource> ListActiveCredentials();
   
    bool RemoveCredential(byte[] id);
    bool ApproveManagement(CancellationToken ct, string message);
    void ResetAuthenticator();
}
