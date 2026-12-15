using System.Runtime.InteropServices;
using System.Security.Principal;

namespace LocalGateKeys.PasskeyProvider.Provider;

/// <summary>
/// Which kind of account the current incoming COM call comes from, as one fixed word for the diagnostics log. The
/// client's principal name is read with <c>CoQueryClientBlanket</c> (no impersonation), compared at once, and
/// dropped: the name, a SID or the user name is never logged, stored or returned. Nothing is enforced with it.
/// <para>
/// The comparison is exact (case-insensitive) against reference names resolved once in this process: the three
/// service accounts from their well-known SIDs (S-1-5-18, -19, -20; resolved locally by LSA, so localized names
/// match) and this process's own user (<c>GetUserNameExW(NameSamCompatible)</c>, read from the logon session).
/// The client name itself is never looked up, so no lookup can leave the machine. A SID string is compared with
/// the same three SIDs and the process user's SID.
/// </para>
/// </summary>
internal static unsafe partial class CallerClass
{
    public const string System = "caller_system";
    public const string LocalService = "caller_local_service";
    public const string NetworkService = "caller_network_service";
    public const string SameUser = "caller_same_user";
    public const string Other = "caller_other";
    public const string Unknown = "caller_unknown";

    /// <summary>Longer principal strings are not read (a <c>DOMAIN\user</c> name is far shorter).</summary>
    internal const int MaxPrincipalChars = 512;

    private const string SystemSid = "S-1-5-18";
    private const string LocalServiceSid = "S-1-5-19";
    private const string NetworkServiceSid = "S-1-5-20";

    // RPC_C_AUTHN_*: the services for which pPrivs is the client principal's name string.
    private const uint AuthnGssNegotiate = 9;
    private const uint AuthnWinNt = 10;
    private const uint AuthnGssKerberos = 16;

    private const int NameSamCompatible = 2;

    /// <summary>What a principal is compared with; any field may be null when it could not be resolved.</summary>
    internal sealed record References(
        string? System, string? LocalService, string? NetworkService, string? CurrentUser, string? CurrentUserSid);

    private static readonly Lazy<References> Local = new(ResolveLocal, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>This process's reference names (resolved once).</summary>
    internal static References LocalReferences => Local.Value;

    /// <summary>The class of the current COM call's client; <see cref="Unknown"/> on any failure. Never throws.</summary>
    public static string Current()
    {
        try
        {
            var principal = ClientPrincipal();
            return principal is null ? Unknown : Classify(principal, Local.Value);
        }
        catch (Exception)
        {
            return Unknown;
        }
    }

    /// <summary>Pure: a principal name (<c>DOMAIN\user</c>) or SID string in, one fixed word out.</summary>
    internal static string Classify(string? principal, References? references)
    {
        if (string.IsNullOrEmpty(principal) || references is null || principal.Length > MaxPrincipalChars)
            return Unknown;
        if (Same(principal, references.System) || Same(principal, SystemSid))
            return System;
        if (Same(principal, references.LocalService) || Same(principal, LocalServiceSid))
            return LocalService;
        if (Same(principal, references.NetworkService) || Same(principal, NetworkServiceSid))
            return NetworkService;
        if (Same(principal, references.CurrentUser) || Same(principal, references.CurrentUserSid))
            return SameUser;
        // "Other" only when every name could be compared; otherwise the answer is not known.
        var complete = references is { System: not null, LocalService: not null, NetworkService: not null,
                                       CurrentUser: not null };
        return complete ? Other : Unknown;
    }

    private static bool Same(string principal, string? reference) =>
        !string.IsNullOrEmpty(reference) && string.Equals(principal, reference, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The client principal of the current COM call, or null. Ownership (objbase.h / MSDN CoQueryClientBlanket):
    /// <c>pServerPrincName</c> would be a CoTaskMem string the caller must free, so null is passed and nothing is
    /// allocated; <c>pPrivs</c> points to COM's own string, valid only during the call and never freed or written by
    /// the caller, so it is copied here at once. The other out parameters are null (not requested).
    /// </summary>
    private static string? ClientPrincipal()
    {
        uint authn = 0;
        nint privs = 0;
        var hr = CoQueryClientBlanket(&authn, null, null, null, null, &privs, null);
        if (hr != 0 || privs == 0)
            return null;
        if (authn is not (AuthnWinNt or AuthnGssNegotiate or AuthnGssKerberos))
            return null;
        var text = (char*)privs;
        var length = 0;
        while (length <= MaxPrincipalChars && text[length] != '\0')
            length++;
        return length > MaxPrincipalChars ? null : new string(text, 0, length);
    }

    private static References ResolveLocal()
    {
        string? currentSid = null;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            currentSid = identity.User?.Value;
        }
        catch (Exception)
        {
        }
        return new References(WellKnownName(WellKnownSidType.LocalSystemSid),
                              WellKnownName(WellKnownSidType.LocalServiceSid),
                              WellKnownName(WellKnownSidType.NetworkServiceSid), CurrentUserName(), currentSid);
    }

    private static string? WellKnownName(WellKnownSidType type)
    {
        try
        {
            return new SecurityIdentifier(type, null).Translate(typeof(NTAccount)).Value;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? CurrentUserName()
    {
        try
        {
            var buffer = stackalloc char[MaxPrincipalChars + 1];
            uint size = MaxPrincipalChars + 1;
            if (GetUserNameExW(NameSamCompatible, buffer, ref size) == 0 || size == 0 || size > MaxPrincipalChars)
                return null;
            return new string(buffer, 0, (int)size);
        }
        catch (Exception)
        {
            return null;
        }
    }

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoQueryClientBlanket(uint* authnSvc, uint* authzSvc, char** serverPrincName,
                                                    uint* authnLevel, uint* impLevel, nint* privs,
                                                    uint* capabilities);

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial byte GetUserNameExW(int nameFormat, char* nameBuffer, ref uint size);
}
