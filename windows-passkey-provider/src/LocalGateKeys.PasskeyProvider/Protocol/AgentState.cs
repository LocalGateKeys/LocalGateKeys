using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LocalGateKeys.PasskeyProvider.Protocol;

/// <summary>
/// The running app's <c>agent-state.json</c> (written by <c>NamedPipeAgentServer.start</c>), validated as
/// <c>forward_named_pipe</c> does: named-pipe transport, the <c>LocalGateKeys-</c> + 32 lower-case hex pipe name,
/// a DPAPI user-scope token (entropy <c>LocalGateKeys.agent-token.v1</c>) of 32 to 256 characters, a positive
/// integer pid, and the current user's SID. The token is held only as its UTF-8 bytes (never as a .NET string when
/// it came from DPAPI); <see cref="Dispose"/> zeroes them, and the pipe client disposes the state as soon as the
/// request frame is built.
/// </summary>
public sealed class AgentState : IDisposable
{
    public const string PipePrefix = @"\\.\pipe\LocalGateKeys-";
    private const int MaxFileBytes = 64 * 1024;
    private static readonly byte[] TokenEntropy = "LocalGateKeys.agent-token.v1"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false,
                                                          throwOnInvalidBytes: true);

    /// <summary>Plaintext tokens (<c>"protection": "none"</c>, written only without pywin32) are for development.</summary>
#if DEBUG
    internal const bool PlaintextTokenAllowed = true;
#else
    internal const bool PlaintextTokenAllowed = false;
#endif

    private readonly byte[] _token;
    private volatile bool _disposed;

    public string PipeName { get; }
    public int Pid { get; }
    public string UserSid { get; }

    /// <summary>The token's UTF-8 bytes (what goes on the wire); <see cref="ObjectDisposedException"/> once disposed.</summary>
    public ReadOnlySpan<byte> TokenUtf8
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _token;
        }
    }

    /// <summary>Takes ownership of <paramref name="tokenUtf8"/>: it is zeroed on <see cref="Dispose"/>.</summary>
    internal AgentState(string pipeName, byte[] tokenUtf8, int pid, string userSid)
    {
        PipeName = pipeName;
        _token = tokenUtf8;
        Pid = pid;
        UserSid = userSid;
    }

    /// <summary>Zeroes the token bytes. Safe to call more than once.</summary>
    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_token);
    }

    /// <summary>Never the token.</summary>
    public override string ToString() => $"AgentState(pid={Pid})";

    /// <summary><c>%LOCALAPPDATA%\LocalGateKeys\agent-state.json</c> (<c>config.agent_state_path</c>).</summary>
    public static string DefaultPath() =>
        Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LocalGateKeys",
                     "agent-state.json");

    public static string CurrentUserSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new AgentRejectedException("agent_access_denied");
    }

    public static AgentState LoadDefault() => Load(DefaultPath(), CurrentUserSid());

    /// <exception cref="AgentUnavailableException">No state file: the app is not running.</exception>
    /// <exception cref="AgentRejectedException"><c>agent_state_invalid</c> or <c>agent_access_denied</c>.</exception>
    public static AgentState Load(string path, string currentUserSid)
    {
        var state = ReadObject(path);
        var pipe = String(state, "pipe");
        var sid = String(state, "user_sid");
        var token = String(state, "token");
        var protection = state.ContainsKey("protection") ? String(state, "protection") : "none";
        if (String(state, "transport") != "named_pipe" || !ValidPipeName(pipe) || string.IsNullOrEmpty(sid) ||
            string.IsNullOrEmpty(token) || !TryPid(state, out var pid))
            throw Invalid("state_shape");
        if (!string.Equals(sid, currentUserSid, StringComparison.Ordinal))
            throw new AgentRejectedException("agent_access_denied", "state_sid");
        var plain = protection switch
        {
            "dpapi-user" => Unprotect(token),
            "none" when PlaintextTokenAllowed => PlainBytes(token),
            _ => throw Invalid("state_protection"),
        };
        // The length in UTF-16 code units, as the earlier string check counted it.
        if (StrictUtf8.GetCharCount(plain) is < 32 or > 256)
        {
            CryptographicOperations.ZeroMemory(plain);
            throw Invalid("state_token");
        }
        return new AgentState(pipe!, plain, pid, sid!);
    }

    internal static bool ValidPipeName(string? pipe) =>
        pipe is not null && pipe.Length == PipePrefix.Length + 32 &&
        pipe.StartsWith(PipePrefix, StringComparison.Ordinal) &&
        pipe.AsSpan(PipePrefix.Length).IndexOfAnyExcept("0123456789abcdef") < 0;

    private static JsonObject ReadObject(string path)
    {
        byte[] bytes;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length > MaxFileBytes)
                throw Invalid("state_size");
            bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
        }
        catch (FileNotFoundException)
        {
            throw new AgentUnavailableException();
        }
        catch (DirectoryNotFoundException)
        {
            throw new AgentUnavailableException();
        }
        catch (IOException)
        {
            throw Invalid("state_io");
        }
        catch (UnauthorizedAccessException)
        {
            throw Invalid("state_access");
        }
        try
        {
            return JsonNode.Parse(bytes, documentOptions: new JsonDocumentOptions { MaxDepth = 16 }) as JsonObject
                   ?? throw Invalid("state_json");
        }
        catch (JsonException)
        {
            throw Invalid("state_json");
        }
        catch (ArgumentException)
        {
            throw Invalid("state_json");
        }
    }

    private static string? String(JsonObject state, string key) =>
        state[key] is JsonValue value && value.GetValueKind() == JsonValueKind.String ? value.GetValue<string>() : null;

    private static bool TryPid(JsonObject state, out int pid)
    {
        pid = 0;
        return state["pid"] is JsonValue value && value.GetValueKind() == JsonValueKind.Number &&
               value.TryGetValue(out pid) && pid > 0;
    }

    private static byte[] PlainBytes(string token)
    {
        try
        {
            return StrictUtf8.GetBytes(token);
        }
        catch (EncoderFallbackException)
        {
            throw Invalid("state_token");
        }
    }

    /// <summary>The decrypted token bytes, checked to be UTF-8; never turned into a string.</summary>
    private static byte[] Unprotect(string token)
    {
        byte[]? plain = null;
        try
        {
            plain = ProtectedData.Unprotect(Convert.FromBase64String(token), TokenEntropy,
                                            DataProtectionScope.CurrentUser);
            _ = StrictUtf8.GetCharCount(plain);  // throws on bytes that are not UTF-8
            var result = plain;
            plain = null;
            return result;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or DecoderFallbackException)
        {
            throw Invalid("state_dpapi");
        }
        finally
        {
            if (plain is not null)
                CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static AgentRejectedException Invalid(string detail) => new("agent_state_invalid", detail);
}
