using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LocalGateKeys.PasskeyProvider.Protocol;

/// <summary>
/// The agent pipe's frame: a 4-byte big-endian length, then one UTF-8 JSON object of at most 1 MiB
/// (<c>_encode</c>/<c>_decode</c> in <c>src/localvault/pipe_transport.py</c>).
/// </summary>
public static class PipeFraming
{
    public const int MaxPayload = 1024 * 1024;  // protocol.MAX_LOCAL_MESSAGE

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false,
                                                          throwOnInvalidBytes: true);

    private static readonly JsonDocumentOptions ParseOptions = new()
    {
        MaxDepth = 64,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowDuplicateProperties = false,
    };

    /// <summary>One frame for <paramref name="value"/>; <see cref="PipeProtocolException"/> over 1 MiB.</summary>
    public static byte[] Encode(JsonObject value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Frame(writer => value.WriteTo(writer));
    }

    /// <summary>
    /// One frame for <paramref name="value"/> with a <c>"token"</c> member whose value is
    /// <paramref name="tokenUtf8"/>: byte for byte the frame <see cref="Encode(JsonObject)"/> makes for a copy of
    /// <paramref name="value"/> with <c>value["token"] = token</c> (same place when <paramref name="value"/> already
    /// has a token member, otherwise last; same escaping). The token never becomes a .NET string, and every
    /// intermediate buffer is zeroed. <paramref name="value"/> is not changed.
    /// </summary>
    public static byte[] Encode(JsonObject value, ReadOnlySpan<byte> tokenUtf8)
    {
        ArgumentNullException.ThrowIfNull(value);
        var token = new byte[tokenUtf8.Length];
        tokenUtf8.CopyTo(token);
        try
        {
            return Frame(writer =>
            {
                writer.WriteStartObject();
                var wroteToken = false;
                foreach (var (key, node) in value)
                {
                    if (key == TokenMember)
                    {
                        writer.WriteString(TokenMemberUtf8, token);
                        wroteToken = true;
                        continue;
                    }
                    writer.WritePropertyName(key);
                    if (node is null)
                        writer.WriteNullValue();
                    else
                        node.WriteTo(writer);
                }
                if (!wroteToken)
                    writer.WriteString(TokenMemberUtf8, token);
                writer.WriteEndObject();
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(token);
        }
    }

    private const string TokenMember = "token";
    private static ReadOnlySpan<byte> TokenMemberUtf8 => "token"u8;

    private static byte[] Frame(Action<Utf8JsonWriter> write)
    {
        using var buffer = new ClearingBufferWriter(reserved: 4);
        using (var writer = new Utf8JsonWriter(buffer))
            write(writer);
        var length = buffer.WrittenCount - 4;
        if (length > MaxPayload)
            throw new PipeProtocolException("message too large");
        var frame = buffer.WrittenSpan.ToArray();
        BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)length);
        return frame;
    }

    /// <summary>Reads exactly one frame; anything malformed, truncated or oversized is a <see cref="PipeProtocolException"/>.</summary>
    public static async Task<JsonObject> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        await ReadExactAsync(stream, header, ct).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length > MaxPayload)
            throw new PipeProtocolException("message too large");
        var payload = new byte[length];
        await ReadExactAsync(stream, payload, ct).ConfigureAwait(false);
        return Decode(payload);
    }

    internal static JsonObject Decode(byte[] payload)
    {
        try
        {
            var text = StrictUtf8.GetString(payload);
            return JsonNode.Parse(text, documentOptions: ParseOptions) as JsonObject
                   ?? throw new PipeProtocolException("message is not a JSON object");
        }
        catch (DecoderFallbackException)
        {
            throw new PipeProtocolException("message is not UTF-8");
        }
        catch (JsonException)
        {
            throw new PipeProtocolException("message is not JSON");
        }
        catch (ArgumentException)
        {
            throw new PipeProtocolException("message is not JSON");
        }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        try
        {
            await stream.ReadExactlyAsync(buffer, ct).ConfigureAwait(false);
        }
        catch (EndOfStreamException)
        {
            throw new PipeProtocolException("truncated message");
        }
    }

    /// <summary>
    /// The request frame holds the agent token: a growable buffer that zeroes every array it lets go of (on growth)
    /// and its last one on dispose. The first <c>reserved</c> bytes are left for the length header.
    /// </summary>
    private sealed class ClearingBufferWriter(int reserved) : IBufferWriter<byte>, IDisposable
    {
        private byte[] _buffer = new byte[4096];
        private int _written = reserved;

        public int WrittenCount => _written;

        public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, _written);

        public void Advance(int count)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(count);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(count, _buffer.Length - _written);
            _written += count;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            Grow(sizeHint);
            return _buffer.AsMemory(_written);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            Grow(sizeHint);
            return _buffer.AsSpan(_written);
        }

        private void Grow(int sizeHint)
        {
            var needed = Math.Max(sizeHint, 1);
            if (_buffer.Length - _written >= needed)
                return;
            var size = (int)Math.Min(Array.MaxLength, Math.Max((long)_buffer.Length * 2, (long)_written + needed));
            if (size - _written < needed)
                throw new PipeProtocolException("message too large");
            var next = new byte[size];
            _buffer.AsSpan(0, _written).CopyTo(next);
            CryptographicOperations.ZeroMemory(_buffer);
            _buffer = next;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_buffer);
    }
}
