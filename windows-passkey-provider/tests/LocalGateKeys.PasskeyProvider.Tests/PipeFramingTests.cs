using System.Buffers.Binary;
using System.Text;
using System.Text.Json.Nodes;
using LocalGateKeys.PasskeyProvider.Protocol;

namespace LocalGateKeys.PasskeyProvider.Tests;

public class PipeFramingTests
{
    private static async Task<JsonObject> ReadAsync(byte[] frame)
    {
        using var stream = new MemoryStream(frame);
        return await PipeFraming.ReadFrameAsync(stream, CancellationToken.None);
    }

    private static byte[] Frame(byte[] payload)
    {
        var frame = new byte[payload.Length + 4];
        BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)payload.Length);
        payload.CopyTo(frame, 4);
        return frame;
    }

    [Fact]
    public async Task RoundTrip()
    {
        var value = new JsonObject { ["action"] = "passkey_get_system", ["n"] = 7, ["name"] = "Ünïcode ✓" };
        var frame = PipeFraming.Encode(value);
        Assert.Equal((uint)(frame.Length - 4), BinaryPrimitives.ReadUInt32BigEndian(frame));
        var back = await ReadAsync(frame);
        Assert.True(JsonNode.DeepEquals(value, back));
    }

    [Fact]
    public void EncodesLikeThePythonAgent()
    {
        // pipe_transport._encode({"ok": True}) == b"\x00\x00\x00\x0b" + b'{"ok":true}'
        var frame = PipeFraming.Encode(new JsonObject { ["ok"] = true });
        Assert.Equal(Convert.FromHexString("0000000B").Concat(Encoding.ASCII.GetBytes("{\"ok\":true}")).ToArray(), frame);
    }

    public static TheoryData<string> Tokens => new()
    {
        "tok-0123456789abcdef0123456789abcdef-XYZ",
        "9fK2-_xQzv8Lr0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT",  // the token_urlsafe(32) form the app writes
        "+/=<>&'\" \\ tab\there\u0001\u001f\u007f end, padding to 32 chars",  // characters the writer escapes
        "caf\u00e9 \u00fcber \u4e2d\u6587 \ud83d\udd11 key \u2028\u2029 padding to thirty-two",  // non-ASCII, a surrogate pair
    };

    /// <summary>The frame as built before the token was held as bytes: a string token set on a copy.</summary>
    private static byte[] StringTokenFrame(JsonObject request, string token)
    {
        var outbound = request.DeepClone().AsObject();
        outbound["token"] = token;
        return PipeFraming.Encode(outbound);
    }

    private static JsonObject Request() => new()
    {
        ["action"] = "passkey_get_system", ["rp_id"] = "example.test",
        ["allow_credentials"] = new JsonArray("AAEC", "AwQF"), ["user_verification"] = "required",
        ["caller"] = new JsonObject { ["image"] = "msedge.exe", ["title"] = "S\u00e9cure <x>" },
        ["n"] = 7, ["f"] = 1.5, ["none"] = null, ["yes"] = true, ["system_protocol"] = 1,
        ["transaction_id"] = "3f2b8c1e-5d4a-4b6f-9e21-7c0d8a9b1e42",
    };

    [Theory]
    [MemberData(nameof(Tokens))]
    public void TokenBytesFrameIsByteForByteTheStringTokenFrame(string token)
    {
        var request = Request();
        var before = request.ToJsonString();
        var expected = StringTokenFrame(request, token);
        var actual = PipeFraming.Encode(request, Encoding.UTF8.GetBytes(token));
        Assert.Equal(expected, actual);
        Assert.Equal(before, request.ToJsonString());  // the request is not changed
    }

    [Theory]
    [MemberData(nameof(Tokens))]
    public void TokenAlreadyInTheRequestKeepsItsPlace(string token)
    {
        // A token member already present was replaced in place by the string assignment; the byte path does the same.
        var request = new JsonObject { ["action"] = "passkey_lock_status_system", ["token"] = "old", ["n"] = 1 };
        Assert.Equal(StringTokenFrame(request, token), PipeFraming.Encode(request, Encoding.UTF8.GetBytes(token)));
        Assert.Equal("old", (string?)request["token"]);
    }

    [Fact]
    public void TokenFrameIsTheCompactJsonWithTheTokenLast()
    {
        // What pipe_transport._decode reads: a 4-byte big-endian length, then the compact JSON.
        var frame = PipeFraming.Encode(new JsonObject { ["action"] = "x" }, "t+k"u8);
        const string json = "{\"action\":\"x\",\"token\":\"t\\u002Bk\"}";
        Assert.Equal(Convert.FromHexString(json.Length.ToString("X8")).Concat(Encoding.ASCII.GetBytes(json)).ToArray(),
                     frame);
    }

    [Fact]
    public void TokenFrameOverOneMebibyteIsRejected()
    {
        var token = Encoding.UTF8.GetBytes(new string('x', PipeFraming.MaxPayload));
        Assert.Throws<PipeProtocolException>(() => PipeFraming.Encode(new JsonObject { ["action"] = "x" }, token));
    }

    [Fact]
    public async Task ExactlyOneMebibyteIsAccepted()
    {
        var filler = new string('x', PipeFraming.MaxPayload - "{\"a\":\"\"}".Length);
        var value = new JsonObject { ["a"] = filler };
        var frame = PipeFraming.Encode(value);
        Assert.Equal(PipeFraming.MaxPayload + 4, frame.Length);
        Assert.Equal(filler, (await ReadAsync(frame))["a"]!.GetValue<string>());
    }

    [Fact]
    public void EncodeRejectsOneMebibytePlusOne()
    {
        var value = new JsonObject { ["a"] = new string('x', PipeFraming.MaxPayload - "{\"a\":\"\"}".Length + 1) };
        Assert.Throws<PipeProtocolException>(() => PipeFraming.Encode(value));
    }

    [Fact]
    public async Task ReadRejectsLengthOverOneMebibyteBeforeReadingThePayload()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, PipeFraming.MaxPayload + 1);
        // No payload follows: the length alone must be refused.
        await Assert.ThrowsAsync<PipeProtocolException>(() => ReadAsync(header));
    }

    [Theory]
    [InlineData("[1,2]")]
    [InlineData("\"text\"")]
    [InlineData("{\"a\":1")]
    [InlineData("{\"a\":1,\"a\":2}")]
    [InlineData("")]
    public async Task ReadRejectsAnythingButOneJsonObject(string payload)
    {
        await Assert.ThrowsAsync<PipeProtocolException>(() => ReadAsync(Frame(Encoding.UTF8.GetBytes(payload))));
    }

    [Fact]
    public async Task ReadRejectsInvalidUtf8()
    {
        var payload = Encoding.ASCII.GetBytes("{\"a\":\"\u0001\"}");
        payload[6] = 0xFF;
        await Assert.ThrowsAsync<PipeProtocolException>(() => ReadAsync(Frame(payload)));
    }

    [Fact]
    public async Task ReadRejectsTruncatedFrames()
    {
        var frame = PipeFraming.Encode(new JsonObject { ["ok"] = true });
        await Assert.ThrowsAsync<PipeProtocolException>(() => ReadAsync(frame[..^1]));
        await Assert.ThrowsAsync<PipeProtocolException>(() => ReadAsync(frame[..2]));
        await Assert.ThrowsAsync<PipeProtocolException>(() => ReadAsync([]));
    }
}
