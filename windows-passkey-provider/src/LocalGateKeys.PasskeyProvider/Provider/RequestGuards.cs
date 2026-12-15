using System.Security.Cryptography;

namespace LocalGateKeys.PasskeyProvider.Provider;

/// <summary>What <see cref="ReplayCache.Check"/> decided for one request signature.</summary>
public enum ReplayVerdict
{
    /// <summary>Not seen before: the request may go on.</summary>
    Accepted,

    /// <summary>Seen within the lifetime, by this process or by another provider process of this user.</summary>
    Replay,

    /// <summary>The shared store could not be read or written: refused, and the store is rebuilt.</summary>
    StoreUnavailable,
}

/// <summary>
/// Refuses a replay of a request signature already accepted by this or by any other provider process of the same
/// user. ECDSA and PSS signatures are randomized, so Windows never produces the same bytes twice for two genuine
/// requests. The key is the signature in canonical form (<see cref="Canonical"/>): an ECDSA signature (r, s) and its
/// malleated twin (r, n - s) both verify, so both map to the low-s form (n of the curve the signature length names:
/// P-256, P-384 or P-521) and a twin counts as a replay. The request bytes are deliberately not the key: a page that
/// retries with the same options (same challenge) after the user closed the Windows dialog sends the same encoded
/// request with a fresh signature, and must work. Short-lived and bounded: entries expire after
/// <see cref="DefaultLifetime"/>, and at most <see cref="DefaultCapacity"/> are kept (oldest dropped first). Only
/// SHA-256 digests are held. The in-process list uses the monotonic clock; the <see cref="SharedReplayStore"/> (when
/// given) carries the same digests across provider processes for the same lifetime.
/// </summary>
public sealed class ReplayCache
{
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(10);
    public const int DefaultCapacity = 1024;

    private readonly TimeProvider _time;
    private readonly long _start;
    private readonly TimeSpan _lifetime;
    private readonly int _capacity;
    private readonly SharedReplayStore? _shared;
    private readonly Dictionary<string, TimeSpan> _seen = new(StringComparer.Ordinal);
    private readonly Queue<(string Digest, TimeSpan At)> _order = new();
    private readonly object _gate = new();

    public ReplayCache(TimeProvider? time = null, TimeSpan? lifetime = null, int capacity = DefaultCapacity,
                       SharedReplayStore? shared = null)
    {
        _time = time ?? TimeProvider.System;
        _start = _time.GetTimestamp();
        _lifetime = lifetime ?? DefaultLifetime;
        _capacity = capacity;
        _shared = shared;
    }

    /// <summary>The cache a provider process uses: in memory plus the user's shared store.</summary>
    public static ReplayCache ForCurrentUser(TimeProvider? time = null)
    {
        time ??= TimeProvider.System;
        return new ReplayCache(time, shared: new SharedReplayStore(SharedReplayStore.DefaultDirectory(), time));
    }

    /// <summary>
    /// An ECDSA r||s of 64, 96 or 132 bytes (P-256, P-384, P-521: the only accepted signatures of those lengths, RSA
    /// keys being 2048 bits or more) with s replaced by min(s, n - s); anything else unchanged.
    /// </summary>
    public static byte[] Canonical(ReadOnlySpan<byte> signature)
    {
        var copy = signature.ToArray();
        if (RequestSignature.EcdsaOrder(copy.Length) is not { } order)
            return copy;
        var half = copy.Length / 2;
        var s = new System.Numerics.BigInteger(copy.AsSpan(half, half), isUnsigned: true, isBigEndian: true);
        var low = order - s;
        if (s.IsZero || low.Sign <= 0 || low >= s)
            return copy;
        Array.Clear(copy, half, half);
        var bytes = low.ToByteArray(isUnsigned: true, isBigEndian: true);
        bytes.CopyTo(copy, copy.Length - bytes.Length);
        return copy;
    }

    /// <summary>True only the first time a signature (canonical form) is offered within the lifetime.</summary>
    public bool TryAccept(ReadOnlySpan<byte> signature) => Check(signature) == ReplayVerdict.Accepted;

    /// <summary>
    /// Records the signature and says whether it was new. A signature this process saw is a replay without asking
    /// the shared store; otherwise the shared store decides, and a store that cannot be used refuses it.
    /// </summary>
    public ReplayVerdict Check(ReadOnlySpan<byte> signature)
    {
        var digestBytes = SHA256.HashData(Canonical(signature));
        var digest = Convert.ToHexString(digestBytes);
        lock (_gate)
        {
            var now = _time.GetElapsedTime(_start);
            while (_order.Count > 0 && (now - _order.Peek().At >= _lifetime || _order.Count >= _capacity))
            {
                var (old, at) = _order.Dequeue();
                if (_seen.TryGetValue(old, out var stored) && stored == at)
                    _seen.Remove(old);
            }
            if (_seen.ContainsKey(digest))
                return ReplayVerdict.Replay;
            _seen[digest] = now;
            _order.Enqueue((digest, now));
            return _shared?.CheckAndRecord(digestBytes) ?? ReplayVerdict.Accepted;
        }
    }
}

/// <summary>
/// A <c>CancelOperation</c> that arrives before its transaction is registered (while the signing key is fetched)
/// is remembered briefly, unverified, and checked against the request once the transaction registers. Bounded.
/// </summary>
public sealed class PendingCancels
{
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromSeconds(30);
    public const int Capacity = 64;

    private readonly TimeProvider _time;
    private readonly TimeSpan _lifetime;
    private readonly Dictionary<Guid, (byte[] Signature, long At)> _pending = [];
    private readonly object _gate = new();

    public PendingCancels(TimeProvider? time = null, TimeSpan? lifetime = null)
    {
        _time = time ?? TimeProvider.System;
        _lifetime = lifetime ?? DefaultLifetime;
    }

    public void Remember(Guid transactionId, byte[] signature)
    {
        lock (_gate)
        {
            Expire();
            if (_pending.Count >= Capacity && !_pending.ContainsKey(transactionId))
                _pending.Remove(_pending.MinBy(p => p.Value.At).Key);
            _pending[transactionId] = (signature, _time.GetTimestamp());
        }
    }

    /// <summary>The remembered cancel signatures for this id, removed from the list.</summary>
    public byte[]? Take(Guid transactionId)
    {
        lock (_gate)
        {
            Expire();
            return _pending.Remove(transactionId, out var entry) ? entry.Signature : null;
        }
    }

    private void Expire()
    {
        foreach (var id in _pending.Where(p => _time.GetElapsedTime(p.Value.At) >= _lifetime).Select(p => p.Key).ToArray())
            _pending.Remove(id);
    }
}
