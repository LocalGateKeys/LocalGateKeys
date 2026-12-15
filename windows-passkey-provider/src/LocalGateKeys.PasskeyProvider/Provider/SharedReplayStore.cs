using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace LocalGateKeys.PasskeyProvider.Provider;

/// <summary>
/// The request-signature digests every provider process of this user accepted within the replay lifetime, kept in
/// <c>%LOCALAPPDATA%\LocalGateKeys\passkey-provider\replay-cache.bin</c> so that a provider process started later
/// still refuses them. Guarantees:
/// <list type="bullet">
/// <item>One process at a time: every check holds <c>replay-cache.lock</c> open without sharing (Windows releases it
/// when a process ends, also on a crash); a lock not obtained within <see cref="DefaultLockWait"/> refuses the
/// request.</item>
/// <item>Atomic: a new version is written to a temporary file, flushed to disk and renamed over the old one, so a
/// reader sees either the old or the new list, never a partial one.</item>
/// <item>Checked: a fixed header, an entry count that must match the length, and a SHA-256 of everything before
/// it. A store that cannot be read, is too large, or fails any of those checks refuses the request being checked
/// (<see cref="ReplayVerdict.StoreUnavailable"/>) and is rebuilt holding only that request's digest.</item>
/// <item>Bounded: entries older than the lifetime (wall clock, from the <see cref="TimeProvider"/>) are dropped, and
/// at most the capacity are kept (oldest dropped first); an entry stamped more than one lifetime in the future (the
/// clock moved back) is dropped too, so no entry outlives its window by more than one lifetime.</item>
/// <item>Private: both files are created with a protected access list that grants the current user only.</item>
/// </list>
/// Only SHA-256 digests of canonical signatures are stored, with the time each was accepted.
/// </summary>
public sealed class SharedReplayStore
{
    public const string FileName = "replay-cache.bin";
    public const string LockFileName = "replay-cache.lock";
    public static readonly TimeSpan DefaultLockWait = TimeSpan.FromSeconds(2);

    internal const int DigestLength = 32;
    internal const int EntryLength = DigestLength + 8;
    internal const int HeaderLength = 12;
    internal const int TrailerLength = 32;
    internal static ReadOnlySpan<byte> Magic => "LGKRPL01"u8;

    private const int SharingViolation = unchecked((int)0x80070020);
    private const int LockViolation = unchecked((int)0x80070021);

    private readonly string _directory;
    private readonly TimeProvider _time;
    private readonly TimeSpan _lifetime;
    private readonly int _capacity;
    private readonly TimeSpan _lockWait;

    public SharedReplayStore(string directory, TimeProvider? time = null, TimeSpan? lifetime = null,
                             int capacity = ReplayCache.DefaultCapacity, TimeSpan? lockWait = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _directory = directory;
        _time = time ?? TimeProvider.System;
        _lifetime = lifetime ?? ReplayCache.DefaultLifetime;
        _capacity = capacity;
        _lockWait = lockWait ?? DefaultLockWait;
    }

    public static string DefaultDirectory() =>
        Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LocalGateKeys",
                  "passkey-provider");

    public string StorePath => Path.Join(_directory, FileName);

    public string LockPath => Path.Join(_directory, LockFileName);

    /// <summary>The largest store file this capacity allows; anything larger is treated as corrupt.</summary>
    public static long MaxFileLength(int capacity) => HeaderLength + (long)capacity * EntryLength + TrailerLength;

    /// <summary>
    /// <see cref="ReplayVerdict.Replay"/> when another (or this) process recorded the digest within the lifetime;
    /// otherwise records it and answers <see cref="ReplayVerdict.Accepted"/>. Never throws.
    /// </summary>
    public ReplayVerdict CheckAndRecord(byte[] digest)
    {
        ArgumentNullException.ThrowIfNull(digest);
        if (digest.Length != DigestLength)
            throw new ArgumentException("A SHA-256 digest is expected.", nameof(digest));
        FileStream? held;
        try
        {
            Directory.CreateDirectory(_directory);
            held = AcquireLock();
        }
        catch (Exception)
        {
            return ReplayVerdict.StoreUnavailable;
        }
        if (held is null)
            return ReplayVerdict.StoreUnavailable;
        using (held)
        {
            var now = _time.GetUtcNow().UtcTicks;
            List<(byte[] Digest, long At)>? entries;
            try
            {
                entries = Read();
            }
            catch (Exception)
            {
                entries = null;
            }
            if (entries is null)
            {
                // Unreadable or corrupt: refuse this request and start over with its digest only.
                TryWrite([(digest.ToArray(), now)]);
                return ReplayVerdict.StoreUnavailable;
            }
            entries.RemoveAll(entry => !Live(entry.At, now));
            foreach (var entry in entries)
            {
                if (CryptographicOperations.FixedTimeEquals(entry.Digest, digest))
                    return ReplayVerdict.Replay;
            }
            entries.Add((digest.ToArray(), now));
            if (entries.Count > _capacity)
                entries.RemoveRange(0, entries.Count - _capacity);
            return TryWrite(entries) ? ReplayVerdict.Accepted : ReplayVerdict.StoreUnavailable;
        }
    }

    private bool Live(long at, long now)
    {
        var age = now - at;
        return age < _lifetime.Ticks && age > -_lifetime.Ticks;
    }

    /// <summary>The held lock file, or null when another process holds it past the wait (or it cannot be opened).</summary>
    private FileStream? AcquireLock()
    {
        var waited = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                return CreatePrivate(LockPath, FileMode.OpenOrCreate, FileShare.None);
            }
            catch (IOException ex) when (ex.HResult is SharingViolation or LockViolation)
            {
                if (waited.Elapsed >= _lockWait)
                    return null;
                Thread.Sleep(5);
            }
        }
    }

    /// <summary>The entries in file order (oldest first); empty when there is no store yet; null when corrupt.</summary>
    private List<(byte[] Digest, long At)>? Read()
    {
        byte[] bytes;
        try
        {
            using var stream = new FileStream(StorePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length < HeaderLength + TrailerLength || stream.Length > MaxFileLength(_capacity))
                return null;
            bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
        }
        catch (FileNotFoundException)
        {
            return [];
        }
        if (!bytes.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            return null;
        var count = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(Magic.Length, 4));
        if (count > (uint)_capacity || bytes.Length != HeaderLength + (long)count * EntryLength + TrailerLength)
            return null;
        var body = bytes.AsSpan(0, bytes.Length - TrailerLength);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(body), bytes.AsSpan(body.Length)))
            return null;
        var entries = new List<(byte[] Digest, long At)>((int)count + 1);
        for (var i = 0; i < count; i++)
        {
            var entry = body.Slice(HeaderLength + i * EntryLength, EntryLength);
            entries.Add((entry[..DigestLength].ToArray(), BinaryPrimitives.ReadInt64LittleEndian(entry[DigestLength..])));
        }
        return entries;
    }

    internal static byte[] Encode(IReadOnlyList<(byte[] Digest, long At)> entries)
    {
        var bytes = new byte[HeaderLength + entries.Count * EntryLength + TrailerLength];
        Magic.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(Magic.Length, 4), (uint)entries.Count);
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = bytes.AsSpan(HeaderLength + i * EntryLength, EntryLength);
            entries[i].Digest.CopyTo(entry);
            BinaryPrimitives.WriteInt64LittleEndian(entry[DigestLength..], entries[i].At);
        }
        var body = bytes.AsSpan(0, bytes.Length - TrailerLength);
        SHA256.HashData(body, bytes.AsSpan(body.Length));
        return bytes;
    }

    /// <summary>Temporary file, flushed to disk, then renamed over the store. False on any failure.</summary>
    private bool TryWrite(IReadOnlyList<(byte[] Digest, long At)> entries)
    {
        var temporary = StorePath + ".tmp";
        try
        {
            var bytes = Encode(entries);
            File.Delete(temporary);  // a leftover from a crash: the new file must get the private access list
            using (var stream = CreatePrivate(temporary, FileMode.CreateNew, FileShare.None))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, StorePath, overwrite: true);
            return true;
        }
        catch (Exception)
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception)
            {
                // Left for the next writer, which deletes it first.
            }
            return false;
        }
    }

    /// <summary>Opens or creates a file; a newly created one gets a protected access list: current user only.</summary>
    private static FileStream CreatePrivate(string path, FileMode mode, FileShare share)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        using (var identity = WindowsIdentity.GetCurrent())
            security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl,
                                                            AccessControlType.Allow));
        return new FileInfo(path).Create(mode, FileSystemRights.Read | FileSystemRights.Write, share, 4096,
                                         FileOptions.None, security);
    }
}
