using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using LocalGateKeys.PasskeyProvider.Provider;
using LocalGateKeys.PasskeyProvider.Tests.Fakes;

namespace LocalGateKeys.PasskeyProvider.Tests;

/// <summary>
/// The replay store shared by provider processes. Each <see cref="SharedReplayStore"/> instance on the same folder
/// stands for one provider process of the same user.
/// </summary>
public sealed class SharedReplayStoreTests : IDisposable
{
    private readonly string _dir = ProviderHarness.NewReplayDirectory();
    private readonly ManualTimeProvider _time = new();

    public void Dispose() => ProviderHarness.DeleteReplayDirectory(_dir);

    private SharedReplayStore Store(int capacity = ReplayCache.DefaultCapacity, TimeSpan? lockWait = null) =>
        new(_dir, _time, capacity: capacity, lockWait: lockWait);

    private static byte[] Digest(int n) => SHA256.HashData(BitConverter.GetBytes(n));

    [Fact]
    public void DigestAcceptedByOneProcessIsAReplayForTheNext()
    {
        var first = Store();
        var second = Store();
        Assert.Equal(ReplayVerdict.Accepted, first.CheckAndRecord(Digest(1)));
        Assert.Equal(ReplayVerdict.Replay, second.CheckAndRecord(Digest(1)));
        Assert.Equal(ReplayVerdict.Replay, first.CheckAndRecord(Digest(1)));
        Assert.Equal(ReplayVerdict.Accepted, second.CheckAndRecord(Digest(2)));
    }

    [Fact]
    public void EntriesExpireAfterTheLifetime()
    {
        Assert.Equal(ReplayVerdict.Accepted, Store().CheckAndRecord(Digest(1)));
        _time.Advance(ReplayCache.DefaultLifetime - TimeSpan.FromTicks(1));
        Assert.Equal(ReplayVerdict.Replay, Store().CheckAndRecord(Digest(1)));
        _time.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(ReplayVerdict.Accepted, Store().CheckAndRecord(Digest(1)));
    }

    [Fact]
    public void ClockMovedBackKeepsEntriesForAtMostOneMoreLifetime()
    {
        var start = _time.GetUtcNow();
        Assert.Equal(ReplayVerdict.Accepted, Store().CheckAndRecord(Digest(1)));
        _time.SetWallClock(start - TimeSpan.FromMinutes(9));
        Assert.Equal(ReplayVerdict.Replay, Store().CheckAndRecord(Digest(1)));
        _time.SetWallClock(start - ReplayCache.DefaultLifetime);
        Assert.Equal(ReplayVerdict.Accepted, Store().CheckAndRecord(Digest(1)));
    }

    [Fact]
    public void SizeIsBoundedAndTheOldestGoFirst()
    {
        var store = Store(capacity: 3);
        for (var i = 1; i <= 5; i++)
        {
            Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(i)));
            _time.Advance(TimeSpan.FromSeconds(1));
        }
        Assert.Equal(SharedReplayStore.MaxFileLength(3), new FileInfo(store.StorePath).Length);
        Assert.Equal(ReplayVerdict.Replay, store.CheckAndRecord(Digest(5)));
        Assert.Equal(ReplayVerdict.Replay, store.CheckAndRecord(Digest(3)));
        Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(1)));  // dropped as the oldest
    }

    [Fact]
    public void WritesAreAtomicAndLeaveNoTemporaryFile()
    {
        var store = Store();
        for (var i = 0; i < 10; i++)
            Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(i)));
        Assert.False(File.Exists(store.StorePath + ".tmp"));
        var bytes = File.ReadAllBytes(store.StorePath);
        Assert.Equal(SharedReplayStore.HeaderLength + 10 * SharedReplayStore.EntryLength + SharedReplayStore.TrailerLength,
                     bytes.Length);
        Assert.True(bytes.AsSpan(0, 8).SequenceEqual("LGKRPL01"u8));
        Assert.Equal(SHA256.HashData(bytes.AsSpan(0, bytes.Length - 32)), bytes[^32..]);
    }

    [Fact]
    public void LeftoverTemporaryFileFromACrashIsReplaced()
    {
        var store = Store();
        Directory.CreateDirectory(_dir);
        File.WriteAllText(store.StorePath + ".tmp", "partial");
        Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(1)));
        Assert.False(File.Exists(store.StorePath + ".tmp"));
        Assert.Equal(ReplayVerdict.Replay, Store().CheckAndRecord(Digest(1)));
    }

    public static TheoryData<string> Corruptions => new()
    {
        "garbage", "empty", "truncated", "bad_magic", "bad_hash", "count_too_high", "oversized",
    };

    private static byte[] Corrupt(byte[] valid, string how, int capacity) => how switch
    {
        "garbage" => "not a replay store at all, just some text"u8.ToArray(),
        "empty" => [],
        "truncated" => valid[..^7],
        "bad_magic" => [(byte)'X', .. valid[1..]],
        "bad_hash" => [.. valid[..^1], (byte)(valid[^1] ^ 1)],
        "count_too_high" => [.. valid[..8], 0xFF, 0xFF, 0xFF, 0x7F, .. valid[12..]],
        "oversized" => new byte[SharedReplayStore.MaxFileLength(capacity) + 1],
        _ => throw new ArgumentException(how),
    };

    [Theory]
    [MemberData(nameof(Corruptions))]
    public void CorruptStoreFailsClosedThenIsRebuilt(string how)
    {
        var store = Store(capacity: 8);
        Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(1)));
        File.WriteAllBytes(store.StorePath, Corrupt(File.ReadAllBytes(store.StorePath), how, 8));

        Assert.Equal(ReplayVerdict.StoreUnavailable, store.CheckAndRecord(Digest(2)));  // refused
        // Rebuilt with the refused request's digest only.
        Assert.Equal(ReplayVerdict.Replay, Store(capacity: 8).CheckAndRecord(Digest(2)));
        Assert.Equal(ReplayVerdict.Accepted, Store(capacity: 8).CheckAndRecord(Digest(3)));
        Assert.Equal(SharedReplayStore.HeaderLength + 2 * SharedReplayStore.EntryLength + SharedReplayStore.TrailerLength,
                     new FileInfo(store.StorePath).Length);
    }

    [Fact]
    public void StoreThatCannotBeReadFailsClosed()
    {
        var store = Store();
        Directory.CreateDirectory(store.StorePath);  // a folder where the file should be: unreadable and unwritable
        Assert.Equal(ReplayVerdict.StoreUnavailable, store.CheckAndRecord(Digest(1)));
        Assert.Equal(ReplayVerdict.StoreUnavailable, store.CheckAndRecord(Digest(1)));
        Directory.Delete(store.StorePath);
        Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(1)));
    }

    [Fact]
    public void LockHeldByAnotherProcessPastTheWaitFailsClosed()
    {
        var store = Store(lockWait: TimeSpan.FromMilliseconds(50));
        Directory.CreateDirectory(_dir);
        using (new FileStream(store.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            Assert.Equal(ReplayVerdict.StoreUnavailable, store.CheckAndRecord(Digest(1)));
        Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(1)));
    }

    [Fact]
    public void ConcurrentProcessesAcceptADigestExactlyOnce()
    {
        const int Workers = 8;
        using var start = new Barrier(Workers);
        var verdicts = new ReplayVerdict[Workers];
        var own = new ReplayVerdict[Workers];
        var threads = Enumerable.Range(0, Workers).Select(i => new Thread(() =>
        {
            var store = Store(lockWait: TimeSpan.FromSeconds(10));
            start.SignalAndWait();
            verdicts[i] = store.CheckAndRecord(Digest(42));
            own[i] = store.CheckAndRecord(Digest(100 + i));
        })).ToArray();
        foreach (var thread in threads)
            thread.Start();
        foreach (var thread in threads)
            thread.Join();
        Assert.Equal(1, verdicts.Count(v => v == ReplayVerdict.Accepted));
        Assert.Equal(Workers - 1, verdicts.Count(v => v == ReplayVerdict.Replay));
        Assert.All(own, v => Assert.Equal(ReplayVerdict.Accepted, v));
        for (var i = 0; i < Workers; i++)
            Assert.Equal(ReplayVerdict.Replay, Store().CheckAndRecord(Digest(100 + i)));  // no write was lost
    }

    [Fact]
    public void FilesArePrivateToTheCurrentUser()
    {
        var store = Store();
        Assert.Equal(ReplayVerdict.Accepted, store.CheckAndRecord(Digest(1)));
        var user = WindowsIdentity.GetCurrent().User!;
        foreach (var path in new[] { store.StorePath, store.LockPath })
        {
            var security = new FileInfo(path).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected, path);
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
            var rule = Assert.Single(rules);
            Assert.Equal(user, rule.IdentityReference);
            Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
            Assert.False(rule.IsInherited);
        }
    }

    [Fact]
    public void ReplayCacheAsksTheSharedStoreOnlyForSignaturesItHasNotSeen()
    {
        var store = Store();
        var cache = new ReplayCache(_time, shared: store);
        var other = new ReplayCache(_time, shared: Store());
        var signature = RandomNumberGenerator.GetBytes(64);
        Assert.Equal(ReplayVerdict.Accepted, cache.Check(signature));
        Assert.Equal(ReplayVerdict.Replay, cache.Check(signature));
        Assert.Equal(ReplayVerdict.Replay, other.Check(signature));  // the second process learns it from the store
        File.WriteAllText(store.StorePath, "corrupt");
        Assert.Equal(ReplayVerdict.Replay, cache.Check(signature));  // still known in memory
        Assert.Equal(ReplayVerdict.StoreUnavailable, cache.Check(RandomNumberGenerator.GetBytes(64)));
        Assert.Equal(ReplayVerdict.Accepted, other.Check(RandomNumberGenerator.GetBytes(64)));  // rebuilt
    }

    [Fact]
    public void DefaultFolderIsUnderTheAppDataFolder()
    {
        var expected = Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                 "LocalGateKeys", "passkey-provider");
        Assert.Equal(expected, SharedReplayStore.DefaultDirectory());
    }
}
