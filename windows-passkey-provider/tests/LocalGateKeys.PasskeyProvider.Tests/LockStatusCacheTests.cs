using System.Text.Json.Nodes;
using LocalGateKeys.PasskeyProvider.Interop;
using LocalGateKeys.PasskeyProvider.Protocol;
using LocalGateKeys.PasskeyProvider.Provider;
using LocalGateKeys.PasskeyProvider.Runtime;
using LocalGateKeys.PasskeyProvider.Tests.Fakes;

namespace LocalGateKeys.PasskeyProvider.Tests;

public class LockStatusCacheTests
{
    private const string LockAction = "passkey_lock_status_system";
    private static readonly (int, int) Unlocked = (HResults.SOk, PluginLockStatus.PluginUnlocked);
    private static readonly (int, int) Locked = (HResults.SOk, PluginLockStatus.PluginLocked);

    /// <summary>Answers lock status from <paramref name="lockReply"/> (null: app unavailable), ceremonies ok.</summary>
    private static FakeConnector Connector(Func<JsonObject?> lockReply) => new((request, _) =>
    {
        var action = (string?)request["action"];
        if (action == LockAction)
            return lockReply() is { } reply ? Task.FromResult(reply) : throw new AgentUnavailableException();
        return Task.FromResult(action == "passkey_create_system" ? ProviderHarness.CreateReply()
                                                                 : new JsonObject { ["ok"] = true });
    });

    private static JsonObject UnlockedReply() => new() { ["ok"] = true, ["locked"] = false };

    [Fact]
    public void OneRequestPerInterval()
    {
        var time = new ManualTimeProvider();
        using var harness = new ProviderHarness(Connector(UnlockedReply), time: time);
        for (var i = 0; i < 20; i++)
            Assert.Equal(Unlocked, harness.LockStatus());
        Assert.Single(harness.Pipe.Of(LockAction));
        Assert.Equal("pipe", harness.Log.Records.First().Check);
        Assert.All(harness.Log.Records.Skip(1), r => Assert.Equal(("shared", "unlocked"), (r.Check, r.Outcome)));

        time.Advance(LockStatusCache.DefaultLifetime - TimeSpan.FromTicks(1));
        harness.LockStatus();
        Assert.Single(harness.Pipe.Of(LockAction));  // not a moment early

        time.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(Unlocked, harness.LockStatus());
        Assert.Equal(2, harness.Pipe.Of(LockAction).Length);
    }

    [Fact]
    public void ConcurrentCallsShareTheRunningRequest()
    {
        var time = new ManualTimeProvider();
        var release = new TaskCompletionSource();
        var pipe = new FakeConnector(async (_, _) =>
        {
            await release.Task;
            return UnlockedReply();
        });
        using var harness = new ProviderHarness(pipe, time: time);
        var calls = Enumerable.Range(0, 8).Select(_ => Task.Run(harness.LockStatus)).ToArray();
        RequestSignatureTests.WaitFor(() => harness.Pipe.Sent.Count == 1);
        Thread.Sleep(100);  // let the other calls reach the shared request
        release.SetResult();
        Assert.All(calls, call => Assert.Equal(Unlocked, PluginAuthenticatorTests.Result(call)));
        Assert.Single(harness.Pipe.Sent);
    }

    [Fact]
    public void FailureIsLockedAndNeverReusedAsUnlocked()
    {
        var time = new ManualTimeProvider();
        var appUp = false;
        using var harness = new ProviderHarness(Connector(() => appUp ? UnlockedReply() : null), time: time);
        Assert.Equal(Locked, harness.LockStatus());
        appUp = true;
        Assert.Equal(Locked, harness.LockStatus());  // the failed answer is reused, still locked
        Assert.Single(harness.Pipe.Of(LockAction));
        time.Advance(LockStatusCache.DefaultLifetime);
        Assert.Equal(Unlocked, harness.LockStatus());
        Assert.Equal(2, harness.Pipe.Of(LockAction).Length);
    }

    [Fact]
    public void UnlockedAnswerIsNotReusedAfterACeremony()
    {
        var time = new ManualTimeProvider();
        var locked = false;
        using var harness = new ProviderHarness(
            Connector(() => new JsonObject { ["ok"] = true, ["locked"] = locked }), time: time);
        Assert.Equal(Unlocked, harness.LockStatus());
        locked = true;  // the app locks during the ceremony
        Assert.Equal(HResults.SOk, harness.Call(create: true, null).Hr);
        Assert.Equal(Locked, harness.LockStatus());
        Assert.Equal(2, harness.Pipe.Of(LockAction).Length);
    }

    [Fact]
    public void RefusedCeremonyKeepsTheLimit()
    {
        var time = new ManualTimeProvider();
        using var harness = new ProviderHarness(Connector(UnlockedReply), time: time);
        harness.LockStatus();
        var bad = harness.GoodSignature();
        bad[1] ^= 1;
        Assert.Equal(HResults.NteBadSignature, harness.Call(create: true, bad).Hr);
        harness.Cancel(bad);
        harness.LockStatus();
        Assert.Single(harness.Pipe.Of(LockAction));  // an unsigned caller cannot clear the shared answer
    }

    [Fact]
    public void CacheIsPerProcessObject()
    {
        var time = new ManualTimeProvider();
        using var first = new ProviderHarness(Connector(UnlockedReply), time: time);
        using var second = new ProviderHarness(first.Pipe, time: time);
        first.LockStatus();
        second.LockStatus();
        Assert.Equal(2, first.Pipe.Of(LockAction).Length);
    }
}
