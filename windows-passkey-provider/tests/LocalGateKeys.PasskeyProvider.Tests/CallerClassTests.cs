using System.Diagnostics;
using LocalGateKeys.PasskeyProvider.Com;
using LocalGateKeys.PasskeyProvider.Diagnostics;
using LocalGateKeys.PasskeyProvider.Provider;
using LocalGateKeys.PasskeyProvider.Tests.Fakes;

namespace LocalGateKeys.PasskeyProvider.Tests;

public class CallerClassTests
{
    private const string UserSid = "S-1-5-21-1000-2000-3000-1001";

    private static readonly CallerClass.References Names = new(
        @"NT AUTHORITY\SYSTEM", @"NT AUTHORITY\LOCAL SERVICE", @"NT AUTHORITY\NETWORK SERVICE", @"PC-1\tester",
        UserSid);

    [Theory]
    [InlineData(@"NT AUTHORITY\SYSTEM", CallerClass.System)]
    [InlineData(@"nt authority\system", CallerClass.System)]
    [InlineData(@"Nt Authority\SyStEm", CallerClass.System)]
    [InlineData("S-1-5-18", CallerClass.System)]
    [InlineData(@"NT AUTHORITY\LOCAL SERVICE", CallerClass.LocalService)]
    [InlineData("s-1-5-19", CallerClass.LocalService)]
    [InlineData(@"NT AUTHORITY\NETWORK SERVICE", CallerClass.NetworkService)]
    [InlineData("S-1-5-20", CallerClass.NetworkService)]
    [InlineData(@"PC-1\tester", CallerClass.SameUser)]
    [InlineData(@"pc-1\TESTER", CallerClass.SameUser)]
    [InlineData(UserSid, CallerClass.SameUser)]
    [InlineData(@"PC-1\other", CallerClass.Other)]
    [InlineData("S-1-5-21-1000-2000-3000-1002", CallerClass.Other)]
    public void ClassifiesEachAccount(string principal, string expected) =>
        Assert.Equal(expected, CallerClass.Classify(principal, Names));

    [Theory]
    [InlineData("SYSTEM")]                       // no authority part
    [InlineData(@"EVIL\SYSTEM")]                 // another domain's account of that name
    [InlineData(@"NT AUTHORITY\SYSTEM ")]        // trailing space
    [InlineData(@" NT AUTHORITY\SYSTEM")]
    [InlineData(@"NT AUTHORITY\SYSTEM\x")]
    [InlineData("NT AUTHORITY\\SYSTEM\0")]       // embedded NUL
    [InlineData(@"NT AUTHORITY/SYSTEM")]
    [InlineData("NT AUTHORITY\\ЅYSTEM")]    // Cyrillic DZE in place of S
    [InlineData("S-1-5-18-1")]
    [InlineData("S-1-5-180")]
    [InlineData(@"NT AUTHORITY\SYSTEMS")]
    public void LookalikesAreOther(string principal) =>
        Assert.Equal(CallerClass.Other, CallerClass.Classify(principal, Names));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NoPrincipalIsUnknown(string? principal) =>
        Assert.Equal(CallerClass.Unknown, CallerClass.Classify(principal, Names));

    [Fact]
    public void OverlongPrincipalIsUnknown() =>
        Assert.Equal(CallerClass.Unknown,
                     CallerClass.Classify(new string('a', CallerClass.MaxPrincipalChars + 1), Names));

    [Fact]
    public void NoReferencesIsUnknown() =>
        Assert.Equal(CallerClass.Unknown, CallerClass.Classify(@"NT AUTHORITY\SYSTEM", null));

    [Fact]
    public void UnresolvedReferenceNeverClaimsOther()
    {
        var partial = Names with { CurrentUser = null };
        Assert.Equal(CallerClass.Unknown, CallerClass.Classify(@"PC-1\tester", partial));
        Assert.Equal(CallerClass.SameUser, CallerClass.Classify(UserSid, partial));  // the SID still compares
        Assert.Equal(CallerClass.System, CallerClass.Classify(@"NT AUTHORITY\SYSTEM", partial));
        var none = new CallerClass.References(null, null, null, null, null);
        Assert.Equal(CallerClass.System, CallerClass.Classify("S-1-5-18", none));
        Assert.Equal(CallerClass.Unknown, CallerClass.Classify(@"NT AUTHORITY\SYSTEM", none));
    }

    [Fact]
    public void EmptyReferenceMatchesNothing()
    {
        var empty = new CallerClass.References("", "", "", "", "");
        Assert.Equal(CallerClass.Other, CallerClass.Classify(@"PC-1\tester", empty));
        Assert.Equal(CallerClass.Unknown, CallerClass.Classify("", empty));
    }

    [Fact]
    public void EveryWordIsALogWord()
    {
        foreach (var word in new[]
                 {
                     CallerClass.System, CallerClass.LocalService, CallerClass.NetworkService, CallerClass.SameUser,
                     CallerClass.Other, CallerClass.Unknown,
                 })
            Assert.Equal(word, ProviderLog.Word(word));
    }

    [Fact]
    public async Task OutsideAComCallIsUnknownAndQuick()
    {
        var watch = Stopwatch.StartNew();
        Assert.Equal(CallerClass.Unknown, CallerClass.Current());
        Assert.Equal(CallerClass.Unknown, await Task.Run(CallerClass.Current));  // an MTA pool thread too
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void ResolvesThisMachinesReferenceNames()
    {
        var local = CallerClass.LocalReferences;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        Assert.Equal(CallerClass.System, CallerClass.Classify(local.System, local));
        Assert.Equal(CallerClass.LocalService, CallerClass.Classify(local.LocalService, local));
        Assert.Equal(CallerClass.NetworkService, CallerClass.Classify(local.NetworkService, local));
        Assert.Equal(CallerClass.SameUser, CallerClass.Classify(local.CurrentUser, local));
        Assert.Equal(CallerClass.SameUser, CallerClass.Classify(identity.User!.Value, local));
        Assert.Contains('\\', local.CurrentUser!);  // DOMAIN\user, the form COM reports
    }

    [Fact]
    public void EveryOperationLogsTheCallerWord()
    {
        using var harness = new ProviderHarness(FakeConnector.Replying(ProviderHarness.CreateReply()));
        harness.Call(create: true, null);
        harness.Cancel(harness.Api.Sign(ProviderHarness.Encoded));
        harness.LockStatus();
        Assert.Equal(["make_credential", "cancel", "lock_status"], harness.Log.Records.Select(r => r.Operation));
        Assert.All(harness.Log.Records, r => Assert.Equal(CallerClass.Unknown, r.Caller));
    }

    [Fact]
    public void LogLineCarriesOnlyTheWord()
    {
        var line = ProviderLog.Line(new OperationRecord("lock_status", Guid.Empty, "locked", 0,
                                                        Caller: CallerClass.SameUser), DateTimeOffset.UnixEpoch);
        Assert.Equal("1970-01-01T00:00:00.000Z op=lock_status txn=00000000 outcome=locked hr=0x00000000 "
                     + "caller=caller_same_user ms=0", line);
        var odd = ProviderLog.Line(new OperationRecord("lock_status", Guid.Empty, "locked", 0,
                                                       Caller: @"PC-1\tester"), DateTimeOffset.UnixEpoch);
        Assert.Contains(" caller=invalid ", odd);
        Assert.DoesNotContain("tester", odd);
    }

    [Fact]
    public unsafe void AFailingClassifierNeverFailsTheCall()
    {
        var pipe = FakeConnector.Replying(new System.Text.Json.Nodes.JsonObject { ["ok"] = true, ["locked"] = false });
        var log = new RecordingLog();
        using var api = new FakeWebAuthnApi();
        var provider = new PluginAuthenticator(ProviderHarness.TestClsid, api, pipe,
                                               new FakeLauncher(), new FakeCallerHints(), new FakeForeground(),
                                               new IdleTracker(), ProviderHarness.ShortTimings, log,
                                               replays: new ReplayCache(),
                                               callerClass: () => throw new InvalidOperationException());
        var status = -1;
        Assert.Equal(0, provider.GetLockStatus(&status));
        Assert.Equal(Interop.PluginLockStatus.PluginUnlocked, status);
        Assert.Equal(CallerClass.Unknown, log.Last.Caller);
    }
}
