using LocalGateKeys.PasskeyProvider.Protocol;

namespace LocalGateKeys.PasskeyProvider.Tests;

/// <summary>
/// Driven by tests/test_passkey_provider_interop.py: the app's own code writes agent-state.json (DPAPI-protected
/// token) into a temp folder and runs this test with the paths in the environment. Without them it is reported
/// as skipped, not passed.
/// </summary>
public class PythonInteropTests
{
    /// <summary>A fact that is skipped unless the pytest side set both paths.</summary>
    public sealed class InteropFactAttribute : FactAttribute
    {
        public InteropFactAttribute()
        {
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("LGK_INTEROP_AGENT_STATE"))
                || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("LGK_INTEROP_EXPECTED")))
                Skip = "Run by tests/test_passkey_provider_interop.py (LGK_INTEROP_AGENT_STATE / LGK_INTEROP_EXPECTED not set)";
        }
    }

    [InteropFact]
    public void ReadsTheStateFileThePythonAgentWrote()
    {
        var statePath = Environment.GetEnvironmentVariable("LGK_INTEROP_AGENT_STATE")!;
        var expectedPath = Environment.GetEnvironmentVariable("LGK_INTEROP_EXPECTED")!;
        var expected = File.ReadAllLines(expectedPath);  // token, pid, pipe
        var state = AgentState.Load(statePath, AgentState.CurrentUserSid());
        Assert.Equal(expected[0], System.Text.Encoding.UTF8.GetString(state.TokenUtf8));
        Assert.Equal(int.Parse(expected[1]), state.Pid);
        Assert.Equal(expected[2], state.PipeName);
    }
}
