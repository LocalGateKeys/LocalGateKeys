using LocalGateKeys.PasskeyProvider.Runtime;

namespace LocalGateKeys.PasskeyProvider.Provider;

/// <summary>
/// Shares one <c>GetLockStatus</c> pipe request between the calls of one provider process, so that any number of
/// calls (from any process allowed to activate the provider) costs at most one request per <see cref="Lifetime"/>.
/// A request is reused while it runs (up to <c>runningLimit</c> old) and, once finished, until it is
/// <see cref="Lifetime"/> old on the monotonic clock. Its answer, failures included, is read again by every caller,
/// so a failure stays locked. <see cref="Invalidate"/> drops it whenever this process talks to the app about a
/// ceremony, so no answer is reused across a state change the provider causes. Held in memory only.
/// </summary>
internal sealed class LockStatusCache(TimeProvider time, TimeSpan lifetime, TimeSpan runningLimit)
{
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromSeconds(1);

    private readonly object _gate = new();
    private Task<OperationResult>? _request;
    private long _started;

    public TimeSpan Lifetime => lifetime;

    /// <summary>
    /// The request to read: a reusable one, or a new one from <paramref name="start"/> (called under the lock, so it
    /// must only schedule the work).
    /// </summary>
    public Task<OperationResult> Get(Func<Task<OperationResult>> start, out bool shared)
    {
        lock (_gate)
        {
            if (_request is { } request)
            {
                var age = time.GetElapsedTime(_started);
                if (age < lifetime || (!request.IsCompleted && age < runningLimit))
                {
                    shared = true;
                    return request;
                }
            }
            shared = false;
            var started = time.GetTimestamp();
            var fresh = start();
            (_request, _started) = (fresh, started);
            return fresh;
        }
    }

    public void Invalidate()
    {
        lock (_gate)
            _request = null;
    }
}
