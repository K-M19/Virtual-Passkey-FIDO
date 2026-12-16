using VirtualPasskeyFIDO.Ctap;
using VirtualPasskeyFIDO.FidoClient;

namespace VirtualPasskeyFIDO.Desktop;

public enum ApprovalOutcome { Pending, Approved, Denied, TimedOut, Cancelled }

public static class ApprovalOutcomeExt
{
    public static string Describe(this ApprovalOutcome o) => o switch
    {
        ApprovalOutcome.Approved => "approved", ApprovalOutcome.Denied => "denied",
        ApprovalOutcome.TimedOut => "timed out", ApprovalOutcome.Cancelled => "cancelled by the browser", _ => "pending",
    };
}

public sealed class ApprovalRequest
{
    public ulong ID { get; init; }
    public ClientAction Action { get; init; }
    private volatile ClientActionRequestParams _params = new();
    private volatile bool _isCredentialSelection;

    public ClientActionRequestParams Params { get => _params; init => _params = value; }
    public DateTime Created { get; init; }
    public DateTime? Deadline { get; init; }
    public bool IsCredentialSelection { get => _isCredentialSelection; init => _isCredentialSelection = value; }
    public IReadOnlyList<CredentialSelectionOption> CredentialChoices { get; init; } = [];
    public event Action? PhaseChanged;

    internal readonly TaskCompletionSource<bool> Decision = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal readonly TaskCompletionSource<int?> Selection = new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly TaskCompletionSource _done = new(TaskCreationOptions.RunContinuationsAsynchronously);
    volatile ApprovalOutcome _outcome;

    public void Approve()
    {
        if (!IsCredentialSelection) Decision.TrySetResult(true);
    }

    public void Deny()
    {
        if (IsCredentialSelection) Selection.TrySetResult(null);
        else Decision.TrySetResult(false);
    }
    public bool SelectCredential(int index) => IsCredentialSelection && index >= 0 && index < CredentialChoices.Count && Selection.TrySetResult(index);
    public void CancelSelection() { if (IsCredentialSelection) Selection.TrySetResult(null); }

    internal void BeginCredentialSelection(ClientActionRequestParams parameters)
    {
        _params = parameters;
        _isCredentialSelection = true;
    }

    internal void TransitionToApproval(ClientActionRequestParams parameters)
    {
        _params = parameters;
        _isCredentialSelection = false;
        PhaseChanged?.Invoke();
    }
    public Task Done => _done.Task;
    public ApprovalOutcome Outcome => _outcome;

    internal void Finish(ApprovalOutcome outcome) { _outcome = outcome; _done.TrySetResult(); }

    public string Site => Params.RelyingPartyID != "" ? Params.RelyingPartyID : Params.RelyingParty;

    public string Title
    {
        get
        {
            if (IsCredentialSelection) return Site != "" ? $"Choose a passkey for {Site}" : "Choose a passkey";
            return Action switch
            {
                ClientAction.FIDOMakeCredential => Site != "" ? $"Create a passkey for {Site}" : "Create a passkey",
                ClientAction.FIDOGetAssertion => Site != "" ? $"Sign in to {Site}" : "Sign in",
                ClientAction.U2FRegister => "Register this security key (U2F)",
                ClientAction.U2FAuthenticate => "Use this security key (U2F)",
                ClientAction.ManageAuthenticator => "Manage this security key",
                _ => "Allow this request",
            };
        }
    }

    public string LogLabel
    {
        get
        {
            var parts = new List<string> { Title };
            if (Params.UserName != "") parts.Add($"account \"{Params.UserName}\"");
            if (Params.CredentialTitle != "") parts.Add($"passkey \"{Params.CredentialTitle}\"");
            if (Params.RelyingParty != "" && Params.RelyingParty != Params.RelyingPartyID)
                parts.Add($"site calls itself \"{Params.RelyingParty}\"");
            return $"#{ID} {string.Join(", ", parts)}";
        }
    }

    public string Detail
    {
        get
        {
            var lines = new List<string>();
            if (Params.Message != "") lines.Add(Params.Message);
            if (Params.CredentialTitle != "") lines.Add("Passkey: " + Params.CredentialTitle);
            if (Params.UserName != "") lines.Add("Account: " + Params.UserName);
            if (Params.RelyingParty != "" && Params.RelyingParty != Params.RelyingPartyID)
                lines.Add($"The site calls itself \"{Params.RelyingParty}\"");
            return string.Join("\n", lines);
        }
    }
}

public sealed class ApprovalBroker : IClientRequestApprover
{
    readonly object _mu = new();
    TimeSpan _timeout;
    ApprovalRequest? _current;
    ulong _nextId;

    public Action<ApprovalRequest>? OnRequest { get; set; }
    public Action<ApprovalRequest>? OnResolved { get; set; }
    public Action? OnActivity { get; set; }
    public Action<string>? Log { get; set; }

    void LogOutcome(ApprovalRequest r)
    {
        var secs = (DateTime.Now - r.Created).TotalSeconds;
        Log?.Invoke($"Request {r.LogLabel}: {r.Outcome.Describe().ToUpperInvariant()} after {secs:0.#}s");
    }

    public ApprovalBroker(TimeSpan timeout) => _timeout = timeout;
    public void SetTimeout(TimeSpan timeout) { lock (_mu) _timeout = timeout; }

    public bool ApproveClientAction(CancellationToken ct, ClientAction action, ClientActionRequestParams p)
    {
        ApprovalRequest request;
        TimeSpan timeout;
        lock (_mu)
        {
            timeout = _timeout;
            var now = DateTime.Now;
            request = new ApprovalRequest
            {
                ID = ++_nextId, Action = action, Params = p, Created = now,
                Deadline = timeout > TimeSpan.Zero ? now + timeout : null,
            };
            _current = request;
        }
        OnActivity?.Invoke();
        Log?.Invoke($"Request received: {request.LogLabel} - waiting for you to approve or deny");
        OnRequest?.Invoke(request);

        var outcome = ApprovalOutcome.Denied;
        try
        {
            var waits = new List<Task> { request.Decision.Task };
            var timeoutTask = timeout > TimeSpan.Zero ? Task.Delay(timeout, CancellationToken.None) : null;
            if (timeoutTask != null) waits.Add(timeoutTask);
            var cancelTask = Task.Delay(Timeout.Infinite, ct);
            waits.Add(cancelTask);
            var finished = Task.WaitAny(waits.ToArray());
            var winner = waits[finished];
            if (winner == request.Decision.Task) outcome = request.Decision.Task.Result ? ApprovalOutcome.Approved : ApprovalOutcome.Denied;
            else if (winner == timeoutTask) outcome = ApprovalOutcome.TimedOut;
            else outcome = ApprovalOutcome.Cancelled;
        }
        catch (AggregateException) { outcome = ApprovalOutcome.Cancelled; }

        request.Finish(outcome);
        lock (_mu) if (_current == request) _current = null;
        OnActivity?.Invoke();
        LogOutcome(request);
        OnResolved?.Invoke(request);
        return outcome == ApprovalOutcome.Approved;
    }

    public int? SelectAndApproveCredential(CancellationToken ct, ClientActionRequestParams p,
        IReadOnlyList<CredentialSelectionOption> choices, Func<int, ClientActionRequestParams?> prepareApproval)
    {
        if (choices.Count == 0 || ct.IsCancellationRequested) return null;

        ApprovalRequest request;
        TimeSpan timeout;
        lock (_mu)
        {
            timeout = _timeout;
            var now = DateTime.Now;
            request = new ApprovalRequest
            {
                ID = ++_nextId, Action = ClientAction.FIDOGetAssertion,
                Created = now, Deadline = timeout > TimeSpan.Zero ? now + timeout : null,
                CredentialChoices = choices.ToArray(),
            };
            request.BeginCredentialSelection(p);
            _current = request;
        }

        OnActivity?.Invoke();
        Log?.Invoke($"Request received: {request.LogLabel} - {choices.Count} matching passkey(s), waiting for you to choose");
        OnRequest?.Invoke(request);

        var outcome = ApprovalOutcome.Denied;
        int? selected = null;
        try
        {
            Task? timeoutTask = request.Deadline is { } selectionDeadline
                ? Task.Delay(MaxRemaining(selectionDeadline)) : null;
            var cancelTask = Task.Delay(Timeout.Infinite, ct);
            var selectionWaits = new List<Task> { request.Selection.Task };
            if (timeoutTask != null) selectionWaits.Add(timeoutTask);
            selectionWaits.Add(cancelTask);
            var selectionWinner = selectionWaits[Task.WaitAny(selectionWaits.ToArray())];

            if (selectionWinner == request.Selection.Task)
            {
                selected = request.Selection.Task.Result;
                if (selected is { } index && index >= 0 && index < choices.Count)
                {
                    var chosen = choices[index];
                    var who = chosen.UserName != "" ? chosen.UserName : chosen.DisplayName;
                    Log?.Invoke($"Request #{request.ID}: you chose the passkey {(chosen.Title != "" ? $"\"{chosen.Title}\" " : "")}for account \"{who}\"");
                    var approvalParams = prepareApproval(index);
                    if (approvalParams != null && !ct.IsCancellationRequested)
                    {
                        request.TransitionToApproval(approvalParams);
                        Log?.Invoke($"Request {request.LogLabel} - waiting for you to approve or deny");

                        Task? approvalTimeoutTask = request.Deadline is { } approvalDeadline
                            ? Task.Delay(MaxRemaining(approvalDeadline)) : null;
                        var approvalWaits = new List<Task> { request.Decision.Task };
                        if (approvalTimeoutTask != null) approvalWaits.Add(approvalTimeoutTask);
                        approvalWaits.Add(cancelTask);
                        var approvalWinner = approvalWaits[Task.WaitAny(approvalWaits.ToArray())];
                        if (approvalWinner == request.Decision.Task)
                            outcome = request.Decision.Task.Result ? ApprovalOutcome.Approved : ApprovalOutcome.Denied;
                        else if (approvalWinner == approvalTimeoutTask) outcome = ApprovalOutcome.TimedOut;
                        else outcome = ApprovalOutcome.Cancelled;
                    }
                    else outcome = ct.IsCancellationRequested ? ApprovalOutcome.Cancelled : ApprovalOutcome.Denied;
                }
                else
                {
                    outcome = ApprovalOutcome.Denied;
                    Log?.Invoke($"Request #{request.ID}: you closed the passkey chooser without choosing");
                }
            }
            else if (selectionWinner == timeoutTask) outcome = ApprovalOutcome.TimedOut;
            else outcome = ApprovalOutcome.Cancelled;
        }
        catch
        {
            outcome = ApprovalOutcome.Cancelled;
            throw;
        }
        finally
        {
            request.Finish(outcome);
            lock (_mu) if (_current == request) _current = null;
            OnActivity?.Invoke();
            LogOutcome(request);
            OnResolved?.Invoke(request);
        }

        return outcome == ApprovalOutcome.Approved ? selected : null;
    }

    static TimeSpan MaxRemaining(DateTime deadline)
    {
        var remaining = deadline - DateTime.Now;
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    public ApprovalRequest? Current { get { lock (_mu) return _current; } }
    public bool ApproveCurrent() { var r = Current; if (r == null || r.IsCredentialSelection) return false; r.Approve(); return true; }
    public bool DenyCurrent() { var r = Current; if (r == null) return false; r.Deny(); return true; }
}
