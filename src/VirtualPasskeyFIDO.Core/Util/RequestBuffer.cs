namespace VirtualPasskeyFIDO.Util;

public sealed class RequestBuffer
{
    const int MaxQueuedResponses = 1024;
    readonly object _lock = new();
    readonly List<(uint Id, Action<byte[]> Respond)> _waiting = new();
    readonly Queue<byte[]> _responses = new();

    public bool Request(uint id, Action<byte[]> request)
    {
        lock (_lock)
        {
            if (_responses.Count > 0) { request(_responses.Dequeue()); return true; }
            _waiting.Add((id, request));
            return false;
        }
    }

    public bool CancelRequest(uint id)
    {
        lock (_lock)
        {
            var i = _waiting.FindIndex(p => p.Id == id);
            if (i < 0) return false;
            _waiting.RemoveAt(i);
            return true;
        }
    }

    public void Respond(byte[] data)
    {
        lock (_lock)
        {
            if (_waiting.Count > 0) { var next = _waiting[0]; _waiting.RemoveAt(0); next.Respond(data); return; }
            if (_responses.Count >= MaxQueuedResponses) _responses.Dequeue();
            _responses.Enqueue(data);
        }
    }

    public void Reset()
    {
        lock (_lock) { _waiting.Clear(); _responses.Clear(); }
    }
}
