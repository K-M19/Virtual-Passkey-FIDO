
namespace VirtualPasskeyFIDO.Desktop;

// Data passed from the service to the UI.
public sealed class VaultException(string message, Exception? inner = null) : Exception(message, inner);

public sealed record ServiceStatus
{
    public string VaultPath { get; init; } = "";
    public string BackupDir { get; init; } = "";
    public bool VaultExists { get; init; }
    public bool Unlocked { get; init; }
    public bool Running { get; init; }
    public bool HostAttached { get; init; }
    public bool Attaching { get; init; }
    public int AttachedPort { get; init; }
    public DriverInfo Driver { get; init; } = new();
    public string LastError { get; init; } = "";
    public bool PINSupported { get; init; }
    public bool PINSet { get; init; }
    public int PINRetries { get; init; }
    public int Credentials { get; init; }
    public TimeSpan? AutoLogoutIn { get; init; }
}

public sealed record CredentialInfo(byte[] ID, string Site, string SiteName, string UserName, bool Passkey, int SignCount)
{
    public string Title { get; init; } = "";
    public string Notes { get; init; } = "";
    public Guid FolderId { get; init; }
    public string FolderPath { get; init; } = "";
    public DateTime? Created { get; init; }
    public DateTime? Modified { get; init; }
}
