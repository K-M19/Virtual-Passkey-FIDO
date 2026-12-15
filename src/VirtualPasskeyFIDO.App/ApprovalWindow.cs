using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Threading;
using VirtualPasskeyFIDO.Desktop;

namespace VirtualPasskeyFIDO.App;

public sealed class ApprovalWindow : Window
{
    public ApprovalRequest Request { get; }
    readonly TextBlock _countdown;
    readonly DispatcherTimer _timer;
    readonly StackPanel _body;
    bool _decided;

    public ApprovalWindow(ApprovalRequest request)
    {
        Request = request;
        Title = request.IsCredentialSelection ? "Virtual Passkey FIDO - choose a passkey" : "Virtual Passkey FIDO - approve?";
        Icon = Icons.Window();
        Width = 460;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        Topmost = true;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        _countdown = Ui.Text("", color: Ui.Muted);
        _body = Ui.Column(10);
        Content = new Border { Padding = new Thickness(20), Child = _body };
        BuildContent();
        Request.PhaseChanged += OnRequestPhaseChanged;

        KeyDown += (_, e) => { if (e.Key == Key.Escape) CancelRequest(); };
        Closing += (_, _) =>
        {
            if (!_decided)
            {
                _decided = true;
                CancelRequestCore();
                Request.PhaseChanged -= OnRequestPhaseChanged;
                _timer.Stop();
            }
        };
        _timer = new DispatcherTimer(TimeSpan.FromMilliseconds(250), DispatcherPriority.Normal, (_, _) => Tick());
        _timer.Start();
        Tick();
        Opened += (_, _) => Activate();
    }

    void BuildContent()
    {
        _body.Children.Clear();
        var header = Ui.Row(new Image { Source = Icons.Logo, Width = 40, Height = 40 }, Ui.Text(Request.Title, 16, bold: true));
        _body.Children.Add(header);

        if (Request.IsCredentialSelection)
        {
            _body.Children.Add(Ui.Text("More than one passkey matches this website. Choose the account you want to use."));
            for (var i = 0; i < Request.CredentialChoices.Count; i++)
            {
                var choice = Request.CredentialChoices[i];
                var lines = new StackPanel { Spacing = 3 };
                lines.Children.Add(Ui.Text(choice.Title, 14, bold: true));
                if (choice.UserName != "") lines.Children.Add(Ui.Text("Account: " + choice.UserName, color: Ui.Muted));
                if (choice.DisplayName != "" && choice.DisplayName != choice.UserName)
                    lines.Children.Add(Ui.Text("Name: " + choice.DisplayName, color: Ui.Muted));
                var choose = new Button
                {
                    Content = lines,
                    HorizontalContentAlignment = HorizontalAlignment.Left,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    Padding = new Thickness(12),
                };
                var index = i;
                choose.Click += (_, _) => Choose(index);
                _body.Children.Add(choose);
            }
            _body.Children.Add(_countdown);
            var cancel = Ui.Button("Cancel", (_, _) => CancelRequest());
            var buttons = Ui.Row(cancel);
            buttons.HorizontalAlignment = HorizontalAlignment.Right;
            _body.Children.Add(buttons);
        }
        else
        {
            if (Request.Detail != "") _body.Children.Add(Ui.Text(Request.Detail));
            if (Request.Site == "" && Request.Action is Ctap.ClientAction.U2FRegister or Ctap.ClientAction.U2FAuthenticate)
                _body.Children.Add(Ui.Text("Legacy U2F requests do not say which website is asking.", color: Ui.Muted));
            _body.Children.Add(_countdown);
            var approve = Ui.Button("Approve", (_, _) => Decide(true), accent: true);
            approve.IsDefault = true;
            var deny = Ui.Button("Deny", (_, _) => Decide(false));
            var buttons = Ui.Row(approve, deny);
            buttons.HorizontalAlignment = HorizontalAlignment.Right;
            _body.Children.Add(buttons);
        }
    }

    void OnRequestPhaseChanged()
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_decided) return;
            Title = Request.IsCredentialSelection ? "Virtual Passkey FIDO - choose a passkey" : "Virtual Passkey FIDO - approve?";
            BuildContent();
            Tick();
        });
    }

    void Choose(int index)
    {
        if (_decided) return;
        Request.SelectCredential(index);
    }

    void CancelRequest()
    {
        if (_decided) return;
        _decided = true;
        CancelRequestCore();
        CloseQuietly();
    }

    void CancelRequestCore() => Request.Deny();

    void Tick()
    {
        if (Request.Deadline is { } deadline)
        {
            var left = Math.Max(0, (int)Math.Ceiling((deadline - DateTime.Now).TotalSeconds));
            _countdown.Text = $"Denied automatically in {left} s.";
        }
    }

    void Decide(bool approved)
    {
        if (_decided) return;
        _decided = true;
        if (approved) Request.Approve(); else Request.Deny();
        CloseQuietly();
    }

    public void CloseQuietly()
    {
        _decided = true;
        Request.PhaseChanged -= OnRequestPhaseChanged;
        _timer.Stop();
        Close();
    }
}
