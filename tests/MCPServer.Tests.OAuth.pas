unit MCPServer.Tests.OAuth;

interface

uses
  DUnitX.TestFramework,
  MCPServer.Settings,
  MCPServer.IdHTTPServer,
  MCPServer.Tests.Harness;

type
  [TestFixture]
  TOAuthPolicyTests = class
  public
    [Test]
    [TestCase('Claude', 'https://claude.ai/api/mcp/auth_callback,True')]
    [TestCase('Claude Code', 'http://localhost:3118/callback,True')]
    [TestCase('Loopback address', 'http://127.0.0.1:5000/callback,True')]
    [TestCase('No port', 'http://localhost/callback,True')]
    [TestCase('Stranger', 'https://evil.example/cb,False')]
    [TestCase('Longer Claude path', 'https://claude.ai/api/mcp/auth_callback/../x,False')]
    [TestCase('Claude look-alike', 'https://claude.ai.evil.example/api/mcp/auth_callback,False')]
    [TestCase('Localhost look-alike', 'http://localhost.evil.example/cb,False')]
    [TestCase('Localhost as user name', 'http://localhost:1@evil.example/cb,False')]
    [TestCase('Localhost as user name, no port', 'http://localhost@evil.example/cb,False')]
    [TestCase('Backslash', 'http://localhost\@evil.example/cb,False')]
    [TestCase('Script', 'javascript:alert(1),False')]
    [TestCase('Empty', ',False')]
    procedure Redirect(const Uri: string; const Expected: Boolean);

    [Test]
    procedure Throttle_LocksAfterFive_DoublesAndExpires;

    [Test]
    procedure Throttle_SuccessClears_OtherAddressesUnaffected;

    [Test]
    procedure Throttle_ManyAddressesTogether_HitTheGlobalLimit;
  end;

  [TestFixture]
  TOAuthLoginTests = class
  private
    FHarness: TMCPTestHarness;
    FSettings: TMCPSettings;
    FServer: TMCPIdHTTPServer;
    function Login(const Password, RedirectUri, ForwardedFor: string; out Location: string): Integer;
    function OpenForm(const RedirectUri: string): Integer;
  public
    [Setup]
    procedure Setup;
    [TearDown]
    procedure TearDown;

    [Test]
    procedure RightPassword_SendsTheCodeToClaude;

    [Test]
    procedure StrangersRedirect_IsRefusedOnTheFormAndOnThePost;

    [Test]
    procedure SixthGuess_IsRefused_EvenWithTheRightPassword;

    [Test]
    procedure EmptyConfiguredPassword_NeverMatches;

    [Test]
    procedure LoginTitle_IsAllThePageSaysAboutTheServer;
  end;

implementation

uses
  System.SysUtils,
  System.Classes,
  System.DateUtils,
  System.NetEncoding,
  IdHTTP,
  MCPServer.OAuthPolicy;

const
  CLAUDE = TMCPRedirectPolicy.CLAUDE_CALLBACK;

{ TOAuthPolicyTests }

procedure TOAuthPolicyTests.Redirect(const Uri: string; const Expected: Boolean);
begin
  Assert.AreEqual(Expected, TMCPRedirectPolicy.IsAllowed(Uri, TMCPRedirectPolicy.DEFAULT_ALLOWED.Split([','])));
end;

procedure TOAuthPolicyTests.Throttle_LocksAfterFive_DoublesAndExpires;
begin
  const Start = EncodeDateTime(2026, 1, 1, 12, 0, 0, 0);
  const Throttle = TMCPLoginThrottle.Create;
  try
    for var I := 1 to 4 do
      Throttle.Failed('a', Start);
    Assert.AreEqual(0, Throttle.SecondsToWait('a', Start));
    Throttle.Failed('a', Start);
    Assert.AreEqual(60, Throttle.SecondsToWait('a', Start), 0);
    Assert.AreEqual(0, Throttle.SecondsToWait('a', IncSecond(Start, 61)));
    Throttle.Failed('a', IncSecond(Start, 61));
    Assert.IsTrue(Throttle.SecondsToWait('a', IncSecond(Start, 62)) > 100);
    for var I := 1 to 20 do
      Throttle.Failed('a', IncSecond(Start, 61));
    Assert.IsTrue(Throttle.SecondsToWait('a', IncSecond(Start, 61)) <= 3600);
  finally
    Throttle.Free;
  end;
end;

procedure TOAuthPolicyTests.Throttle_SuccessClears_OtherAddressesUnaffected;
begin
  const Throttle = TMCPLoginThrottle.Create;
  try
    for var I := 1 to 5 do
      Throttle.Failed('a', Now);
    Assert.IsTrue(Throttle.SecondsToWait('a', Now) > 0);
    Assert.AreEqual(0, Throttle.SecondsToWait('b', Now));
    Throttle.Succeeded('a');
    Assert.AreEqual(0, Throttle.SecondsToWait('a', Now));
  finally
    Throttle.Free;
  end;
end;

procedure TOAuthPolicyTests.Throttle_ManyAddressesTogether_HitTheGlobalLimit;
begin
  const Start = EncodeDateTime(2026, 1, 1, 12, 0, 0, 0);
  const Throttle = TMCPLoginThrottle.Create;
  try
    for var I := 1 to 60 do
      Throttle.Failed('host' + IntToStr(I), Start);
    Assert.IsTrue(Throttle.SecondsToWait('new', Start) > 0);
    Assert.AreEqual(0, Throttle.SecondsToWait('new', IncSecond(Start, 601)));
  finally
    Throttle.Free;
  end;
end;

{ TOAuthLoginTests }

procedure TOAuthLoginTests.Setup;
begin
  FHarness := TMCPTestHarness.Create;
  FSettings := FHarness.Settings;
  FSettings.Port := 0;
  FSettings.OAuthEnabled := True;
  FSettings.OAuthPassword := 'right';
  FSettings.OAuthTokenSecret := StringOfChar('s', 40);
  FServer := TMCPIdHTTPServer.Create(nil);
  FServer.Settings := FSettings;
  FServer.ManagerRegistry := FHarness.ManagerRegistry;
  FServer.CoreManager := FHarness.CoreManager;
  FServer.Start;
end;

procedure TOAuthLoginTests.TearDown;
begin
  FServer.Free;
  FHarness.Free;
end;

function TOAuthLoginTests.Login(const Password, RedirectUri, ForwardedFor: string; out Location: string): Integer;
begin
  const Http = TIdHTTP.Create(nil);
  const Form = TStringList.Create;
  try
    Http.HandleRedirects := False;
    Http.HTTPOptions := Http.HTTPOptions + [hoNoProtocolErrorException, hoWantProtocolErrorContent];
    if ForwardedFor <> '' then
      Http.Request.CustomHeaders.Values['X-Forwarded-For'] := ForwardedFor;
    Form.Values['client_id'] := 'c';
    Form.Values['redirect_uri'] := RedirectUri;
    Form.Values['code_challenge'] := 'x';
    Form.Values['password'] := Password;
    Http.Post(Format('http://127.0.0.1:%d/authorize', [FServer.Port]), Form);
    Location := Http.Response.Location;
    Result := Http.ResponseCode;
  finally
    Form.Free;
    Http.Free;
  end;
end;

function TOAuthLoginTests.OpenForm(const RedirectUri: string): Integer;
begin
  const Http = TIdHTTP.Create(nil);
  try
    Http.HTTPOptions := Http.HTTPOptions + [hoNoProtocolErrorException, hoWantProtocolErrorContent];
    Http.Get(Format('http://127.0.0.1:%d/authorize?client_id=c&code_challenge=x&redirect_uri=%s',
      [FServer.Port, TNetEncoding.URL.Encode(RedirectUri)]));
    Result := Http.ResponseCode;
  finally
    Http.Free;
  end;
end;

procedure TOAuthLoginTests.RightPassword_SendsTheCodeToClaude;
var
  Location: string;
begin
  Assert.AreEqual(200, OpenForm(CLAUDE));
  Assert.AreEqual(302, Login('right', CLAUDE, '', Location));
  Assert.IsTrue(Location.StartsWith(CLAUDE + '?code='), Location);
end;

procedure TOAuthLoginTests.StrangersRedirect_IsRefusedOnTheFormAndOnThePost;
var
  Location: string;
begin
  Assert.AreEqual(400, OpenForm('https://evil.example/cb'));
  Assert.AreEqual(400, Login('right', 'https://evil.example/cb', '', Location));
  Assert.AreEqual('', Location);
end;

procedure TOAuthLoginTests.SixthGuess_IsRefused_EvenWithTheRightPassword;
var
  Location: string;
begin
  for var I := 1 to 5 do
    Assert.AreEqual(200, Login('wrong', CLAUDE, '1.1.1.1, 203.0.113.9', Location));
  Assert.AreEqual(429, Login('right', CLAUDE, '2.2.2.2, 203.0.113.9', Location));
  Assert.AreEqual(302, Login('right', CLAUDE, '203.0.113.10', Location));
end;

procedure TOAuthLoginTests.EmptyConfiguredPassword_NeverMatches;
var
  Location: string;
begin
  FSettings.OAuthPassword := '';
  Assert.AreEqual(200, Login('', CLAUDE, '', Location));
  Assert.AreEqual('', Location);
end;

procedure TOAuthLoginTests.LoginTitle_IsAllThePageSaysAboutTheServer;
begin
  FSettings.OAuthLoginTitle := 'A<B';
  const Http = TIdHTTP.Create(nil);
  try
    const Page = Http.Get(Format('http://127.0.0.1:%d/authorize?client_id=c&code_challenge=x&redirect_uri=%s',
      [FServer.Port, TNetEncoding.URL.Encode(CLAUDE)]));
    Assert.IsTrue(Page.Contains('<h2>A&lt;B Authorization</h2>'), Page);
    Assert.IsTrue(Page.Contains('name="redirect_uri" value="' + CLAUDE + '"'), Page);
    Assert.IsFalse(Page.Contains('Nexus'), Page);
    Assert.IsFalse(Page.Contains('MCP'), Page);
  finally
    Http.Free;
  end;
end;

initialization
  TDUnitX.RegisterTestFixture(TOAuthPolicyTests);
  TDUnitX.RegisterTestFixture(TOAuthLoginTests);

end.
