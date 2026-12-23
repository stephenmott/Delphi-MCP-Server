unit MCPServer.OAuthPolicy;

// Two guards for the built-in authorization server (stephenmott fork, used by
// MCPServer.OAuthServer).
//
// TMCPRedirectPolicy decides where an authorization code may be sent. Client
// registration is open to anyone, so without this a stranger could mail the
// owner a link to their own, genuine login page carrying a redirect_uri of the
// stranger's choosing, and receive the code once the password was typed.
//
// TMCPLoginThrottle limits password guessing on the login form.

interface

uses
  System.SysUtils,
  System.SyncObjs,
  System.Generics.Collections;

type
  TMCPRedirectPolicy = record
  public const
    /// <summary>Claude on the web, desktop, mobile and Cowork.</summary>
    CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
    /// <summary>Stands for any http://localhost or http://127.0.0.1 address, on any port. Claude Code and
    /// other native clients listen there (RFC 8252). It only ever reaches the user's own machine.</summary>
    LOOPBACK = 'loopback';
    DEFAULT_ALLOWED = CLAUDE_CALLBACK + ',' + LOOPBACK;
  private
    class function IsLoopback(const Uri: string): Boolean; static;
  public
    /// <summary>True when Uri equals an entry exactly, or is a loopback address and 'loopback' is listed.</summary>
    class function IsAllowed(const Uri: string; const Allowed: TArray<string>): Boolean; static;
  end;

  TMCPLoginThrottle = class
  private type
    TClient = record
      Failures: Integer;
      LastFailure: TDateTime;
      LockedUntil: TDateTime;
    end;
  private
    FLock: TCriticalSection;
    FClients: TDictionary<string, TClient>;
    FRecentFailures: TList<TDateTime>;
    procedure Prune(const ANow: TDateTime);
  public const
    /// <summary>Wrong passwords from one address before it is locked out.</summary>
    FREE_ATTEMPTS = 5;
    FIRST_LOCK_SECONDS = 60;
    MAX_LOCK_SECONDS = 3600;
    /// <summary>Wrong passwords from all addresses together, within the window, before everybody waits.</summary>
    GLOBAL_LIMIT = 60;
    GLOBAL_WINDOW_SECONDS = 600;
    FORGET_SECONDS = 24 * 3600;
  public
    constructor Create;
    destructor Destroy; override;
    /// <summary>Seconds the client must still wait; 0 when it may try a password now.</summary>
    function SecondsToWait(const Client: string; const ANow: TDateTime): Integer;
    procedure Failed(const Client: string; const ANow: TDateTime);
    procedure Succeeded(const Client: string);
  end;

/// <summary>Compares two secrets without the time taken showing how much of them matched.</summary>
function SecretsMatch(const A, B: string): Boolean;

implementation

uses
  System.DateUtils,
  System.Hash,
  System.Math;

function SecretsMatch(const A, B: string): Boolean;
begin
  const HashA = THashSHA2.GetHashBytes(A);
  const HashB = THashSHA2.GetHashBytes(B);
  var Difference := 0;
  for var I := Low(HashA) to High(HashA) do
    Difference := Difference or (HashA[I] xor HashB[I]);
  Result := Difference = 0;
end;

{ TMCPRedirectPolicy }

class function TMCPRedirectPolicy.IsLoopback(const Uri: string): Boolean;
begin
  Result := False;
  for var Prefix in TArray<string>.Create('http://localhost', 'http://127.0.0.1') do
  begin
    if not Uri.StartsWith(Prefix, True) then
      Continue;
    var Rest := Uri.Substring(Prefix.Length);
    if Rest.StartsWith(':') then
    begin
      Rest := Rest.Substring(1);
      var Digits := 0;
      while (Digits < Rest.Length) and CharInSet(Rest.Chars[Digits], ['0'..'9']) do
        Inc(Digits);
      if (Digits = 0) or (Digits > 5) then
        Exit;
      Rest := Rest.Substring(Digits);
    end;
    // Whatever follows the host and port must start the path: this is what refuses
    // http://localhost.evil.example/ and http://localhost:1@evil.example/
    Exit((Rest = '') or Rest.StartsWith('/'));
  end;
end;

class function TMCPRedirectPolicy.IsAllowed(const Uri: string; const Allowed: TArray<string>): Boolean;
begin
  Result := False;
  for var Ch in Uri do
    if (Ch <= ' ') or (Ch = '\') then
      Exit;
  for var Entry in Allowed do
  begin
    if SameText(Entry, LOOPBACK) then
      Result := IsLoopback(Uri)
    else
      Result := Uri = Entry;
    if Result then
      Exit;
  end;
end;

{ TMCPLoginThrottle }

constructor TMCPLoginThrottle.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FClients := TDictionary<string, TClient>.Create;
  FRecentFailures := TList<TDateTime>.Create;
end;

destructor TMCPLoginThrottle.Destroy;
begin
  FRecentFailures.Free;
  FClients.Free;
  FLock.Free;
  inherited;
end;

procedure TMCPLoginThrottle.Prune(const ANow: TDateTime);
begin
  while (FRecentFailures.Count > 0) and (SecondSpan(ANow, FRecentFailures[0]) >= GLOBAL_WINDOW_SECONDS) do
    FRecentFailures.Delete(0);
  for var Pair in FClients.ToArray do
    if (ANow >= Pair.Value.LockedUntil) and (SecondSpan(ANow, Pair.Value.LastFailure) >= FORGET_SECONDS) then
      FClients.Remove(Pair.Key);
end;

function TMCPLoginThrottle.SecondsToWait(const Client: string; const ANow: TDateTime): Integer;
var
  Entry: TClient;
begin
  Result := 0;
  FLock.Enter;
  try
    Prune(ANow);
    if FClients.TryGetValue(Client, Entry) and (ANow < Entry.LockedUntil) then
      Result := (MilliSecondsBetween(ANow, Entry.LockedUntil) + 999) div 1000;
    if FRecentFailures.Count >= GLOBAL_LIMIT then
      Result := Max(Result, GLOBAL_WINDOW_SECONDS - SecondsBetween(ANow, FRecentFailures[0]));
  finally
    FLock.Leave;
  end;
end;

procedure TMCPLoginThrottle.Failed(const Client: string; const ANow: TDateTime);
var
  Entry: TClient;
begin
  FLock.Enter;
  try
    Prune(ANow);
    if not FClients.TryGetValue(Client, Entry) then
      Entry := Default(TClient);
    Inc(Entry.Failures);
    Entry.LastFailure := ANow;
    if Entry.Failures >= FREE_ATTEMPTS then
    begin
      // 1 minute, then double for every further wrong password, up to an hour
      const Doublings = Min(Entry.Failures - FREE_ATTEMPTS, 6);
      Entry.LockedUntil := IncSecond(ANow, Min(FIRST_LOCK_SECONDS shl Doublings, MAX_LOCK_SECONDS));
    end;
    FClients.AddOrSetValue(Client, Entry);
    FRecentFailures.Add(ANow);
  finally
    FLock.Leave;
  end;
end;

procedure TMCPLoginThrottle.Succeeded(const Client: string);
begin
  FLock.Enter;
  try
    FClients.Remove(Client);
  finally
    FLock.Leave;
  end;
end;

end.
