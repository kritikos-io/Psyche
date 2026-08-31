namespace Kritikos.Psyche.Tests;

using System.Security.Claims;
using System.Text.Encodings.Web;

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Stands in for the cookie handler so a principal can be presented without driving a real OpenID Connect
/// flow. The principal is described entirely by request headers, keeping every test hermetic and leaving no
/// state shared between the instances TUnit creates per test.
/// </summary>
/// <param name="options">Monitor supplying the scheme options.</param>
/// <param name="logger">Factory the base handler logs through.</param>
/// <param name="encoder">Encoder the base handler builds redirect URLs with.</param>
public sealed class TestAuthenticationHandler(
  IOptionsMonitor<AuthenticationSchemeOptions> options,
  ILoggerFactory logger,
  UrlEncoder encoder)
  : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder), IAuthenticationSignOutHandler
{
  /// <summary>Presence of this header makes the request authenticated.</summary>
  public const string AuthenticatedHeader = "X-Test-Authenticated";

  /// <summary>Value projected onto the configured name claim.</summary>
  public const string NameHeader = "X-Test-Name";

  /// <summary>Value projected onto the configured e-mail claim.</summary>
  public const string EmailHeader = "X-Test-Email";

  /// <summary>Comma-separated groups, each projected onto its own groups claim.</summary>
  public const string GroupsHeader = "X-Test-Groups";

  /// <summary>A JSON array projected onto a single groups claim, as a generic authority emits it.</summary>
  public const string GroupsJsonHeader = "X-Test-Groups-Json";

  /// <summary>Subject identifier of the presented principal.</summary>
  public const string SubjectHeader = "X-Test-Subject";

  private const string GroupsClaim = "groups";
  private const string NameClaim = "preferred_username";
  private const string EmailClaim = "email";
  private const string SubjectClaim = "sub";

  /// <inheritdoc />
  public Task SignOutAsync(AuthenticationProperties? properties) => Task.CompletedTask;

  /// <inheritdoc />
  protected override Task<AuthenticateResult> HandleAuthenticateAsync()
  {
    if (!Request.Headers.ContainsKey(AuthenticatedHeader))
    {
      return Task.FromResult(AuthenticateResult.NoResult());
    }

    var identity = new ClaimsIdentity(Scheme.Name, NameClaim, ClaimTypes.Role);

    AddClaim(identity, SubjectClaim, Read(SubjectHeader));
    AddClaim(identity, NameClaim, Read(NameHeader));
    AddClaim(identity, EmailClaim, Read(EmailHeader));
    AddClaim(identity, GroupsClaim, Read(GroupsJsonHeader));

    foreach (var group in (Read(GroupsHeader) ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries))
    {
      AddClaim(identity, GroupsClaim, group);
    }

    var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name);

    return Task.FromResult(AuthenticateResult.Success(ticket));
  }

  private static void AddClaim(ClaimsIdentity identity, string type, string? value)
  {
    if (!string.IsNullOrEmpty(value))
    {
      identity.AddClaim(new Claim(type, value));
    }
  }

  private string? Read(string header)
    => Request.Headers.TryGetValue(header, out var value) ? value.ToString() : null;
}
