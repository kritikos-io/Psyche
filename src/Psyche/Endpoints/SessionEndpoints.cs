namespace Kritikos.Psyche.Endpoints;

using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;

using Kritikos.Psyche.Core.Configuration;
using Kritikos.Psyche.Core.Diagnostics;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

/// <summary>
/// The interactive session endpoints, served on the host of <see cref="PsycheOptions.PublicOrigin"/>.
/// </summary>
/// <remarks>
/// The OpenID Connect callback at <c>/signin-oidc</c> is handled by the authentication handler's middleware and is
/// deliberately not mapped here. Traefik must not attach its <c>forwardAuth</c> middleware to the router that
/// exposes these routes: the challenge endpoint would then require the session it exists to establish.
/// </remarks>
public static class SessionEndpoints
{
  private const string ReturnUrlQueryParameter = "rd";
  private const string ForbiddenTitle = "Forbidden";

  /// <summary>
  /// Maps the sign-in, sign-out and session-inspection endpoints under <c>/api/v1/session</c>.
  /// </summary>
  /// <param name="endpoints">The route builder to map onto.</param>
  /// <returns>The route builder, so calls can be chained.</returns>
  public static IEndpointRouteBuilder MapSessionEndpoints(this IEndpointRouteBuilder endpoints)
  {
    ArgumentNullException.ThrowIfNull(endpoints);

    var api = endpoints.MapGroup("/api/v1").WithTags("Session");

    api.MapGet("/session/challenge", StartSession)
      .AllowAnonymous()
      .WithName("StartSession")
      .Produces(StatusCodes.Status302Found)
      .ProducesProblem(StatusCodes.Status403Forbidden);

    api.MapPost("/session/signout", EndSession)
      .AllowAnonymous()
      .WithName("EndSession")
      .Produces(StatusCodes.Status302Found);

    // The schemes are named explicitly so an anonymous caller is answered with 401 rather than challenged
    // against the default scheme, which would redirect this JSON probe to the authority.
    api.MapGet("/session", GetSession)
      .RequireAuthorization(policy => policy
        .AddAuthenticationSchemes(
          CookieAuthenticationDefaults.AuthenticationScheme,
          JwtBearerDefaults.AuthenticationScheme)
        .RequireAuthenticatedUser())
      .WithName("GetSession")
      .Produces<SessionInfo>(StatusCodes.Status200OK)
      .ProducesProblem(StatusCodes.Status401Unauthorized);

    return endpoints;
  }

  private static Results<ChallengeHttpResult, ProblemHttpResult> StartSession(
    HttpContext context,
    IOptions<PsycheOptions> psycheOptions,
    IHostEnvironment environment,
    ILoggerFactory loggerFactory,
    CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();

    var options = psycheOptions.Value;
    var candidate = context.Request.Query[ReturnUrlQueryParameter];
    Uri? returnUrl = null;

    // Re-validated here rather than trusted from the verify hop that composed it.
    if (candidate.Count == 1
      && TryValidateReturnUrl(candidate[0], options, environment.IsDevelopment(), out var validated))
    {
      returnUrl = validated;
    }
    else if (candidate.Count != 0)
    {
      loggerFactory.CreateLogger(typeof(SessionEndpoints)).ReturnUrlRejected();
    }

    returnUrl ??= options.DefaultReturnUrl;

    if (returnUrl is null)
    {
      // A rejected value is never echoed back and never redirected to.
      return TypedResults.Problem(statusCode: StatusCodes.Status403Forbidden, title: ForbiddenTitle);
    }

    // The OpenID Connect scheme is challenged explicitly: .NET 10 suppresses the cookie handler's redirect for
    // endpoints that return TypedResults, which every endpoint here does.
    var properties = new AuthenticationProperties { RedirectUri = returnUrl.AbsoluteUri };

    return TypedResults.Challenge(properties, [OpenIdConnectDefaults.AuthenticationScheme]);
  }

  private static SignOutHttpResult EndSession(CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();

    return TypedResults.SignOut(authenticationSchemes:
      [CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme]);
  }

  private static Ok<SessionInfo> GetSession(
    HttpContext context,
    IOptions<PsycheOptions> psycheOptions,
    CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();

    var options = psycheOptions.Value;
    var principal = context.User;

    var subject = principal.FindFirstValue(JwtRegisteredClaimNames.Sub)
      ?? principal.FindFirstValue(ClaimTypes.NameIdentifier)
      ?? string.Empty;

    return TypedResults.Ok(new SessionInfo(
      subject,
      principal.FindFirstValue(options.EmailClaim),
      [.. principal.FindAll(options.GroupsClaim).Select(claim => claim.Value)]));
  }

  private static bool TryValidateReturnUrl(
    string? candidate,
    PsycheOptions options,
    bool allowInsecureScheme,
    [NotNullWhen(true)] out Uri? returnUrl)
  {
    returnUrl = null;

    if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri))
    {
      return false;
    }

    var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal);
    var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal);

    if (!isHttps && !(isHttp && allowInsecureScheme))
    {
      return false;
    }

    // Uri.Host carries no port, so this is the exact comparison the parser applies to the forwarded host.
    if (!options.AllowedHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
    {
      return false;
    }

    returnUrl = uri;
    return true;
  }
}
