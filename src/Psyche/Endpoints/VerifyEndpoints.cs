namespace Kritikos.Psyche.Endpoints;

using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Claims;

using Kritikos.Psyche.Core.Authorization;
using Kritikos.Psyche.Core.Configuration;
using Kritikos.Psyche.Core.Diagnostics;
using Kritikos.Psyche.Core.Forwarding;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

/// <summary>
/// The endpoint Traefik's <c>forwardAuth</c> middleware probes before it admits a request to a protected service.
/// </summary>
/// <remarks>
/// Traefik admits the original request on <em>any</em> 2xx, so no path here may return a success status without an
/// affirmative authorization result. Every other outcome is a redirect, a 401 or a 403.
/// </remarks>
internal static class VerifyEndpoints
{
  private const string GroupQueryParameter = "group";

  // No framework constant exists for the fetch-metadata request headers.
  private const string SecFetchModeHeader = "Sec-Fetch-Mode";
  private const string SecFetchModeNavigate = "navigate";

  private const string HtmlMediaType = "text/html";
  private const string ChallengePath = "/api/v1/session/challenge";
  private const string ReturnUrlQueryPrefix = "?rd=";
  private const string GroupSeparator = ",";
  private const string UnauthorizedTitle = "Unauthorized";
  private const string ForbiddenTitle = "Forbidden";

  /// <summary>
  /// Maps <c>GET /api/v1/verify</c>, the forward-authentication decision endpoint.
  /// </summary>
  /// <param name="endpoints">The route builder to map onto.</param>
  /// <returns>The route builder, so calls can be chained.</returns>
  public static IEndpointRouteBuilder MapVerifyEndpoints(this IEndpointRouteBuilder endpoints)
  {
    ArgumentNullException.ThrowIfNull(endpoints);

    var api = endpoints.MapGroup("/api/v1").WithTags("Verification");

    // Traefik issues GET with a nil body and forwardBody stays false, so the endpoint takes no body.
    api.MapGet("/verify", VerifyAsync)
      .AllowAnonymous()
      .WithName("VerifyRequest")
      .Produces(StatusCodes.Status204NoContent)
      .Produces(StatusCodes.Status302Found)
      .ProducesProblem(StatusCodes.Status401Unauthorized)
      .ProducesProblem(StatusCodes.Status403Forbidden);

    return endpoints;
  }

  /// <summary>
  /// Decides whether the proxy may admit the request described by the <c>X-Forwarded-*</c> headers.
  /// </summary>
  /// <remarks>
  /// Answers <c>204</c> with the identity headers attached when the caller holds the group named by the <c>group</c>
  /// query parameter, <c>302</c> to the challenge endpoint when an interactive caller has no session, and <c>401</c>
  /// or <c>403</c> otherwise. No other outcome returns a 2xx.
  /// </remarks>
  /// <param name="context">The request being verified.</param>
  /// <param name="parser">Reconstructs the original request from the forwarded headers.</param>
  /// <param name="authorization">Evaluates the group requirement against the caller.</param>
  /// <param name="psycheOptions">The verification settings.</param>
  /// <param name="loggerFactory">Supplies the logger for this endpoint.</param>
  /// <param name="cancellationToken">Abandons the decision when the proxy disconnects.</param>
  /// <returns>The authorization decision, as a status the proxy understands.</returns>
  public static async Task<Results<NoContent, RedirectHttpResult, ProblemHttpResult>> VerifyAsync(
    HttpContext context,
    ForwardedRequestParser parser,
    IAuthorizationService authorization,
    IOptions<PsycheOptions> psycheOptions,
    ILoggerFactory loggerFactory,
    CancellationToken cancellationToken)
  {
    var logger = loggerFactory.CreateLogger(typeof(VerifyEndpoints));
    var options = psycheOptions.Value;

    using var activity = PsycheTelemetry.ActivitySource.StartActivity(PsycheTelemetry.AuthorizeActivityName);

    // An absent, repeated or malformed group is a hard deny; it never degrades to "authenticated is enough".
    var requested = context.Request.Query[GroupQueryParameter];

    if (requested.Count != 1 || !GroupName.TryParse(requested[0], out var group))
    {
      logger.InvalidGroupParameter();
      return Deny(activity, PsycheTelemetry.Reason.InvalidGroupParameter);
    }

    var parsed = parser.Parse(context);

    if (parsed.Request is not { } forwarded)
    {
      return RejectForwardedRequest(logger, context, activity, parsed.Error);
    }

    cancellationToken.ThrowIfCancellationRequested();

    // Traefik forwards both Authorization and Cookie, so the caller class is decided locally.
    var scheme = HasBearerCredential(context.Request)
      ? JwtBearerDefaults.AuthenticationScheme
      : CookieAuthenticationDefaults.AuthenticationScheme;

    var authenticated = await context.AuthenticateAsync(scheme);

    if (authenticated.Principal is not { Identity.IsAuthenticated: true } principal)
    {
      return ChallengeCaller(logger, context, activity, options, forwarded);
    }

    cancellationToken.ThrowIfCancellationRequested();

    // The imperative overload: the required group arrives per request, so no named policy can express it.
    var authorized = await authorization.AuthorizeAsync(principal, forwarded, [new GroupRequirement(group)]);

    if (!authorized.Succeeded)
    {
      logger.AuthorizationDenied(group, FindSubject(principal));
      return Deny(activity, PsycheTelemetry.Reason.GroupMissing);
    }

    WriteIdentityHeaders(context.Response, principal, options);
    Record(activity, PsycheTelemetry.Outcome.Allow, PsycheTelemetry.Reason.GroupMatched);

    return TypedResults.NoContent();
  }

  private static ProblemHttpResult RejectForwardedRequest(
    ILogger logger,
    HttpContext context,
    Activity? activity,
    ForwardedRequestError error)
  {
    if (error == ForwardedRequestError.UntrustedPeer)
    {
      logger.UntrustedPeerRejected(context.Connection.RemoteIpAddress?.ToString() ?? string.Empty);
      return Deny(activity, PsycheTelemetry.Reason.UntrustedPeer);
    }

    logger.ForwardedRequestRejected(error, context.Request.Headers[PsycheHeaderNames.XForwardedHost].ToString());
    return Deny(activity, PsycheTelemetry.Reason.MalformedForwardedRequest);
  }

  private static Results<NoContent, RedirectHttpResult, ProblemHttpResult> ChallengeCaller(
    ILogger logger,
    HttpContext context,
    Activity? activity,
    PsycheOptions options,
    ForwardedRequest forwarded)
  {
    Record(activity, PsycheTelemetry.Outcome.Challenge, PsycheTelemetry.Reason.Unauthenticated);

    if (IsInteractive(context.Request))
    {
      // The challenge is never issued here: this request arrives on the protected service's host, where the
      // host-only correlation and nonce cookies would be stored for a host that never serves the callback.
      logger.InteractiveChallengeIssued(forwarded.Host.Host);
      return TypedResults.Redirect(BuildChallengeUrl(options, forwarded));
    }

    logger.BearerChallengeIssued(forwarded.Host.Host);
    context.Response.Headers.WWWAuthenticate = JwtBearerDefaults.AuthenticationScheme;

    return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: UnauthorizedTitle);
  }

  private static ProblemHttpResult Deny(Activity? activity, PsycheTelemetry.Reason reason)
  {
    Record(activity, PsycheTelemetry.Outcome.Deny, reason);

    // The required group is deliberately absent: Traefik returns this body verbatim to the client.
    return TypedResults.Problem(statusCode: StatusCodes.Status403Forbidden, title: ForbiddenTitle);
  }

  private static void Record(Activity? activity, PsycheTelemetry.Outcome outcome, PsycheTelemetry.Reason reason)
  {
    activity?.SetTag(PsycheTelemetry.OutcomeTagName, outcome);
    activity?.SetTag(PsycheTelemetry.ReasonTagName, reason);
    PsycheTelemetry.RecordDecision(outcome, reason);
  }

  private static void WriteIdentityHeaders(HttpResponse response, ClaimsPrincipal principal, PsycheOptions options)
  {
    // All three are emitted on every allow, empty when the claim is absent, so an upstream cannot be tricked
    // into reading a header left over from an earlier hop.
    response.Headers[PsycheHeaderNames.XForwardedUser] = principal.FindFirstValue(options.NameClaim) ?? string.Empty;
    response.Headers[PsycheHeaderNames.XForwardedEmail] = principal.FindFirstValue(options.EmailClaim) ?? string.Empty;
    response.Headers[PsycheHeaderNames.XForwardedGroups] = string.Join(
      GroupSeparator,
      GroupClaims.Enumerate(principal, options.GroupsClaim));
  }

  private static string BuildChallengeUrl(PsycheOptions options, ForwardedRequest forwarded)
  {
    var challenge = new Uri(options.PublicOrigin, ChallengePath);

    return challenge.AbsoluteUri + ReturnUrlQueryPrefix + Uri.EscapeDataString(forwarded.ToAbsoluteUri().AbsoluteUri);
  }

  private static string? FindSubject(ClaimsPrincipal principal)
    => principal.FindFirstValue(JwtRegisteredClaimNames.Sub)
      ?? principal.FindFirstValue(ClaimTypes.NameIdentifier);

  private static bool HasBearerCredential(HttpRequest request)
  {
    foreach (var value in request.Headers.Authorization)
    {
      if (AuthenticationHeaderValue.TryParse(value, out var header)
        && string.Equals(header.Scheme, JwtBearerDefaults.AuthenticationScheme, StringComparison.OrdinalIgnoreCase))
      {
        return true;
      }
    }

    return false;
  }

  private static bool IsInteractive(HttpRequest request)
  {
    if (request.Headers.Authorization.Count > 0)
    {
      return false;
    }

    // Fetch metadata is the precise signal: it separates a top-level navigation, which survives a redirect,
    // from a sub-resource fetch, which does not. Accept only covers clients that omit it.
    if (request.Headers.TryGetValue(SecFetchModeHeader, out var fetchMode))
    {
      return string.Equals(fetchMode.ToString(), SecFetchModeNavigate, StringComparison.OrdinalIgnoreCase);
    }

    foreach (var accept in request.Headers.Accept)
    {
      if (accept?.Contains(HtmlMediaType, StringComparison.OrdinalIgnoreCase) == true)
      {
        return true;
      }
    }

    return false;
  }
}
