namespace Kritikos.Psyche.Core.Forwarding;

/// <summary>
/// The HTTP header names exchanged with Traefik on the forward-authentication path.
/// </summary>
/// <remarks>
/// <c>X-Forwarded-Port</c> is deliberately absent: it is emitted only by newer Traefik versions and only when
/// <c>trustForwardHeader</c> is set, so the absolute URL is reconstructed from proto, host and URI instead.
/// </remarks>
public static class PsycheHeaderNames
{
  /// <summary>The header carrying the HTTP method of the original client request.</summary>
  public const string XForwardedMethod = "X-Forwarded-Method";

  /// <summary>The header carrying the scheme of the original client request.</summary>
  public const string XForwardedProto = "X-Forwarded-Proto";

  /// <summary>The header carrying the host, and optional port, of the original client request.</summary>
  public const string XForwardedHost = "X-Forwarded-Host";

  /// <summary>The header carrying the path and query of the original client request.</summary>
  public const string XForwardedUri = "X-Forwarded-Uri";

  /// <summary>The header carrying the chain of client addresses the request travelled through.</summary>
  public const string XForwardedFor = "X-Forwarded-For";

  /// <summary>The response header propagating the authenticated user name to the protected service.</summary>
  public const string XForwardedUser = "X-Forwarded-User";

  /// <summary>The response header propagating the authenticated e-mail address to the protected service.</summary>
  public const string XForwardedEmail = "X-Forwarded-Email";

  /// <summary>The response header propagating the authenticated group memberships to the protected service.</summary>
  public const string XForwardedGroups = "X-Forwarded-Groups";
}
