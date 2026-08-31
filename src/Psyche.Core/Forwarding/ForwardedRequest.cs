namespace Kritikos.Psyche.Core.Forwarding;

using System.Net;

using Microsoft.AspNetCore.Http;

/// <summary>
/// The original client request Traefik asked Psyche to authorise, reconstructed from its
/// <c>X-Forwarded-*</c> headers.
/// </summary>
/// <param name="Method">The HTTP method of the original client request.</param>
/// <param name="Scheme">The scheme of the original client request, either <c>http</c> or <c>https</c>.</param>
/// <param name="Host">The host, and optional non-default port, of the original client request.</param>
/// <param name="Path">The canonicalised path of the original client request.</param>
/// <param name="QueryString">The raw query string of the original client request, preserved for round-tripping.</param>
/// <param name="ClientAddress">The address of the end client, carried for diagnostics only.</param>
public sealed record ForwardedRequest(
  string Method,
  string Scheme,
  HostString Host,
  PathString Path,
  QueryString QueryString,
  IPAddress? ClientAddress)
{
  /// <summary>
  /// Composes the absolute URL of the original client request.
  /// </summary>
  /// <returns>The absolute URL formed from the scheme, host, path and query.</returns>
  public Uri ToAbsoluteUri()
    => new(
      $"{Scheme}{Uri.SchemeDelimiter}{Host.ToUriComponent()}{Path.ToUriComponent()}{QueryString.ToUriComponent()}");
}
