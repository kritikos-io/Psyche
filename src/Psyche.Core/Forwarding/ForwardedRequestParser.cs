namespace Kritikos.Psyche.Core.Forwarding;

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

using Kritikos.Psyche.Core.Configuration;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

/// <summary>
/// Parses the <c>X-Forwarded-*</c> headers Traefik attaches to a forward-authentication request, failing closed
/// at every stage.
/// </summary>
/// <remarks>
/// This is the sole consumer of those headers on the verification path. <c>ForwardedHeadersMiddleware</c> must not
/// run there: it would overwrite the connection's remote address with a client-supplied value and move the
/// forwarded values onto <c>X-Original-*</c> headers, defeating both the peer check and every subsequent stage.
/// </remarks>
public sealed class ForwardedRequestParser
{
  // Any of these inside a forwarded host would let the value smuggle a path, a port, or userinfo past
  // the allow-list comparison.
  private static readonly SearchValues<char> HostDelimiters = SearchValues.Create("/\\?#@,");

  private readonly PsycheOptions options;
  private readonly IPNetwork[] trustedNetworks;

  /// <summary>
  /// Initializes a new instance of the <see cref="ForwardedRequestParser"/> class.
  /// </summary>
  /// <param name="options">The Psyche configuration.</param>
  public ForwardedRequestParser(IOptions<PsycheOptions> options)
  {
    ArgumentNullException.ThrowIfNull(options);

    this.options = options.Value;
    trustedNetworks = ParseTrustedNetworks(this.options.TrustedProxies);
  }

  /// <summary>
  /// Parses the original client request described by the <c>X-Forwarded-*</c> headers of
  /// <paramref name="context"/>.
  /// </summary>
  /// <param name="context">The verification request received from the trusted proxy.</param>
  /// <returns>The parsed request, or the reason parsing failed.</returns>
  public ForwardedRequestParseResult Parse(HttpContext context)
  {
    ArgumentNullException.ThrowIfNull(context);

    if (!IsTrustedPeer(context.Connection.RemoteIpAddress))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.UntrustedPeer);
    }

    var headers = context.Request.Headers;

    if (!TryGetSingleHeader(headers, PsycheHeaderNames.XForwardedMethod, out var method))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.MissingMethod);
    }

    if (!IsKnownMethod(method))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.UnknownMethod);
    }

    if (!TryGetSingleHeader(headers, PsycheHeaderNames.XForwardedProto, out var proto))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.MissingProto);
    }

    var scheme = NormaliseScheme(proto);

    if (scheme is null)
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.UnsupportedProto);
    }

    if (!TryGetSingleHeader(headers, PsycheHeaderNames.XForwardedHost, out var forwardedHost))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.MissingHost);
    }

    if (!TryParseHost(scheme, forwardedHost, out var host) || !IsAllowedHost(host.Host))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.DisallowedHost);
    }

    if (!TryGetSingleHeader(headers, PsycheHeaderNames.XForwardedUri, out var forwardedUri))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.MissingUri);
    }

    if (!TryCanonicaliseUri(forwardedUri, out var path, out var query))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.MalformedUri);
    }

    if (!TryGetSingleHeader(headers, PsycheHeaderNames.XForwardedFor, out var forwardedFor))
    {
      return ForwardedRequestParseResult.Failure(ForwardedRequestError.MissingClientAddress);
    }

    return ForwardedRequestParseResult.Success(
      new ForwardedRequest(method, scheme, host, path, query, ParseClientAddress(forwardedFor)));
  }

  private static bool TryGetSingleHeader(
    IHeaderDictionary headers,
    string name,
    [NotNullWhen(true)] out string? value)
  {
    value = null;

    if (!headers.TryGetValue(name, out var values) || values.Count != 1)
    {
      return false;
    }

    var candidate = values[0];

    if (string.IsNullOrWhiteSpace(candidate))
    {
      return false;
    }

    value = candidate;
    return true;
  }

  private static bool IsKnownMethod(string method) => method switch
  {
    "GET" or "HEAD" or "POST" or "PUT" or "DELETE" or "CONNECT" or "OPTIONS" or "TRACE" or "PATCH" => true,
    _ => false,
  };

  private static string? NormaliseScheme(string value)
  {
    if (string.Equals(value, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
    {
      return Uri.UriSchemeHttps;
    }

    return string.Equals(value, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
      ? Uri.UriSchemeHttp
      : null;
  }

  private static bool TryParseHost(string scheme, string value, out HostString host)
  {
    host = default;

    if (value.AsSpan().IndexOfAny(HostDelimiters) >= 0 || ContainsControlCharacter(value))
    {
      return false;
    }

    if (!Uri.TryCreate($"{scheme}{Uri.SchemeDelimiter}{value}/", UriKind.Absolute, out var probe)
      || probe.HostNameType == UriHostNameType.Unknown)
    {
      return false;
    }

    host = HostString.FromUriComponent(probe);
    return true;
  }

  private static bool TryCanonicaliseUri(string value, out PathString path, out QueryString query)
  {
    path = default;
    query = default;

    if (ContainsControlCharacter(value) || value.Contains('#', StringComparison.Ordinal))
    {
      return false;
    }

    var separator = value.IndexOf('?', StringComparison.Ordinal);
    var rawPath = separator < 0 ? value : value[..separator];
    var rawQuery = separator < 0 ? string.Empty : value[separator..];

    if (!TryCanonicalisePath(rawPath, out var canonical))
    {
      return false;
    }

    path = new PathString(canonical);
    query = new QueryString(rawQuery);
    return true;
  }

  private static bool TryCanonicalisePath(string rawPath, [NotNullWhen(true)] out string? canonical)
  {
    canonical = null;

    if (rawPath.Length == 0 || rawPath[0] != '/')
    {
      return false;
    }

    var candidate = Uri.UnescapeDataString(rawPath);

    // A surviving '%' means the input was encoded more than once, which is how path filters get bypassed.
    if (candidate.Contains('%', StringComparison.Ordinal)
      || candidate.Contains('\\', StringComparison.Ordinal)
      || ContainsControlCharacter(candidate))
    {
      return false;
    }

    var segments = candidate.Split('/');

    for (var i = 1; i < segments.Length; i++)
    {
      var segment = segments[i];

      if (segment is "." or "..")
      {
        return false;
      }

      if (segment.Length == 0 && i != segments.Length - 1)
      {
        return false;
      }
    }

    canonical = candidate;
    return true;
  }

  private static bool ContainsControlCharacter(string value)
  {
    foreach (var character in value)
    {
      if (char.IsControl(character))
      {
        return true;
      }
    }

    return false;
  }

  private static IPAddress? ParseClientAddress(string value)
  {
    var separator = value.IndexOf(',', StringComparison.Ordinal);
    var first = (separator < 0 ? value : value[..separator]).Trim();

    if (IPAddress.TryParse(first, out var address))
    {
      return address;
    }

    return IPEndPoint.TryParse(first, out var endpoint) ? endpoint.Address : null;
  }

  private static IPNetwork[] ParseTrustedNetworks(IReadOnlyList<string> entries)
  {
    var networks = new List<IPNetwork>(entries.Count);

    foreach (var entry in entries)
    {
      if (IPNetwork.TryParse(entry, out var network))
      {
        networks.Add(network);
      }
      else if (IPAddress.TryParse(entry, out var address))
      {
        var prefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        networks.Add(new IPNetwork(address, prefix));
      }
    }

    return [.. networks];
  }

  private bool IsAllowedHost(string host)
    => options.AllowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase);

  private bool IsTrustedPeer(IPAddress? address)
  {
    if (address is null)
    {
      return false;
    }

    var mapped = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    foreach (var network in trustedNetworks)
    {
      if (network.Contains(address) || network.Contains(mapped))
      {
        return true;
      }
    }

    return false;
  }
}
