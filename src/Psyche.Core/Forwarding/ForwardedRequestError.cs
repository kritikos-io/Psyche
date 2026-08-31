namespace Kritikos.Psyche.Core.Forwarding;

/// <summary>
/// The reason a Traefik forward-authentication request could not be parsed.
/// </summary>
public enum ForwardedRequestError
{
  /// <summary>The request was parsed successfully.</summary>
  None,

  /// <summary>The <c>X-Forwarded-Method</c> header was absent, empty or repeated.</summary>
  MissingMethod,

  /// <summary>The <c>X-Forwarded-Method</c> header did not carry a known HTTP method.</summary>
  UnknownMethod,

  /// <summary>The <c>X-Forwarded-Proto</c> header was absent, empty or repeated.</summary>
  MissingProto,

  /// <summary>The <c>X-Forwarded-Proto</c> header carried a scheme other than <c>http</c> or <c>https</c>.</summary>
  UnsupportedProto,

  /// <summary>The <c>X-Forwarded-Host</c> header was absent, empty or repeated.</summary>
  MissingHost,

  /// <summary>The forwarded host was syntactically invalid or is not an allowed host.</summary>
  DisallowedHost,

  /// <summary>The <c>X-Forwarded-Uri</c> header was absent, empty or repeated.</summary>
  MissingUri,

  /// <summary>The forwarded URI could not be canonicalised safely.</summary>
  MalformedUri,

  /// <summary>The caller is not a trusted proxy.</summary>
  UntrustedPeer,

  /// <summary>The <c>X-Forwarded-For</c> header was absent, empty or repeated.</summary>
  MissingClientAddress,
}
