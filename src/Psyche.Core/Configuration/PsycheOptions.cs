namespace Kritikos.Psyche.Core.Configuration;

using System.Buffers;
using System.ComponentModel.DataAnnotations;
using System.Net;

using Kritikos.Extensions.Options.Contracts;

/// <summary>
/// Strongly typed configuration for the Psyche forward-authentication service.
/// </summary>
public sealed class PsycheOptions : IOptionsDefinition, IValidatableObject
{
  // A bare host must carry no scheme, port, path, query, fragment, or userinfo.
  private static readonly SearchValues<char> HostDelimiters = SearchValues.Create("/\\:?#@");

  /// <inheritdoc />
  public static string Location => "Psyche";

  /// <summary>
  /// Gets or sets the OpenID Connect authority whose discovery document backs both the bearer and the
  /// interactive authentication flows.
  /// </summary>
  [Required]
  public required Uri Authority { get; set; }

  /// <summary>
  /// Gets or sets the externally reachable origin of Psyche itself, for example <c>https://auth.example.com</c>.
  /// </summary>
  /// <remarks>
  /// This is the sole source of the sign-in initiation URL and of the OpenID Connect redirect URI. It is never
  /// derived from the incoming request, whose host on the verification path is Psyche's internal service address.
  /// </remarks>
  [Required]
  public required Uri PublicOrigin { get; set; }

  /// <summary>
  /// Gets or sets the client identifier presented by the interactive authentication flow.
  /// </summary>
  [Required]
  public required string ClientId { get; set; }

  /// <summary>
  /// Gets or sets the client secret presented by the interactive authentication flow.
  /// </summary>
  [Required]
  public required string ClientSecret { get; set; }

  /// <summary>
  /// Gets or sets the audience expected on bearer tokens, or <see langword="null"/> to disable audience validation.
  /// </summary>
  public string? Audience { get; set; }

  /// <summary>
  /// Gets or sets the scopes requested in addition to <c>openid</c>, <c>profile</c> and <c>email</c>.
  /// </summary>
  public IReadOnlyList<string> Scopes { get; set; } = [];

  /// <summary>
  /// Gets or sets the claim type inspected for group membership.
  /// </summary>
  [Required]
  public string GroupsClaim { get; set; } = "groups";

  /// <summary>
  /// Gets or sets the claim type projected into the <c>X-Forwarded-User</c> response header.
  /// </summary>
  [Required]
  public string NameClaim { get; set; } = "preferred_username";

  /// <summary>
  /// Gets or sets the claim type projected into the <c>X-Forwarded-Email</c> response header.
  /// </summary>
  [Required]
  public string EmailClaim { get; set; } = "email";

  /// <summary>
  /// Gets or sets the bare hostnames Psyche is willing to reconstruct a return URL for.
  /// </summary>
  [MinLength(1)]
  public IReadOnlyList<string> AllowedHosts { get; set; } = [];

  /// <summary>
  /// Gets or sets the landing URL used when a return URL cannot be reconstructed or fails validation after
  /// authentication, or <see langword="null"/> to treat that case as a hard rejection.
  /// </summary>
  public Uri? DefaultReturnUrl { get; set; }

  /// <summary>
  /// Gets or sets the addresses or CIDR ranges permitted to call the verification endpoint.
  /// </summary>
  [MinLength(1)]
  public IReadOnlyList<string> TrustedProxies { get; set; } = [];

  /// <summary>
  /// Gets or sets the name of the session cookie.
  /// </summary>
  [Required]
  public string CookieName { get; set; } = "__Secure-Psyche.Session";

  /// <summary>
  /// Gets or sets the domain the session cookie is scoped to, or <see langword="null"/> for a host-only cookie.
  /// </summary>
  /// <remarks>
  /// A host-only cookie is only viable when Psyche protects nothing beyond its own origin, because the session
  /// cookie is written on the host of <see cref="PublicOrigin"/> yet must be presented on the host of every
  /// protected service. Getting this wrong yields an infinite redirect loop rather than an error, so it is
  /// enforced at startup.
  /// </remarks>
  public string? CookieDomain { get; set; }

  /// <summary>
  /// Gets or sets how long an authenticated session remains valid.
  /// </summary>
  public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(8);

  /// <summary>
  /// Gets or sets the directory holding the persisted data-protection key ring, or <see langword="null"/> to use
  /// the ephemeral default.
  /// </summary>
  public string? DataProtectionKeyPath { get; set; }

  /// <summary>
  /// Gets or sets the clock skew tolerated when validating bearer tokens.
  /// </summary>
  public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(60);

  /// <inheritdoc />
  public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
  {
    var results = new List<ValidationResult>();

    ValidateOrigin(Authority, nameof(Authority), results);
    ValidateOrigin(PublicOrigin, nameof(PublicOrigin), results);

    if (PublicOrigin.IsAbsoluteUri && !string.Equals(PublicOrigin.PathAndQuery, "/", StringComparison.Ordinal))
    {
      results.Add(new ValidationResult(
        $"{nameof(PublicOrigin)} must be a bare origin, carrying neither a path nor a query.",
        [nameof(PublicOrigin)]));
    }

    foreach (var host in AllowedHosts)
    {
      if (!IsBareHost(host))
      {
        results.Add(new ValidationResult(
          $"{nameof(AllowedHosts)} entry '{host}' is not a bare hostname.",
          [nameof(AllowedHosts)]));
      }
    }

    if (PublicOrigin.IsAbsoluteUri && !ContainsHost(AllowedHosts, PublicOrigin.Host))
    {
      results.Add(new ValidationResult(
        $"The host of {nameof(PublicOrigin)} must be listed in {nameof(AllowedHosts)}.",
        [nameof(AllowedHosts)]));
    }

    ValidateDefaultReturnUrl(results);

    foreach (var proxy in TrustedProxies)
    {
      if (!IsAddressOrNetwork(proxy))
      {
        results.Add(new ValidationResult(
          $"{nameof(TrustedProxies)} entry '{proxy}' is neither an IP address nor a CIDR range.",
          [nameof(TrustedProxies)]));
      }
    }

    ValidateCookieScope(results);

    if (SessionLifetime <= TimeSpan.Zero)
    {
      results.Add(new ValidationResult(
        $"{nameof(SessionLifetime)} must be greater than zero.",
        [nameof(SessionLifetime)]));
    }

    if (ClockSkew < TimeSpan.Zero)
    {
      results.Add(new ValidationResult(
        $"{nameof(ClockSkew)} must not be negative.",
        [nameof(ClockSkew)]));
    }

    return results;
  }

  private static void ValidateOrigin(Uri value, string memberName, List<ValidationResult> results)
  {
    if (!value.IsAbsoluteUri)
    {
      results.Add(new ValidationResult($"{memberName} must be an absolute URI.", [memberName]));
      return;
    }

    var isHttps = string.Equals(value.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal);
    var isLoopbackHttp = string.Equals(value.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal) && value.IsLoopback;

    if (!isHttps && !isLoopbackHttp)
    {
      results.Add(new ValidationResult(
        $"{memberName} must use HTTPS, unless it targets a loopback address for local development.",
        [memberName]));
    }
  }

  private static bool IsBareHost(string value)
    => !string.IsNullOrWhiteSpace(value)
      && value.AsSpan().IndexOfAny(HostDelimiters) < 0
      && Uri.CheckHostName(value) != UriHostNameType.Unknown;

  private static bool ContainsHost(IReadOnlyList<string> hosts, string host)
    => hosts.Contains(host, StringComparer.OrdinalIgnoreCase);

  private static bool IsAddressOrNetwork(string value)
    => IPNetwork.TryParse(value, out _) || IPAddress.TryParse(value, out _);

  private static bool IsDomainMatch(string domain, string host)
  {
    var normalised = domain.TrimStart('.');

    if (normalised.Length == 0 || host.Length == 0)
    {
      return false;
    }

    if (string.Equals(normalised, host, StringComparison.OrdinalIgnoreCase))
    {
      return true;
    }

    return host.Length > normalised.Length + 1
      && host.EndsWith(normalised, StringComparison.OrdinalIgnoreCase)
      && host[host.Length - normalised.Length - 1] == '.';
  }

  private void ValidateDefaultReturnUrl(List<ValidationResult> results)
  {
    if (DefaultReturnUrl is not { } returnUrl)
    {
      return;
    }

    if (!returnUrl.IsAbsoluteUri)
    {
      results.Add(new ValidationResult(
        $"{nameof(DefaultReturnUrl)} must be an absolute URI.",
        [nameof(DefaultReturnUrl)]));
      return;
    }

    if (!ContainsHost(AllowedHosts, returnUrl.Host))
    {
      results.Add(new ValidationResult(
        $"The host of {nameof(DefaultReturnUrl)} must be listed in {nameof(AllowedHosts)}.",
        [nameof(DefaultReturnUrl)]));
    }
  }

  private void ValidateCookieScope(List<ValidationResult> results)
  {
    var publicHost = PublicOrigin.IsAbsoluteUri ? PublicOrigin.Host : string.Empty;

    if (CookieDomain is null)
    {
      if (AllowedHosts.Count != 1 || !ContainsHost(AllowedHosts, publicHost))
      {
        results.Add(new ValidationResult(
          $"{nameof(CookieDomain)} is required unless {nameof(AllowedHosts)} contains exactly the host of {nameof(PublicOrigin)}.",
          [nameof(CookieDomain)]));
      }

      return;
    }

    if (!IsDomainMatch(CookieDomain, publicHost))
    {
      results.Add(new ValidationResult(
        $"{nameof(CookieDomain)} must be a parent domain of the host of {nameof(PublicOrigin)}.",
        [nameof(CookieDomain)]));
    }

    foreach (var host in AllowedHosts)
    {
      if (!IsDomainMatch(CookieDomain, host))
      {
        results.Add(new ValidationResult(
          $"{nameof(CookieDomain)} must be a parent domain of {nameof(AllowedHosts)} entry '{host}'.",
          [nameof(CookieDomain)]));
      }
    }
  }
}
