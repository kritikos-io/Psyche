namespace Kritikos.Psyche.Core.Configuration;

using System.Buffers;

/// <summary>
/// Matches a host allow-list entry, which is either an exact hostname or a <c>*.example.com</c> wildcard
/// spanning a single label, against a request host.
/// </summary>
internal static class HostPattern
{
  private const string WildcardPrefix = "*.";

  // A bare host must carry no scheme, port, path, query, fragment, or userinfo.
  private static readonly SearchValues<char> HostDelimiters = SearchValues.Create("/\\:?#@");

  /// <summary>
  /// Determines whether an allow-list entry is well formed.
  /// </summary>
  /// <param name="entry">The configured entry.</param>
  /// <returns>
  /// <see langword="true"/> when the entry is a bare hostname, or a wildcard anchored to a domain of at least
  /// two labels.
  /// </returns>
  public static bool IsValid(string entry)
  {
    if (string.IsNullOrWhiteSpace(entry))
    {
      return false;
    }

    var domain = DomainOf(entry);

    if (domain.Contains('*', StringComparison.Ordinal)
      || domain.AsSpan().IndexOfAny(HostDelimiters) >= 0
      || Uri.CheckHostName(domain) == UriHostNameType.Unknown)
    {
      return false;
    }

    // Two labels is the cheapest dependency-free approximation of a public-suffix check, and it is what
    // stops `*.io` from admitting every host under a registry suffix. It does not catch `*.github.io`.
    return !IsWildcard(entry) || CountLabels(domain) >= 2;
  }

  /// <summary>
  /// Determines whether an allow-list entry covers a host.
  /// </summary>
  /// <param name="entry">The configured entry.</param>
  /// <param name="host">The host to test.</param>
  /// <returns><see langword="true"/> when the entry covers <paramref name="host"/>.</returns>
  public static bool Matches(string entry, string host)
    => IsWildcard(entry)
      ? IsChildOf(DomainOf(entry), host)
      : string.Equals(entry, host, StringComparison.OrdinalIgnoreCase);

  /// <summary>
  /// Determines whether any allow-list entry covers a host.
  /// </summary>
  /// <param name="entries">The configured entries.</param>
  /// <param name="host">The host to test.</param>
  /// <returns><see langword="true"/> when at least one entry covers <paramref name="host"/>.</returns>
  public static bool MatchesAny(IReadOnlyList<string> entries, string host)
  {
    foreach (var entry in entries)
    {
      if (Matches(entry, host))
      {
        return true;
      }
    }

    return false;
  }

  /// <summary>
  /// Strips any wildcard prefix, yielding the domain an entry is anchored to.
  /// </summary>
  /// <param name="entry">The configured entry.</param>
  /// <returns>The entry without its wildcard prefix.</returns>
  public static string DomainOf(string entry)
    => IsWildcard(entry) ? entry[WildcardPrefix.Length..] : entry;

  /// <summary>
  /// Determines whether a host sits strictly below a domain, on a label boundary.
  /// </summary>
  /// <param name="domain">The parent domain.</param>
  /// <param name="host">The host to test.</param>
  /// <returns><see langword="true"/> when <paramref name="host"/> is a subdomain of <paramref name="domain"/>.</returns>
  public static bool IsSubdomainOf(string domain, string host)
    => domain.Length > 0
      && host.Length > domain.Length + 1
      && host.EndsWith(domain, StringComparison.OrdinalIgnoreCase)
      && host[host.Length - domain.Length - 1] == '.';

  private static bool IsWildcard(string entry) => entry.StartsWith(WildcardPrefix, StringComparison.Ordinal);

  // A wildcard spans exactly one label, as in a TLS certificate, so `*.example.com` leaves `a.b.example.com`
  // to an entry of its own. Cookie scope is deliberately not mirrored here: it spans every depth, so a host
  // further down still receives the session cookie but is refused as a return target.
  private static bool IsChildOf(string domain, string host)
    => IsSubdomainOf(domain, host)
      && !host.AsSpan(0, host.Length - domain.Length - 1).Contains('.');

  private static int CountLabels(string domain)
  {
    var labels = domain.Split('.');

    return Array.Exists(labels, label => label.Length == 0) ? 0 : labels.Length;
  }
}
