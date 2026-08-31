namespace Kritikos.Psyche.Core.Authorization;

using System.Security.Claims;
using System.Text.Json;

/// <summary>
/// Reads group membership from a principal, tolerating both claim shapes a generic OpenID Connect
/// provider emits: one claim per group, and a single claim whose value is a JSON array.
/// </summary>
public static class GroupClaims
{
  /// <summary>
  /// Flattens every group carried by <paramref name="principal"/> into a single sequence.
  /// </summary>
  /// <param name="principal">The authenticated principal.</param>
  /// <param name="claimType">The claim type holding group membership.</param>
  /// <returns>The distinct groups, in the order the principal presents them.</returns>
  public static IReadOnlyList<string> Enumerate(ClaimsPrincipal principal, string claimType)
  {
    ArgumentNullException.ThrowIfNull(principal);

    var groups = new List<string>();

    foreach (var claim in principal.FindAll(claimType))
    {
      foreach (var group in Expand(claim.Value))
      {
        if (!groups.Contains(group, StringComparer.Ordinal))
        {
          groups.Add(group);
        }
      }
    }

    return groups;
  }

  /// <summary>
  /// Determines whether <paramref name="principal"/> holds <paramref name="group"/>.
  /// </summary>
  /// <param name="principal">The authenticated principal.</param>
  /// <param name="claimType">The claim type holding group membership.</param>
  /// <param name="group">The group being required.</param>
  /// <returns><see langword="true"/> when the group is present.</returns>
  public static bool Contains(ClaimsPrincipal principal, string claimType, string group)
  {
    ArgumentNullException.ThrowIfNull(principal);

    foreach (var claim in principal.FindAll(claimType))
    {
      foreach (var candidate in Expand(claim.Value))
      {
        if (string.Equals(candidate, group, StringComparison.Ordinal))
        {
          return true;
        }
      }
    }

    return false;
  }

  private static List<string> Expand(string value)
  {
    if (!LooksLikeJsonArray(value))
    {
      return [value];
    }

    var parsed = TryParseJsonArray(value);
    return parsed ?? [value];
  }

  private static bool LooksLikeJsonArray(string value)
  {
    var trimmed = value.AsSpan().TrimStart();
    return !trimmed.IsEmpty && trimmed[0] == '[';
  }

  private static List<string>? TryParseJsonArray(string value)
  {
    try
    {
      using var document = JsonDocument.Parse(value);

      if (document.RootElement.ValueKind != JsonValueKind.Array)
      {
        return null;
      }

      var items = new List<string>();

      foreach (var element in document.RootElement.EnumerateArray())
      {
        if (element.ValueKind != JsonValueKind.String)
        {
          continue;
        }

        var item = element.GetString();

        if (!string.IsNullOrEmpty(item))
        {
          items.Add(item);
        }
      }

      return items;
    }
    catch (JsonException)
    {
      return null;
    }
  }
}
