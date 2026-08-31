namespace Kritikos.Psyche.Core.Authorization;

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

/// <summary>
/// Validation for the operator-supplied <c>group</c> query parameter.
/// </summary>
/// <remarks>
/// The value originates from the Traefik middleware address and is therefore operator-controlled,
/// but it is still parsed input that flows into a <see cref="GroupRequirement"/>. Anything outside
/// the accepted character set — including an absent or empty value — is a hard deny; a missing
/// parameter never degrades to "authenticated is enough".
/// </remarks>
public static partial class GroupName
{
  /// <summary>
  /// Determines whether <paramref name="value"/> is a syntactically valid group name.
  /// </summary>
  /// <param name="value">The candidate group name.</param>
  /// <returns><see langword="true"/> when the value is a valid group name; otherwise <see langword="false"/>.</returns>
  public static bool IsValid([NotNullWhen(true)] string? value)
    => !string.IsNullOrWhiteSpace(value) && Pattern().IsMatch(value);

  /// <summary>
  /// Attempts to validate <paramref name="value"/> as a group name.
  /// </summary>
  /// <param name="value">The candidate group name.</param>
  /// <param name="group">The validated group name when the method returns <see langword="true"/>.</param>
  /// <returns><see langword="true"/> when the value is a valid group name; otherwise <see langword="false"/>.</returns>
  public static bool TryParse([NotNullWhen(true)] string? value, [NotNullWhen(true)] out string? group)
  {
    if (!IsValid(value))
    {
      group = null;
      return false;
    }

    group = value;
    return true;
  }

  [GeneratedRegex("^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
  private static partial Regex Pattern();
}
