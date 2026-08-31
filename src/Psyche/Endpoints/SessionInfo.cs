namespace Kritikos.Psyche.Endpoints;

/// <summary>
/// The authenticated session, as reported by <c>GET /api/v1/session</c>.
/// </summary>
/// <param name="Subject">The subject identifier of the authenticated principal.</param>
/// <param name="Email">The e-mail address of the principal, or <see langword="null"/> when the claim is absent.</param>
/// <param name="Groups">The group memberships carried by the principal.</param>
public sealed record SessionInfo(string Subject, string? Email, IReadOnlyList<string> Groups);
