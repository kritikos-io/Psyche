namespace Kritikos.Psyche.Core.Authorization;

using Microsoft.AspNetCore.Authorization;

/// <summary>
/// Authorization requirement satisfied only when the principal is a member of a single named group.
/// </summary>
/// <param name="Group">
/// The group name the principal must carry on its groups claim. Compared ordinally, since group
/// names are identifiers rather than user-facing text.
/// </param>
public sealed record GroupRequirement(string Group) : IAuthorizationRequirement;
