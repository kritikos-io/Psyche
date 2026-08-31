namespace Kritikos.Psyche.Core.Authorization;

using Kritikos.Psyche.Core.Configuration;

using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

/// <summary>
/// Evaluates a <see cref="GroupRequirement"/> against the group claims carried by the principal.
/// </summary>
/// <param name="options">
/// Monitor supplying the currently configured groups claim type, so a configuration reload takes
/// effect without a restart.
/// </param>
/// <remarks>
/// The handler never calls <see cref="AuthorizationHandlerContext.Fail()"/>, so other handlers
/// remain composable; a non-match simply leaves the requirement unsatisfied.
/// </remarks>
public sealed class GroupAuthorizationHandler(IOptionsMonitor<PsycheOptions> options)
  : AuthorizationHandler<GroupRequirement>
{
  /// <inheritdoc />
  protected override Task HandleRequirementAsync(
    AuthorizationHandlerContext context,
    GroupRequirement requirement)
  {
    ArgumentNullException.ThrowIfNull(context);
    ArgumentNullException.ThrowIfNull(requirement);

    if (context.User.Identity?.IsAuthenticated != true)
    {
      return Task.CompletedTask;
    }

    if (GroupClaims.Contains(context.User, options.CurrentValue.GroupsClaim, requirement.Group))
    {
      context.Succeed(requirement);
    }

    return Task.CompletedTask;
  }
}
