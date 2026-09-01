namespace Kritikos.Psyche.Core.Tests.Authorization;

using System.Security.Claims;

using Kritikos.Psyche.Core.Authorization;
using Kritikos.Psyche.Core.Configuration;

using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

using NSubstitute;

public class GroupAuthorizationHandlerTests
{
  private const string RequiredGroup = "psyche-admins";

  [Test]
  public async Task HandleAsync_AuthenticatedPrincipalHoldingTheGroup_Succeeds()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("groups", RequiredGroup)));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsTrue();
  }

  [Test]
  public async Task HandleAsync_AuthenticatedPrincipalHoldingSeveralGroups_Succeeds()
  {
    var context = CreateContext(
      CreateAuthenticatedPrincipal(("groups", "readers"), ("groups", RequiredGroup)));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsTrue();
  }

  [Test]
  public async Task HandleAsync_GroupArrivingInsideAJsonArray_Succeeds()
  {
    var context = CreateContext(
      CreateAuthenticatedPrincipal(("groups", "[\"readers\",\"psyche-admins\"]")));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsTrue();
  }

  [Test]
  public async Task HandleAsync_PrincipalWithoutTheGroup_DoesNotSucceed()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("groups", "readers")));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsFalse();
  }

  [Test]
  public async Task HandleAsync_PrincipalWithoutTheGroup_LeavesTheContextComposable()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("groups", "readers")));

    await CreateHandler().HandleAsync(context);

    // The handler must never call Fail, so another handler can still satisfy the requirement.
    await Assert.That(context.HasFailed).IsFalse();
  }

  [Test]
  public async Task HandleAsync_GroupDifferingOnlyByCase_DoesNotSucceed()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("groups", "Psyche-Admins")));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsFalse();
  }

  [Test]
  public async Task HandleAsync_GroupHeldOnAnotherClaimType_DoesNotSucceed()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("roles", RequiredGroup)));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsFalse();
  }

  [Test]
  public async Task HandleAsync_UnauthenticatedPrincipalHoldingTheGroup_DoesNotSucceed()
  {
    // An unauthenticated identity can still carry claims, so the identity check has to come first.
    var identity = new ClaimsIdentity();
    identity.AddClaim(new Claim("groups", RequiredGroup));
    var context = CreateContext(new ClaimsPrincipal(identity));

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsFalse();
  }

  [Test]
  public async Task HandleAsync_PrincipalWithoutAnyIdentity_DoesNotSucceed()
  {
    var context = CreateContext(new ClaimsPrincipal());

    await CreateHandler().HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsFalse();
  }

  [Test]
  public async Task HandleAsync_NonDefaultGroupsClaimConfigured_ReadsThatClaimType()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("wids", RequiredGroup)));

    await CreateHandler("wids").HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsTrue();
  }

  [Test]
  public async Task HandleAsync_NonDefaultGroupsClaimConfigured_IgnoresTheDefaultClaimType()
  {
    var context = CreateContext(CreateAuthenticatedPrincipal(("groups", RequiredGroup)));

    await CreateHandler("wids").HandleAsync(context);

    await Assert.That(context.HasSucceeded).IsFalse();
  }

  [Test]
  public async Task HandleAsync_GroupsClaimReconfiguredBetweenCalls_HonoursTheCurrentValue()
  {
    var options = CreateOptions("groups");
    var monitor = Substitute.For<IOptionsMonitor<PsycheOptions>>();
    monitor.CurrentValue.Returns(_ => options);
    var handler = new GroupAuthorizationHandler(monitor);
    var context = CreateContext(CreateAuthenticatedPrincipal(("wids", RequiredGroup)));

    await handler.HandleAsync(context);
    var beforeReload = context.HasSucceeded;

    options.GroupsClaim = "wids";
    var reloaded = CreateContext(CreateAuthenticatedPrincipal(("wids", RequiredGroup)));
    await handler.HandleAsync(reloaded);

    await Assert.That(beforeReload).IsFalse();
    await Assert.That(reloaded.HasSucceeded).IsTrue();
  }

  private static GroupAuthorizationHandler CreateHandler(string groupsClaim = "groups")
  {
    var monitor = Substitute.For<IOptionsMonitor<PsycheOptions>>();
    monitor.CurrentValue.Returns(CreateOptions(groupsClaim));

    return new GroupAuthorizationHandler(monitor);
  }

  private static PsycheOptions CreateOptions(string groupsClaim) => new()
  {
    Authority = new Uri("https://idp.example.com/"),
    PublicOrigin = new Uri("https://auth.example.com"),
    ClientId = "psyche",
    ClientSecret = "secret",
    Audience = "psyche-api",
    GroupsClaim = groupsClaim,
    AllowedHosts = ["auth.example.com"],
    TrustedProxies = ["10.0.0.0/24"],
  };

  private static AuthorizationHandlerContext CreateContext(ClaimsPrincipal principal)
    => new([new GroupRequirement(RequiredGroup)], principal, resource: null);

  private static ClaimsPrincipal CreateAuthenticatedPrincipal(params (string Type, string Value)[] claims)
  {
    var identity = new ClaimsIdentity("Test", ClaimTypes.Name, ClaimTypes.Role);

    foreach (var (type, value) in claims)
    {
      identity.AddClaim(new Claim(type, value));
    }

    return new ClaimsPrincipal(identity);
  }
}
