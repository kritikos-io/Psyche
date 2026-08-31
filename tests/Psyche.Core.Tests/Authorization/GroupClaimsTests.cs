namespace Kritikos.Psyche.Core.Tests.Authorization;

using System.Security.Claims;

using Kritikos.Psyche.Core.Authorization;

public class GroupClaimsTests
{
  private const string ClaimType = "groups";

  [Test]
  public async Task Enumerate_OneClaimPerGroup_ReturnsEveryGroupInOrder()
  {
    var principal = CreatePrincipal(("groups", "admins"), ("groups", "readers"), ("groups", "auditors"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins,readers,auditors");
  }

  [Test]
  public async Task Enumerate_SingleClaimHoldingAJsonArray_FlattensTheArray()
  {
    var principal = CreatePrincipal(("groups", "[\"admins\",\"readers\"]"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins,readers");
  }

  [Test]
  public async Task Enumerate_JsonArrayWithLeadingWhitespace_FlattensTheArray()
  {
    var principal = CreatePrincipal(("groups", "  [\"admins\"]"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins");
  }

  [Test]
  public async Task Enumerate_MixedClaimShapes_FlattensBothInOrder()
  {
    var principal = CreatePrincipal(("groups", "operators"), ("groups", "[\"admins\",\"readers\"]"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("operators,admins,readers");
  }

  [Test]
  public async Task Enumerate_EmptyJsonArray_ReturnsNoGroups()
  {
    var principal = CreatePrincipal(("groups", "[]"));

    var groups = GroupClaims.Enumerate(principal, ClaimType);

    await Assert.That(groups.Count).IsEqualTo(0);
  }

  // Malformed array shapes, in order: unterminated, unquoted element, bare bracket, trailing comma.
  [Test]
  [Arguments("[\"admins\"")]
  [Arguments("[admins]")]
  [Arguments("[")]
  [Arguments("[\"admins\",]")]
  public async Task Enumerate_MalformedJsonArray_TreatsTheValueAsASingleGroup(string value)
  {
    var principal = CreatePrincipal((Type: "groups", Value: value));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    // Failing over to the literal value keeps a provider quirk from silently granting membership.
    await Assert.That(groups).IsEqualTo(value);
  }

  [Test]
  [Arguments("{\"groups\":[\"admins\"]}")]
  [Arguments("\"admins\"")]
  [Arguments("null")]
  [Arguments("42")]
  public async Task Enumerate_JsonValueThatIsNotAnArray_TreatsTheValueAsASingleGroup(string value)
  {
    var principal = CreatePrincipal((Type: "groups", Value: value));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo(value);
  }

  [Test]
  public async Task Enumerate_JsonArrayWithNonStringElements_SkipsThoseElements()
  {
    var principal = CreatePrincipal(("groups", "[\"admins\",42,null,{\"a\":1},[\"nested\"],\"readers\"]"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins,readers");
  }

  [Test]
  public async Task Enumerate_JsonArrayHoldingAnEmptyString_SkipsThatElement()
  {
    var principal = CreatePrincipal(("groups", "[\"\",\"admins\"]"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins");
  }

  [Test]
  public async Task Enumerate_RepeatedGroupAcrossClaims_SuppressesTheDuplicate()
  {
    var principal = CreatePrincipal(("groups", "admins"), ("groups", "readers"), ("groups", "admins"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins,readers");
  }

  [Test]
  public async Task Enumerate_RepeatedGroupWithinAJsonArray_SuppressesTheDuplicate()
  {
    var principal = CreatePrincipal(("groups", "[\"admins\",\"admins\",\"readers\"]"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("admins,readers");
  }

  [Test]
  public async Task Enumerate_GroupsDifferingOnlyByCase_KeepsBoth()
  {
    // Duplicate suppression is ordinal, matching the ordinal comparison the requirement applies.
    var principal = CreatePrincipal(("groups", "Admins"), ("groups", "admins"));

    var groups = Flatten(GroupClaims.Enumerate(principal, ClaimType));

    await Assert.That(groups).IsEqualTo("Admins,admins");
  }

  [Test]
  public async Task Enumerate_ClaimTypeThatIsNotPresent_ReturnsNoGroups()
  {
    var principal = CreatePrincipal(("roles", "admins"));

    var groups = GroupClaims.Enumerate(principal, ClaimType);

    await Assert.That(groups.Count).IsEqualTo(0);
  }

  [Test]
  public async Task Enumerate_NonDefaultClaimType_ReadsThatClaimTypeOnly()
  {
    var principal = CreatePrincipal(("groups", "admins"), ("wids", "readers"));

    var groups = Flatten(GroupClaims.Enumerate(principal, "wids"));

    await Assert.That(groups).IsEqualTo("readers");
  }

  [Test]
  public async Task Enumerate_PrincipalWithoutAnyClaim_ReturnsNoGroups()
  {
    var groups = GroupClaims.Enumerate(new ClaimsPrincipal(new ClaimsIdentity()), ClaimType);

    await Assert.That(groups.Count).IsEqualTo(0);
  }

  [Test]
  public async Task Contains_GroupHeldAsItsOwnClaim_ReturnsTrue()
  {
    var principal = CreatePrincipal(("groups", "admins"), ("groups", "readers"));

    await Assert.That(GroupClaims.Contains(principal, ClaimType, "readers")).IsTrue();
  }

  [Test]
  public async Task Contains_GroupHeldInsideAJsonArray_ReturnsTrue()
  {
    var principal = CreatePrincipal(("groups", "[\"admins\",\"readers\"]"));

    await Assert.That(GroupClaims.Contains(principal, ClaimType, "readers")).IsTrue();
  }

  [Test]
  public async Task Contains_GroupDifferingByCase_ReturnsFalse()
  {
    var principal = CreatePrincipal(("groups", "admins"));

    await Assert.That(GroupClaims.Contains(principal, ClaimType, "Admins")).IsFalse();
  }

  [Test]
  public async Task Contains_GroupThatIsASubstringOfAHeldGroup_ReturnsFalse()
  {
    var principal = CreatePrincipal(("groups", "administrators"));

    await Assert.That(GroupClaims.Contains(principal, ClaimType, "admin")).IsFalse();
  }

  [Test]
  public async Task Contains_RawJsonArrayTextAsTheRequestedGroup_ReturnsFalse()
  {
    var principal = CreatePrincipal(("groups", "[\"admins\"]"));

    await Assert.That(GroupClaims.Contains(principal, ClaimType, "[\"admins\"]")).IsFalse();
  }

  [Test]
  public async Task Contains_ClaimTypeThatIsNotPresent_ReturnsFalse()
  {
    var principal = CreatePrincipal(("roles", "admins"));

    await Assert.That(GroupClaims.Contains(principal, ClaimType, "admins")).IsFalse();
  }

  private static string Flatten(IReadOnlyList<string> groups) => string.Join(',', groups);

  private static ClaimsPrincipal CreatePrincipal(params (string Type, string Value)[] claims)
  {
    var identity = new ClaimsIdentity("Test");

    foreach (var (type, value) in claims)
    {
      identity.AddClaim(new Claim(type, value));
    }

    return new ClaimsPrincipal(identity);
  }
}
