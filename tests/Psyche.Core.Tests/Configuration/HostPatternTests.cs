namespace Kritikos.Psyche.Core.Tests.Configuration;

using Kritikos.Psyche.Core.Configuration;

public class HostPatternTests
{
  [Test]
  [Arguments("example.com")]
  [Arguments("app.example.com")]
  [Arguments("*.example.com")]
  [Arguments("*.a.b.example.com")]
  public async Task IsValid_BareHostnameOrAnchoredWildcard_ReturnsTrue(string entry)
    => await Assert.That(HostPattern.IsValid(entry)).IsTrue();

  // Rejection matrix, in order: a wildcard admitting the whole internet, a wildcard over a registry suffix,
  // a repeated and a misplaced asterisk, a wildcard smuggling a path, an empty label, and blank input.
  [Test]
  [Arguments("*")]
  [Arguments("*.com")]
  [Arguments("**.example.com")]
  [Arguments("a*.example.com")]
  [Arguments("*.example.com/evil")]
  [Arguments("*.example.com:443")]
  [Arguments("*..example.com")]
  [Arguments(" ")]
  [Arguments("")]
  public async Task IsValid_MalformedEntry_ReturnsFalse(string entry)
    => await Assert.That(HostPattern.IsValid(entry)).IsFalse();

  [Test]
  [Arguments("app.example.com")]
  [Arguments("APP.EXAMPLE.COM")]
  public async Task Matches_ExactEntryAndTheSameHost_ReturnsTrue(string host)
    => await Assert.That(HostPattern.Matches("app.example.com", host)).IsTrue();

  [Test]
  [Arguments("sub.app.example.com")]
  [Arguments("example.com")]
  public async Task Matches_ExactEntryAndARelatedHost_ReturnsFalse(string host)
    => await Assert.That(HostPattern.Matches("app.example.com", host)).IsFalse();

  // A wildcard spans exactly one label, as in a TLS certificate.
  [Test]
  [Arguments("app.example.com")]
  [Arguments("APP.EXAMPLE.COM")]
  public async Task Matches_WildcardEntryAndAChildHost_ReturnsTrue(string host)
    => await Assert.That(HostPattern.Matches("*.example.com", host)).IsTrue();

  [Test]
  public async Task Matches_WildcardEntryAnchoredDeeper_CoversThatLevelOnly()
  {
    await Assert.That(HostPattern.Matches("*.b.example.com", "a.b.example.com")).IsTrue();
    await Assert.That(HostPattern.Matches("*.b.example.com", "app.example.com")).IsFalse();
  }

  // In order: the apex the wildcard is anchored to, a host two labels below it, a sibling sharing the suffix
  // without a label boundary, and a host merely prefixed by the domain.
  [Test]
  [Arguments("example.com")]
  [Arguments("a.b.example.com")]
  [Arguments("notexample.com")]
  [Arguments("example.com.evil.test")]
  public async Task Matches_WildcardEntryAndAHostOutsideIt_ReturnsFalse(string host)
    => await Assert.That(HostPattern.Matches("*.example.com", host)).IsFalse();

  [Test]
  public async Task MatchesAny_EntryListMixingExactAndWildcardEntries_ReturnsTrueForEither()
  {
    string[] entries = ["auth.example.com", "*.other.test"];

    await Assert.That(HostPattern.MatchesAny(entries, "auth.example.com")).IsTrue();
    await Assert.That(HostPattern.MatchesAny(entries, "app.other.test")).IsTrue();
    await Assert.That(HostPattern.MatchesAny(entries, "other.test")).IsFalse();
  }

  [Test]
  public async Task MatchesAny_EmptyEntryList_ReturnsFalse()
    => await Assert.That(HostPattern.MatchesAny([], "app.example.com")).IsFalse();

  [Test]
  [Arguments("*.example.com", "example.com")]
  [Arguments("app.example.com", "app.example.com")]
  public async Task DomainOf_Entry_StripsAnyWildcardPrefix(string entry, string expected)
    => await Assert.That(HostPattern.DomainOf(entry)).IsEqualTo(expected);

  [Test]
  public async Task IsSubdomainOf_EmptyDomain_ReturnsFalse()
    => await Assert.That(HostPattern.IsSubdomainOf(string.Empty, "app.example.com")).IsFalse();
}
