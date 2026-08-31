namespace Kritikos.Psyche.Core.Tests.Authorization;

using Kritikos.Psyche.Core.Authorization;

public class GroupNameTests
{
  [Test]
  [Arguments("admins")]
  [Arguments("a")]
  [Arguments("Domain.Admins")]
  [Arguments("psyche-operators")]
  [Arguments("psyche_operators")]
  [Arguments("0123456789")]
  public async Task IsValid_AcceptedIdentifier_ReturnsTrue(string value)
    => await Assert.That(GroupName.IsValid(value)).IsTrue();

  [Test]
  public async Task IsValid_MaximumLengthIdentifier_ReturnsTrue()
    => await Assert.That(GroupName.IsValid(new string('a', 64))).IsTrue();

  [Test]
  public async Task IsValid_OneCharacterBeyondTheMaximumLength_ReturnsFalse()
    => await Assert.That(GroupName.IsValid(new string('a', 65))).IsFalse();

  [Test]
  public async Task IsValid_NullValue_ReturnsFalse()
  {
    string? value = null;

    await Assert.That(GroupName.IsValid(value)).IsFalse();
  }

  // Rejected inputs, in order: empty, spaces, tab, newline, embedded space, control character, path
  // traversal, separators, wildcard, quoting and framing characters, and a non-ASCII letter.
  [Test]
  [Arguments("")]
  [Arguments("   ")]
  [Arguments("\t")]
  [Arguments("\n")]
  [Arguments("group admins")]
  [Arguments("admins\u0001")]
  [Arguments("../admins")]
  [Arguments("admins/readers")]
  [Arguments("admins\\readers")]
  [Arguments("admins,readers")]
  [Arguments("admins;readers")]
  [Arguments("*")]
  [Arguments("admins*")]
  [Arguments("\"admins\"")]
  [Arguments("<admins>")]
  [Arguments("admins%20")]
  [Arguments("gr\u00fcne")]
  public async Task IsValid_RejectedIdentifier_ReturnsFalse(string value)
    => await Assert.That(GroupName.IsValid(value)).IsFalse();

  [Test]
  public async Task TryParse_ValidIdentifier_ReturnsTrueAndYieldsTheValue()
  {
    var parsed = GroupName.TryParse("admins", out var group);

    await Assert.That(parsed).IsTrue();
    await Assert.That(group).IsEqualTo("admins");
  }

  [Test]
  public async Task TryParse_InvalidIdentifier_ReturnsFalseAndYieldsNull()
  {
    var parsed = GroupName.TryParse("admins readers", out var group);

    await Assert.That(parsed).IsFalse();
    await Assert.That(group).IsNull();
  }

  [Test]
  public async Task TryParse_NullValue_ReturnsFalseAndYieldsNull()
  {
    string? value = null;

    var parsed = GroupName.TryParse(value, out var group);

    await Assert.That(parsed).IsFalse();
    await Assert.That(group).IsNull();
  }
}
