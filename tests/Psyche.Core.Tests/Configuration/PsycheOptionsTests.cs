namespace Kritikos.Psyche.Core.Tests.Configuration;

using System.ComponentModel.DataAnnotations;

using Kritikos.Psyche.Core.Configuration;

public class PsycheOptionsTests
{
  [Test]
  public async Task Location_Always_IsTheConfigurationSectionName()
    => await Assert.That(PsycheOptions.Location).IsEqualTo("Psyche");

  [Test]
  public async Task Validate_FullyPopulatedOptions_ReportsNoFailure()
  {
    var options = CreateValid();
    var results = new List<ValidationResult>();

    var valid = Validator.TryValidateObject(options, new ValidationContext(options), results, true);

    await Assert.That(valid).IsTrue();
    await Assert.That(results.Count).IsEqualTo(0);
  }

  [Test]
  public async Task Validate_DefaultClaimNames_AreTheGenericOpenIdConnectOnes()
  {
    var options = CreateValid();

    await Assert.That(options.GroupsClaim).IsEqualTo("groups");
    await Assert.That(options.NameClaim).IsEqualTo("preferred_username");
    await Assert.That(options.EmailClaim).IsEqualTo("email");
  }

  [Test]
  [Arguments(nameof(PsycheOptions.Authority))]
  [Arguments(nameof(PsycheOptions.PublicOrigin))]
  [Arguments(nameof(PsycheOptions.ClientId))]
  [Arguments(nameof(PsycheOptions.ClientSecret))]
  [Arguments(nameof(PsycheOptions.Audience))]
  [Arguments(nameof(PsycheOptions.GroupsClaim))]
  [Arguments(nameof(PsycheOptions.NameClaim))]
  [Arguments(nameof(PsycheOptions.EmailClaim))]
  [Arguments(nameof(PsycheOptions.CookieName))]
  public async Task Validate_RequiredMemberLeftUnbound_ReportsAFailure(string member)
  {
    var context = new ValidationContext(CreateValid()) { MemberName = member };
    var results = new List<ValidationResult>();

    var valid = Validator.TryValidateProperty(null, context, results);

    await Assert.That(valid).IsFalse();
  }

  [Test]
  [Arguments(nameof(PsycheOptions.AllowedHosts))]
  [Arguments(nameof(PsycheOptions.TrustedProxies))]
  public async Task Validate_EmptyRequiredCollection_ReportsAFailure(string member)
  {
    var context = new ValidationContext(CreateValid()) { MemberName = member };
    var results = new List<ValidationResult>();

    var valid = Validator.TryValidateProperty(Array.Empty<string>(), context, results);

    await Assert.That(valid).IsFalse();
  }

  [Test]
  public async Task Validate_RelativeAuthority_ReportsAFailure()
  {
    var options = CreateValid();
    options.Authority = new Uri("/authorize", UriKind.Relative);

    await AssertFailsOn(options, nameof(PsycheOptions.Authority));
  }

  [Test]
  public async Task Validate_PlainHttpAuthority_ReportsAFailure()
  {
    var options = CreateValid();
    options.Authority = new Uri("http://idp.example.com/");

    await AssertFailsOn(options, nameof(PsycheOptions.Authority));
  }

  [Test]
  public async Task Validate_PlainHttpLoopbackAuthority_ReportsNoFailure()
  {
    // Local development terminates no TLS, so loopback is the single documented exception.
    var options = CreateValid();
    options.Authority = new Uri("http://localhost:5099/");

    await AssertNoFailure(options);
  }

  [Test]
  public async Task Validate_RelativePublicOrigin_ReportsAFailure()
  {
    var options = CreateValid();
    options.PublicOrigin = new Uri("/psyche", UriKind.Relative);

    await AssertFailsOn(options, nameof(PsycheOptions.PublicOrigin));
  }

  [Test]
  public async Task Validate_PlainHttpPublicOrigin_ReportsAFailure()
  {
    var options = CreateValid();
    options.PublicOrigin = new Uri("http://auth.example.com/");
    options.CookieDomain = null;
    options.AllowedHosts = ["auth.example.com"];
    options.DefaultReturnUrl = null;

    await AssertFailsOn(options, nameof(PsycheOptions.PublicOrigin));
  }

  [Test]
  [Arguments("https://auth.example.com/psyche")]
  [Arguments("https://auth.example.com/?x=1")]
  public async Task Validate_PublicOriginCarryingAPathOrQuery_ReportsAFailure(string value)
  {
    var options = CreateValid();
    options.PublicOrigin = new Uri(value);

    await AssertFailsOn(options, nameof(PsycheOptions.PublicOrigin));
  }

  [Test]
  public async Task Validate_PublicOriginHostAbsentFromAllowedHosts_ReportsAFailure()
  {
    var options = CreateValid();
    options.AllowedHosts = ["app.example.com"];

    await AssertFailsOn(options, nameof(PsycheOptions.AllowedHosts));
  }

  [Test]
  [Arguments("https://app.example.com")]
  [Arguments("app.example.com/dashboard")]
  [Arguments("app.example.com:443")]
  [Arguments("app.example.com?x=1")]
  [Arguments("app.example.com#top")]
  [Arguments("user@app.example.com")]
  [Arguments("app.example.com\\evil")]
  [Arguments("*")]
  [Arguments("*.com")]
  [Arguments("**.example.com")]
  [Arguments("a*.example.com")]
  [Arguments(" ")]
  public async Task Validate_AllowedHostsEntryThatIsNeitherABareHostnameNorAWildcard_ReportsAFailure(string value)
  {
    var options = CreateValid();
    options.AllowedHosts = ["auth.example.com", value];

    await AssertFailsOn(options, nameof(PsycheOptions.AllowedHosts));
  }

  [Test]
  public async Task Validate_WildcardAllowedHostCoveringEveryOrigin_ReportsNoFailure()
  {
    var options = CreateValid();
    options.AllowedHosts = ["*.example.com"];

    await AssertNoFailure(options);
  }

  [Test]
  public async Task Validate_WildcardAllowedHostAlongsideAnExactOne_ReportsNoFailure()
  {
    var options = CreateValid();
    options.AllowedHosts = ["auth.example.com", "*.example.com"];

    await AssertNoFailure(options);
  }

  [Test]
  public async Task Validate_WildcardAllowedHostOutsideTheCookieDomain_ReportsAFailure()
  {
    var options = CreateValid();
    options.AllowedHosts = ["auth.example.com", "*.other.test"];
    options.DefaultReturnUrl = null;

    await AssertFailsOn(options, nameof(PsycheOptions.CookieDomain));
  }

  [Test]
  public async Task Validate_WildcardAllowedHostWithoutACookieDomain_ReportsAFailure()
  {
    // A host-only cookie reaches nothing but the public origin, so a wildcard cannot be honoured.
    var options = CreateValid();
    options.AllowedHosts = ["*.example.com"];
    options.CookieDomain = null;
    options.DefaultReturnUrl = null;

    await AssertFailsOn(options, nameof(PsycheOptions.CookieDomain));
  }

  [Test]
  public async Task Validate_RelativeDefaultReturnUrl_ReportsAFailure()
  {
    var options = CreateValid();
    options.DefaultReturnUrl = new Uri("/dashboard", UriKind.Relative);

    await AssertFailsOn(options, nameof(PsycheOptions.DefaultReturnUrl));
  }

  [Test]
  public async Task Validate_DefaultReturnUrlHostAbsentFromAllowedHosts_ReportsAFailure()
  {
    var options = CreateValid();
    options.DefaultReturnUrl = new Uri("https://evil.example.test/");

    await AssertFailsOn(options, nameof(PsycheOptions.DefaultReturnUrl));
  }

  [Test]
  public async Task Validate_AbsentDefaultReturnUrl_ReportsNoFailure()
  {
    var options = CreateValid();
    options.DefaultReturnUrl = null;

    await AssertNoFailure(options);
  }

  [Test]
  [Arguments("10.0.0.0/24")]
  [Arguments("10.0.0.5")]
  [Arguments("::1")]
  [Arguments("2001:db8::/32")]
  public async Task Validate_TrustedProxyEntryThatIsAnAddressOrRange_ReportsNoFailure(string value)
  {
    var options = CreateValid();
    options.TrustedProxies = [value];

    await AssertNoFailure(options);
  }

  [Test]
  [Arguments("not-an-address")]
  [Arguments("traefik.internal")]
  [Arguments("10.0.0.0/64")]
  [Arguments("10.0.0.5:8080")]
  [Arguments("*")]
  public async Task Validate_TrustedProxyEntryThatIsNeitherAddressNorRange_ReportsAFailure(string value)
  {
    var options = CreateValid();
    options.TrustedProxies = [value];

    await AssertFailsOn(options, nameof(PsycheOptions.TrustedProxies));
  }

  [Test]
  public async Task Validate_MultiHostDeploymentWithoutACookieDomain_ReportsAFailure()
  {
    // The failure mode this guards against is an infinite redirect loop rather than an error.
    var options = CreateValid();
    options.CookieDomain = null;

    await AssertFailsOn(options, nameof(PsycheOptions.CookieDomain));
  }

  [Test]
  public async Task Validate_SingleHostDeploymentWithoutACookieDomain_ReportsNoFailure()
  {
    var options = CreateValid();
    options.CookieDomain = null;
    options.AllowedHosts = ["auth.example.com"];
    options.DefaultReturnUrl = null;

    await AssertNoFailure(options);
  }

  [Test]
  public async Task Validate_CookieDomainSuffixingTheOriginWithoutALabelBoundary_ReportsAFailure()
  {
    var options = CreateValid();
    options.PublicOrigin = new Uri("https://auth.notexample.com");
    options.AllowedHosts = ["auth.notexample.com"];
    options.DefaultReturnUrl = null;
    options.CookieDomain = "example.com";

    await AssertFailsOn(options, nameof(PsycheOptions.CookieDomain));
  }

  [Test]
  public async Task Validate_CookieDomainThatIsNotAParentOfThePublicOrigin_ReportsAFailure()
  {
    var options = CreateValid();
    options.CookieDomain = "other.test";

    await AssertFailsOn(options, nameof(PsycheOptions.CookieDomain));
  }

  [Test]
  public async Task Validate_CookieDomainThatIsNotAParentOfEveryAllowedHost_ReportsAFailure()
  {
    var options = CreateValid();
    options.AllowedHosts = ["auth.example.com", "app.other.test"];
    options.DefaultReturnUrl = null;

    await AssertFailsOn(options, nameof(PsycheOptions.CookieDomain));
  }

  [Test]
  public async Task Validate_CookieDomainEqualToThePublicOriginHost_ReportsNoFailure()
  {
    var options = CreateValid();
    options.PublicOrigin = new Uri("https://example.com");
    options.AllowedHosts = ["example.com", "app.example.com"];
    options.CookieDomain = "example.com";

    await AssertNoFailure(options);
  }

  [Test]
  public async Task Validate_CookieDomainCarryingALeadingDot_ReportsNoFailure()
  {
    var options = CreateValid();
    options.CookieDomain = ".example.com";

    await AssertNoFailure(options);
  }

  [Test]
  [Arguments(0)]
  [Arguments(-1)]
  public async Task Validate_NonPositiveSessionLifetime_ReportsAFailure(int hours)
  {
    var options = CreateValid();
    options.SessionLifetime = TimeSpan.FromHours(hours);

    await AssertFailsOn(options, nameof(PsycheOptions.SessionLifetime));
  }

  private static async Task AssertFailsOn(PsycheOptions options, string member)
  {
    var failures = options.Validate(new ValidationContext(options)).ToList();

    await Assert.That(failures.Exists(result => result.MemberNames.Contains(member))).IsTrue();
  }

  private static async Task AssertNoFailure(PsycheOptions options)
  {
    var failures = options.Validate(new ValidationContext(options))
      .Select(result => result.ErrorMessage)
      .ToList();

    await Assert.That(string.Join(" | ", failures)).IsEqualTo(string.Empty);
  }

  private static PsycheOptions CreateValid() => new()
  {
    Authority = new Uri("https://idp.example.com/"),
    PublicOrigin = new Uri("https://auth.example.com"),
    ClientId = "psyche",
    ClientSecret = "secret",
    Audience = "psyche-api",
    AllowedHosts = ["auth.example.com", "app.example.com"],
    DefaultReturnUrl = new Uri("https://app.example.com/"),
    TrustedProxies = ["10.0.0.0/24"],
    CookieDomain = "example.com",
  };
}
