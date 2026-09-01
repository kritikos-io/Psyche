namespace Kritikos.Psyche.Tests.Endpoints;

using System.Net;

/// <summary>
/// Covers the challenge endpoint against a wildcard allow-list.
/// </summary>
/// <remarks>
/// A separate host is needed because the outcomes are only distinguishable without a default return URL:
/// with one configured, a rejected value falls back to it and still answers <c>302</c> to the authority.
/// </remarks>
public class WildcardReturnUrlTests
{
  private const string ChallengePath = "/api/v1/session/challenge";

  private static readonly PsycheApplicationFactory Factory = new(
    new Dictionary<string, string?>(StringComparer.Ordinal)
    {
      ["Psyche:AllowedHosts:2"] = "*.apps.example.com",
      ["Psyche:DefaultReturnUrl"] = null,
    });

  [After(HookType.Class)]
  public static void DisposeFactory() => Factory.Dispose();

  [Test]
  public async Task StartSession_ReturnUrlCoveredByAWildcardEntry_ChallengesTheAuthority()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, "https://svc.apps.example.com/dashboard");

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.Host).IsEqualTo("idp.example.com");
  }

  // The apex is not covered by its own wildcard, and the wildcard spans a single label, so both of these
  // need an entry of their own. This is the rule the forwarded-host check applies.
  [Test]
  [Arguments("https://apps.example.com/")]
  [Arguments("https://a.b.apps.example.com/")]
  [Arguments("https://svc.apps.example.com.evil.test/")]
  public async Task StartSession_ReturnUrlOutsideTheWildcard_IsRejected(string candidate)
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, candidate);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  public async Task StartSession_ExactEntryAlongsideAWildcard_IsStillHonoured()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, $"https://{PsycheApplicationFactory.ProtectedHost}/dashboard");

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.Host).IsEqualTo("idp.example.com");
  }

  private static Task<HttpResponseMessage> Challenge(HttpClient client, string returnUrl)
    => client.GetAsync(new Uri($"{ChallengePath}?rd={Uri.EscapeDataString(returnUrl)}", UriKind.Relative));
}
