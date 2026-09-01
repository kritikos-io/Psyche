namespace Kritikos.Psyche.Tests.Endpoints;

using System.Net;
using System.Net.Http.Json;

using Kritikos.Psyche.Endpoints;

using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

public class SessionEndpointTests
{
  private const string ChallengePath = "/api/v1/session/challenge";
  private const string SessionPath = "/api/v1/session";
  private const string SignOutPath = "/api/v1/session/signout";

  private static readonly PsycheApplicationFactory Factory = new();

  [After(HookType.Class)]
  public static void DisposeFactory() => Factory.Dispose();

  [Test]
  public async Task StartSession_ValidReturnUrl_RedirectsToTheAuthority()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, "https://app.example.com/dashboard");

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.GetLeftPart(UriPartial.Path))
      .IsEqualTo(PsycheApplicationFactory.AuthorizationEndpoint);
  }

  [Test]
  public async Task StartSession_ValidReturnUrl_NegotiatesPkceWithTheS256Challenge()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, "https://app.example.com/dashboard");

    await Assert.That(Parameter(response, "code_challenge_method")).IsEqualTo("S256");
    await Assert.That(Parameter(response, "code_challenge")).IsNotEqualTo(string.Empty);
  }

  [Test]
  public async Task StartSession_ValidReturnUrl_SendsTheRedirectUriOnThePublicOrigin()
  {
    // The handler would otherwise compose this from the incoming request, whose host behind the proxy is
    // the internal service address the authority has never heard of.
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, "https://app.example.com/dashboard");

    await Assert.That(Parameter(response, "redirect_uri")).IsEqualTo(PsycheApplicationFactory.RedirectUri);
    await Assert.That(Parameter(response, "client_id")).IsEqualTo(PsycheApplicationFactory.ClientId);
    await Assert.That(Parameter(response, "response_type")).IsEqualTo("code");
  }

  [Test]
  public async Task StartSession_WithoutAReturnUrl_RedirectsToTheAuthority()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await client.GetAsync(new Uri(ChallengePath, UriKind.Relative));

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.Host).IsEqualTo("idp.example.com");
  }

  // Rejected return URLs, in order: foreign host, plain HTTP on an allowed host, relative, scheme-relative,
  // a non-HTTP scheme, userinfo naming an allowed host, and a host that merely suffixes an allowed one.
  // The parameter is deliberately a string, not a Uri: several of these are not well-formed URIs at all,
  // which is precisely what is under test.
  [Test]
  [Arguments("https://evil.example.test/")]
  [Arguments("http://app.example.com/")]
  [Arguments("/dashboard")]
  [Arguments("//evil.example.test/")]
  [Arguments("javascript:alert(1)")]
  [Arguments("https://app.example.com@evil.example.test/")]
  [Arguments("https://app.example.com.evil.test/")]
  public async Task StartSession_RejectedReturnUrl_NeverRedirectsToThatHost(string candidate)
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, candidate);
    var location = response.Headers.Location?.AbsoluteUri ?? string.Empty;

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(location.Contains("evil.example.test", StringComparison.OrdinalIgnoreCase)).IsFalse();
    await Assert.That(response.Headers.Location?.Host).IsEqualTo("idp.example.com");
  }

  [Test]
  public async Task StartSession_RejectedReturnUrl_NeverEchoesTheRejectedValue()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await Challenge(client, "https://evil.example.test/");
    var body = await response.Content.ReadAsStringAsync();

    await Assert.That(body.Contains("evil.example.test", StringComparison.OrdinalIgnoreCase)).IsFalse();
  }

  [Test]
  public async Task GetSession_WithoutACredential_ReturnsUnauthorized()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await client.GetAsync(new Uri(SessionPath, UriKind.Relative));

    // Named schemes keep this JSON probe from being challenged against the interactive default scheme.
    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
  }

  [Test]
  public async Task GetSession_WithAPrincipal_ReturnsTheSubjectEmailAndGroups()
  {
    using var client = Factory.CreateProbeClient();
    using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(SessionPath, UriKind.Relative));
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.AuthenticatedHeader, "true");
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.SubjectHeader, "subject-1");
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.EmailHeader, "ada@example.com");
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.GroupsHeader, "psyche-admins,readers");

    using var response = await client.SendAsync(request);
    var body = await response.Content.ReadAsStringAsync();

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
    await Assert.That(body.Contains("subject-1", StringComparison.Ordinal)).IsTrue();
    await Assert.That(body.Contains("ada@example.com", StringComparison.Ordinal)).IsTrue();
    await Assert.That(body.Contains("psyche-admins", StringComparison.Ordinal)).IsTrue();
  }

  [Test]
  public async Task GetSession_GroupsInOneJsonArrayClaim_ReportsThemAsTheAuthorizerReadsThem()
  {
    // This endpoint exists to diagnose membership, so it must not report a shape the group check disagrees with.
    using var client = Factory.CreateProbeClient();
    using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(SessionPath, UriKind.Relative));
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.AuthenticatedHeader, "true");
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.SubjectHeader, "subject-1");
    request.Headers.TryAddWithoutValidation(
      TestAuthenticationHandler.GroupsJsonHeader,
      """["psyche-admins","readers"]""");

    using var response = await client.SendAsync(request);
    var session = await response.Content.ReadFromJsonAsync<SessionInfo>();

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
    await Assert.That(session?.Groups).IsEquivalentTo(["psyche-admins", "readers"]);
  }

  [Test]
  public async Task EndSession_Always_RedirectsToTheAuthorityEndSessionEndpoint()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await client.PostAsync(new Uri(SignOutPath, UriKind.Relative), content: null);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.GetLeftPart(UriPartial.Path))
      .IsEqualTo(PsycheApplicationFactory.EndSessionEndpoint);
  }

  [Test]
  public async Task SessionCookie_Always_IsScopedToTheConfiguredParentDomain()
  {
    // A host-only or too-narrow cookie fails as an infinite redirect loop rather than as an error: the
    // cookie is written on the public origin but has to be presented on every protected host.
    var cookie = Factory.Services
      .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
      .Get(CookieAuthenticationDefaults.AuthenticationScheme)
      .Cookie;

    await Assert.That(cookie.Domain).IsEqualTo(PsycheApplicationFactory.CookieDomain);
    await Assert.That(cookie.Name).IsEqualTo(PsycheApplicationFactory.CookieName);
    await Assert.That(cookie.Path).IsEqualTo("/");
    await Assert.That(cookie.HttpOnly).IsTrue();
    await Assert.That(cookie.SameSite).IsEqualTo(SameSiteMode.Lax);
    await Assert.That(cookie.SecurePolicy).IsEqualTo(CookieSecurePolicy.Always);
  }

  [Test]
  public async Task SessionCookie_Always_DoesNotSlide()
  {
    // Renewal would emit Set-Cookie on the 2xx allow response, which Traefik drops.
    var options = Factory.Services
      .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
      .Get(CookieAuthenticationDefaults.AuthenticationScheme);

    await Assert.That(options.SlidingExpiration).IsFalse();
    await Assert.That(options.ExpireTimeSpan).IsEqualTo(TimeSpan.FromHours(8));
  }

  private static Task<HttpResponseMessage> Challenge(HttpClient client, string returnUrl)
    => client.GetAsync(new Uri($"{ChallengePath}?rd={Uri.EscapeDataString(returnUrl)}", UriKind.Relative));

  private static string Parameter(HttpResponseMessage response, string name)
  {
    var query = QueryHelpers.ParseQuery(response.Headers.Location?.Query ?? string.Empty);

    return query.TryGetValue(name, out var value) ? value.ToString() : string.Empty;
  }
}
