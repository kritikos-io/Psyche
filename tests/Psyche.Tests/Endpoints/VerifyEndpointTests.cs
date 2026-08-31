namespace Kritikos.Psyche.Tests.Endpoints;

using System.Net;

using Kritikos.Psyche.Core.Forwarding;

using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

public class VerifyEndpointTests
{
  private const string RequiredGroup = "psyche-admins";
  private const string VerifyPath = "/api/v1/verify";
  private const string ClientAddress = "198.51.100.4";
  private const string UntrustedPeer = "203.0.113.9";

  private static readonly PsycheApplicationFactory Factory = new();

  [After(HookType.Class)]
  public static void DisposeFactory() => Factory.Dispose();

  [Test]
  public async Task Verify_AuthenticatedPrincipalHoldingTheGroup_ReturnsNoContent()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.NoContent);
  }

  [Test]
  public async Task Verify_AuthenticatedPrincipalHoldingTheGroup_EmitsAllThreeIdentityHeaders()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    Authenticate(request, groups: RequiredGroup, name: "ada", email: "ada@example.com");

    using var response = await client.SendAsync(request);

    await Assert.That(Header(response, PsycheHeaderNames.XForwardedUser)).IsEqualTo("ada");
    await Assert.That(Header(response, PsycheHeaderNames.XForwardedEmail)).IsEqualTo("ada@example.com");
    await Assert.That(Header(response, PsycheHeaderNames.XForwardedGroups)).IsEqualTo(RequiredGroup);
  }

  [Test]
  public async Task Verify_PrincipalWithoutNameOrEmailClaims_EmitsThoseHeadersEmpty()
  {
    // All three headers are always written, so an upstream cannot read a value left over from an earlier hop.
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(Header(response, PsycheHeaderNames.XForwardedUser)).IsEqualTo(string.Empty);
    await Assert.That(Header(response, PsycheHeaderNames.XForwardedEmail)).IsEqualTo(string.Empty);
  }

  [Test]
  public async Task Verify_PrincipalHoldingSeveralGroups_EmitsOneCommaJoinedGroupsHeader()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    Authenticate(request, groups: $"{RequiredGroup},readers,auditors");

    using var response = await client.SendAsync(request);

    var values = response.Headers.GetValues(PsycheHeaderNames.XForwardedGroups).ToList();

    await Assert.That(values.Count).IsEqualTo(1);
    await Assert.That(values[0]).IsEqualTo($"{RequiredGroup},readers,auditors");
  }

  [Test]
  public async Task Verify_PrincipalWhoseGroupsArriveAsAJsonArray_FlattensTheGroupsHeader()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.AuthenticatedHeader, "true");
    request.Headers.TryAddWithoutValidation(
      TestAuthenticationHandler.GroupsJsonHeader,
      $"[\"{RequiredGroup}\",\"readers\"]");

    using var response = await client.SendAsync(request);

    var values = response.Headers.GetValues(PsycheHeaderNames.XForwardedGroups).ToList();

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.NoContent);
    await Assert.That(values.Count).IsEqualTo(1);
    await Assert.That(values[0]).IsEqualTo($"{RequiredGroup},readers");
  }

  [Test]
  public async Task Verify_TrustedPeerWithSpoofedForwardedFor_StillReturnsNoContent()
  {
    // The peer check reads the connection address, so a forged chain cannot make an untrusted caller trusted
    // and cannot make a trusted one untrusted. A failure here means ForwardedHeadersMiddleware crept back in.
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(forwardedFor: UntrustedPeer);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.NoContent);
  }

  [Test]
  public async Task Verify_AuthenticatedPrincipalWithoutTheGroup_ReturnsForbidden()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    Authenticate(request, groups: "readers");

    using var response = await client.SendAsync(request);
    var body = await response.Content.ReadAsStringAsync();

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
    await Assert.That(body.Contains(RequiredGroup, StringComparison.Ordinal)).IsFalse();
  }

  [Test]
  public async Task Verify_DeniedRequest_EmitsNoIdentityHeader()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    Authenticate(request, groups: "readers", name: "ada", email: "ada@example.com");

    using var response = await client.SendAsync(request);

    await Assert.That(response.Headers.Contains(PsycheHeaderNames.XForwardedUser)).IsFalse();
    await Assert.That(response.Headers.Contains(PsycheHeaderNames.XForwardedEmail)).IsFalse();
    await Assert.That(response.Headers.Contains(PsycheHeaderNames.XForwardedGroups)).IsFalse();
  }

  [Test]
  public async Task Verify_AuthenticatedPrincipalFromAnUntrustedPeer_ReturnsForbidden()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(peer: UntrustedPeer);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  public async Task Verify_AbsentGroupQueryParameter_ReturnsForbidden()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(query: string.Empty);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    // An absent group never degrades to "authenticated is enough".
    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  // Malformed group values, in order: empty, whitespace, embedded space, wildcard, separator, traversal,
  // control character, quoting, and one character beyond the accepted length.
  [Test]
  [Arguments("?group=")]
  [Arguments("?group=%20")]
  [Arguments("?group=psyche%20admins")]
  [Arguments("?group=*")]
  [Arguments("?group=psyche-admins,readers")]
  [Arguments("?group=..%2Fpsyche-admins")]
  [Arguments("?group=psyche-admins%00")]
  [Arguments("?group=%22psyche-admins%22")]
  [Arguments("?group=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
  public async Task Verify_MalformedGroupQueryParameter_ReturnsForbidden(string query)
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(query: query);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  public async Task Verify_RepeatedGroupQueryParameter_ReturnsForbidden()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(query: $"?group={RequiredGroup}&group=readers");
    Authenticate(request, groups: $"{RequiredGroup},readers");

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  [Arguments(PsycheHeaderNames.XForwardedMethod)]
  [Arguments(PsycheHeaderNames.XForwardedProto)]
  [Arguments(PsycheHeaderNames.XForwardedHost)]
  [Arguments(PsycheHeaderNames.XForwardedUri)]
  [Arguments(PsycheHeaderNames.XForwardedFor)]
  public async Task Verify_AbsentForwardedHeader_ReturnsForbidden(string omitted)
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(omit: omitted);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  public async Task Verify_UntrustedPeer_ReturnsForbidden()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(peer: UntrustedPeer);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  [Arguments("evil.example.test")]
  [Arguments("sub.app.example.com")]
  [Arguments("app.example.com.evil.test")]
  [Arguments("app.example.com/evil")]
  [Arguments("evil.test@app.example.com")]
  public async Task Verify_DisallowedForwardedHost_ReturnsForbidden(string host)
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(host: host);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  // Adversarial forwarded URIs, in order: encoded traversal, double-encoded traversal, literal traversal,
  // backslash separator, encoded backslash, embedded null, fragment, residual percent, and no leading slash.
  [Test]
  [Arguments("/%2e%2e%2fadmin")]
  [Arguments("/%252e%252e%252fadmin")]
  [Arguments("/foo/../admin")]
  [Arguments("/admin\\")]
  [Arguments("/admin%5cconfig")]
  [Arguments("/admin%00")]
  [Arguments("/admin#top")]
  [Arguments("/admin%")]
  [Arguments("admin")]
  public async Task Verify_AdversarialForwardedUri_ReturnsForbidden(string path)
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(path: path);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  [Arguments("ftp")]
  [Arguments("javascript")]
  [Arguments("wss")]
  public async Task Verify_UnsupportedForwardedProto_ReturnsForbidden(string proto)
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(proto: proto);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  [Arguments("BREW")]
  [Arguments("get")]
  [Arguments("PROPFIND")]
  public async Task Verify_UnknownForwardedMethod_ReturnsForbidden(string method)
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(method: method);
    Authenticate(request, groups: RequiredGroup);

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  public async Task Verify_NoCredentialOnANavigation_RedirectsToTheChallengeOnThePublicOrigin()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    request.Headers.TryAddWithoutValidation("Sec-Fetch-Mode", "navigate");

    using var response = await client.SendAsync(request);

    var expected = $"{PsycheApplicationFactory.PublicOrigin}/api/v1/session/challenge?rd="
      + Uri.EscapeDataString($"https://{PsycheApplicationFactory.ProtectedHost}/dashboard");

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.AbsoluteUri).IsEqualTo(expected);
  }

  [Test]
  public async Task Verify_NoCredentialAcceptingHtmlWithoutFetchMetadata_RedirectsToTheChallenge()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    request.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml");

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
    await Assert.That(response.Headers.Location?.Host).IsEqualTo(PsycheApplicationFactory.PublicHost);
  }

  [Test]
  public async Task Verify_NoCredentialOnASubResourceFetch_ReturnsUnauthorized()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    request.Headers.TryAddWithoutValidation("Accept", "image/*");
    request.Headers.TryAddWithoutValidation("Sec-Fetch-Mode", "no-cors");

    using var response = await client.SendAsync(request);

    // A redirect here would be rendered as a broken image rather than a login.
    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
    await Assert.That(response.Headers.Location).IsNull();
  }

  [Test]
  public async Task Verify_NoCredentialAcceptingJson_ReturnsUnauthorizedWithABearerChallenge()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest();
    request.Headers.TryAddWithoutValidation("Accept", "application/json");

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
    await Assert.That(response.Headers.WwwAuthenticate.ToString()).IsEqualTo("Bearer");
  }

  [Test]
  public async Task Verify_MalformedGroupAndNoCredential_DeniesBeforeChallenging()
  {
    using var client = Factory.CreateProbeClient();
    using var request = CreateRequest(query: "?group=*");
    request.Headers.TryAddWithoutValidation("Sec-Fetch-Mode", "navigate");

    using var response = await client.SendAsync(request);

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
  }

  [Test]
  public async Task Root_Always_ReturnsNotFound()
  {
    using var client = Factory.CreateProbeClient();

    using var response = await client.GetAsync(new Uri("/", UriKind.Relative));

    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.NotFound);
  }

  [Test]
  public async Task SignInCallback_Always_IsNotAMappedEndpoint()
  {
    using var client = Factory.CreateProbeClient();
    var routes = MappedRoutes();

    using var response = await client.GetAsync(new Uri("/signin-oidc", UriKind.Relative));

    await Assert.That(routes.Contains("/signin-oidc", StringComparer.Ordinal)).IsFalse();
    await Assert.That((int)response.StatusCode).IsGreaterThanOrEqualTo(400);
  }

  [Test]
  public async Task MappedEndpoints_Always_AreOnlyTheVerifyAndSessionRoutes()
  {
    // Traefik admits the original request on any 2xx, so a stray mapped route is a bypass of every
    // protected service behind it.
    var routes = string.Join(", ", MappedRoutes().Order(StringComparer.Ordinal));

    await Assert.That(routes)
      .IsEqualTo("/api/v1/session, /api/v1/session/challenge, /api/v1/session/signout, /api/v1/verify");
  }

  private static List<string> MappedRoutes()
    => [.. Factory.Services.GetRequiredService<EndpointDataSource>().Endpoints
      .OfType<RouteEndpoint>()
      .Select(endpoint => endpoint.RoutePattern.RawText ?? string.Empty),
    ];

  private static string? Header(HttpResponseMessage response, string name)
    => response.Headers.TryGetValues(name, out var values) ? string.Join(',', values) : null;

  private static void Authenticate(
    HttpRequestMessage request,
    string groups,
    string? name = null,
    string? email = null)
  {
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.AuthenticatedHeader, "true");
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.GroupsHeader, groups);
    request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.SubjectHeader, "subject-1");

    if (name is not null)
    {
      request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.NameHeader, name);
    }

    if (email is not null)
    {
      request.Headers.TryAddWithoutValidation(TestAuthenticationHandler.EmailHeader, email);
    }
  }

  private static HttpRequestMessage CreateRequest(
    string query = $"?group={RequiredGroup}",
    string method = "GET",
    string proto = "https",
    string host = PsycheApplicationFactory.ProtectedHost,
    string path = "/dashboard",
    string forwardedFor = ClientAddress,
    string? peer = null,
    string? omit = null)
  {
    var request = new HttpRequestMessage(HttpMethod.Get, new Uri(VerifyPath + query, UriKind.Relative));

    Add(request, PsycheHeaderNames.XForwardedMethod, method, omit);
    Add(request, PsycheHeaderNames.XForwardedProto, proto, omit);
    Add(request, PsycheHeaderNames.XForwardedHost, host, omit);
    Add(request, PsycheHeaderNames.XForwardedUri, path, omit);
    Add(request, PsycheHeaderNames.XForwardedFor, forwardedFor, omit);

    if (peer is not null)
    {
      request.Headers.TryAddWithoutValidation(TestPeerAddressStartupFilter.PeerHeader, peer);
    }

    return request;
  }

  private static void Add(HttpRequestMessage request, string name, string value, string? omit)
  {
    if (!string.Equals(name, omit, StringComparison.Ordinal))
    {
      request.Headers.TryAddWithoutValidation(name, value);
    }
  }
}
