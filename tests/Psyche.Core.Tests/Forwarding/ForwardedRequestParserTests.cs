namespace Kritikos.Psyche.Core.Tests.Forwarding;

using System.Net;

using Kritikos.Psyche.Core.Configuration;
using Kritikos.Psyche.Core.Forwarding;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

public class ForwardedRequestParserTests
{
  private const string TrustedPeer = "10.0.0.5";
  private const string UntrustedPeer = "203.0.113.9";
  private const string ProtectedHost = "app.example.com";
  private const string ClientAddress = "198.51.100.4";

  [Test]
  public async Task Parse_WellFormedRequest_Succeeds()
  {
    var context = CreateContext();

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.None);
    await Assert.That(result.Request).IsNotNull();
    await Assert.That(result.Request?.Method).IsEqualTo("GET");
    await Assert.That(result.Request?.Scheme).IsEqualTo("https");
    await Assert.That(result.Request?.Host.Host).IsEqualTo(ProtectedHost);
    await Assert.That(result.Request?.Path.Value).IsEqualTo("/dashboard");
    await Assert.That(result.Request?.QueryString.Value).IsEqualTo("?tab=1");
    await Assert.That(result.Request?.ClientAddress?.ToString()).IsEqualTo(ClientAddress);
  }

  [Test]
  public async Task Parse_WellFormedRequest_ComposesTheOriginalAbsoluteUri()
  {
    var context = CreateContext(path: "/dashboard?tab=1");

    var result = CreateParser().Parse(context);

    await Assert.That(result.Request?.ToAbsoluteUri().AbsoluteUri)
      .IsEqualTo("https://app.example.com/dashboard?tab=1");
  }

  // Adversarial URI matrix, in order: bare traversal without a leading slash, percent-encoded traversal,
  // double-encoded traversal, literal parent segment, literal current segment, empty leading segment,
  // empty interior segment, trailing and leading backslash separators, percent-encoded backslash,
  // embedded null, raw CRLF, raw line feed, raw control character, fragment, residual percent after one
  // unescape pass, truncated escape sequence, path without a leading slash, and an empty path.
  [Test]
  [Arguments("%2e%2e%2f")]
  [Arguments("/%2e%2e%2fadmin")]
  [Arguments("/%252e%252e%252fadmin")]
  [Arguments("/foo/../admin")]
  [Arguments("/foo/./admin")]
  [Arguments("//admin")]
  [Arguments("/admin//")]
  [Arguments("/admin\\")]
  [Arguments("\\admin")]
  [Arguments("/admin%5cconfig")]
  [Arguments("/admin%00")]
  [Arguments("/admin\r\nX-Injected: 1")]
  [Arguments("/admin\n")]
  [Arguments("/admin\u0007")]
  [Arguments("/admin#top")]
  [Arguments("/admin%")]
  [Arguments("/admin%2")]
  [Arguments("admin")]
  [Arguments("")]
  public async Task Parse_AdversarialUri_FailsClosed(string value)
  {
    var context = CreateContext(path: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Request).IsNull();
  }

  [Test]
  public async Task Parse_EmptyUriHeader_ReportsMissingUri()
  {
    var context = CreateContext(path: string.Empty);

    var result = CreateParser().Parse(context);

    // An empty header value is indistinguishable from an absent one and is rejected a stage earlier.
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.MissingUri);
  }

  [Test]
  [Arguments("/%2e%2e%2fadmin")]
  [Arguments("/%252e%252e%252fadmin")]
  [Arguments("/foo/../admin")]
  [Arguments("/admin\\")]
  [Arguments("/admin%00")]
  [Arguments("/admin#top")]
  public async Task Parse_AdversarialUri_ReportsMalformedUri(string value)
  {
    var context = CreateContext(path: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.MalformedUri);
  }

  // The three matrix entries the parser deliberately admits: none of them feeds a path-based decision,
  // and rejecting them would reject legitimate URLs. The assertion pins the canonical form so a future
  // change cannot let an encoded form survive into the reconstructed return URL.
  [Test]
  [Arguments("/admin%20", "/admin ")]
  [Arguments("/admin;x=1", "/admin;x=1")]
  [Arguments("/ADM\u0130N", "/ADM\u0130N")]
  public async Task Parse_UriTheParserAdmits_CanonicalisesToTheDecodedPath(string value, string expected)
  {
    var context = CreateContext(path: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Request?.Path.Value).IsEqualTo(expected);
  }

  [Test]
  public async Task Parse_UriCarryingAQuery_PreservesTheQueryVerbatim()
  {
    var context = CreateContext(path: "/search?q=a%20b&sort=desc");

    var result = CreateParser().Parse(context);

    await Assert.That(result.Request?.Path.Value).IsEqualTo("/search");
    await Assert.That(result.Request?.QueryString.Value).IsEqualTo("?q=a%20b&sort=desc");
  }

  [Test]
  public async Task Parse_UriWhoseQueryCarriesATraversal_Succeeds()
  {
    // Only the path is canonicalised; the query never selects a resource on the protected service.
    var context = CreateContext(path: "/search?next=../admin");

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
  }

  [Test]
  [Arguments(PsycheHeaderNames.XForwardedMethod, ForwardedRequestError.MissingMethod)]
  [Arguments(PsycheHeaderNames.XForwardedProto, ForwardedRequestError.MissingProto)]
  [Arguments(PsycheHeaderNames.XForwardedHost, ForwardedRequestError.MissingHost)]
  [Arguments(PsycheHeaderNames.XForwardedUri, ForwardedRequestError.MissingUri)]
  [Arguments(PsycheHeaderNames.XForwardedFor, ForwardedRequestError.MissingClientAddress)]
  public async Task Parse_AbsentForwardedHeader_FailsClosed(string header, ForwardedRequestError expected)
  {
    var context = CreateContext();
    context.Request.Headers.Remove(header);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(expected);
  }

  [Test]
  [Arguments(PsycheHeaderNames.XForwardedMethod, ForwardedRequestError.MissingMethod)]
  [Arguments(PsycheHeaderNames.XForwardedProto, ForwardedRequestError.MissingProto)]
  [Arguments(PsycheHeaderNames.XForwardedHost, ForwardedRequestError.MissingHost)]
  [Arguments(PsycheHeaderNames.XForwardedUri, ForwardedRequestError.MissingUri)]
  [Arguments(PsycheHeaderNames.XForwardedFor, ForwardedRequestError.MissingClientAddress)]
  public async Task Parse_RepeatedForwardedHeader_FailsClosed(string header, ForwardedRequestError expected)
  {
    var context = CreateContext();
    var original = context.Request.Headers[header].ToString();
    context.Request.Headers[header] = new StringValues([original, original]);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(expected);
  }

  [Test]
  [Arguments(PsycheHeaderNames.XForwardedMethod, ForwardedRequestError.MissingMethod)]
  [Arguments(PsycheHeaderNames.XForwardedProto, ForwardedRequestError.MissingProto)]
  [Arguments(PsycheHeaderNames.XForwardedHost, ForwardedRequestError.MissingHost)]
  [Arguments(PsycheHeaderNames.XForwardedUri, ForwardedRequestError.MissingUri)]
  [Arguments(PsycheHeaderNames.XForwardedFor, ForwardedRequestError.MissingClientAddress)]
  public async Task Parse_WhitespaceForwardedHeader_FailsClosed(string header, ForwardedRequestError expected)
  {
    var context = CreateContext();
    context.Request.Headers[header] = "   ";

    var result = CreateParser().Parse(context);

    await Assert.That(result.Error).IsEqualTo(expected);
  }

  [Test]
  [Arguments("GET")]
  [Arguments("HEAD")]
  [Arguments("POST")]
  [Arguments("PUT")]
  [Arguments("DELETE")]
  [Arguments("CONNECT")]
  [Arguments("OPTIONS")]
  [Arguments("TRACE")]
  [Arguments("PATCH")]
  public async Task Parse_KnownMethod_RoundTripsTheMethod(string method)
  {
    var context = CreateContext(method: method);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Request?.Method).IsEqualTo(method);
  }

  [Test]
  [Arguments("BREW")]
  [Arguments("get")]
  [Arguments("Get")]
  [Arguments("PROPFIND")]
  [Arguments("GET POST")]
  public async Task Parse_UnknownMethod_FailsClosed(string method)
  {
    var context = CreateContext(method: method);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.UnknownMethod);
  }

  [Test]
  public async Task Parse_ForwardedMethodDifferingFromTheProbeMethod_PrefersTheForwardedMethod()
  {
    var context = CreateContext(method: "DELETE");
    context.Request.Method = "GET";

    var result = CreateParser().Parse(context);

    await Assert.That(result.Request?.Method).IsEqualTo("DELETE");
  }

  [Test]
  [Arguments("https", "https")]
  [Arguments("http", "http")]
  [Arguments("HTTPS", "https")]
  [Arguments("HtTp", "http")]
  public async Task Parse_SupportedProto_NormalisesTheScheme(string value, string expected)
  {
    var context = CreateContext(proto: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.Request?.Scheme).IsEqualTo(expected);
  }

  [Test]
  [Arguments("ftp")]
  [Arguments("javascript")]
  [Arguments("file")]
  [Arguments("https, http")]
  [Arguments("https://")]
  public async Task Parse_UnsupportedProto_FailsClosed(string value)
  {
    var context = CreateContext(proto: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.UnsupportedProto);
  }

  [Test]
  [Arguments("app.example.com")]
  [Arguments("APP.EXAMPLE.COM")]
  [Arguments("App.Example.Com")]
  public async Task Parse_AllowedHost_SucceedsIrrespectiveOfCase(string value)
  {
    var context = CreateContext(host: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Request?.Host.Host).IsEqualTo(ProtectedHost);
  }

  [Test]
  public async Task Parse_AllowedHostCarryingAPort_SucceedsAndKeepsThePort()
  {
    var context = CreateContext(host: "app.example.com:8443");

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Request?.Host.Host).IsEqualTo(ProtectedHost);
    await Assert.That(result.Request?.Host.Port).IsEqualTo(8443);
  }

  // Host matrix, in order: sibling of an allowed suffix, subdomain of an allowed host, allowed host used as
  // a prefix label, host absent from the allow list, then a path, userinfo, fragment, query, folded header,
  // backslash separator and control character smuggled into the host.
  [Test]
  [Arguments("evil-example.com")]
  [Arguments("sub.example.com")]
  [Arguments("app.example.com.evil.test")]
  [Arguments("evil.test")]
  [Arguments("app.example.com/evil")]
  [Arguments("evil.test@app.example.com")]
  [Arguments("app.example.com#evil.test")]
  [Arguments("app.example.com?x=1")]
  [Arguments("app.example.com,evil.test")]
  [Arguments("app.example.com\\evil.test")]
  [Arguments("app.example.com\u0007")]
  public async Task Parse_DisallowedHost_FailsClosed(string value)
  {
    var context = CreateContext(host: value);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.DisallowedHost);
  }

  [Test]
  [Arguments("10.0.0.5")]
  [Arguments("10.0.0.255")]
  [Arguments("::ffff:10.0.0.7")]
  public async Task Parse_PeerInsideTheTrustedRange_Succeeds(string peer)
  {
    var context = CreateContext(peer: peer);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
  }

  [Test]
  [Arguments("203.0.113.9")]
  [Arguments("10.0.1.5")]
  [Arguments("127.0.0.1")]
  [Arguments("::1")]
  public async Task Parse_PeerOutsideTheTrustedRange_FailsClosed(string peer)
  {
    var context = CreateContext(peer: peer);

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.UntrustedPeer);
  }

  [Test]
  public async Task Parse_PeerWithoutARemoteAddress_FailsClosed()
  {
    var context = CreateContext();
    context.Connection.RemoteIpAddress = null;

    var result = CreateParser().Parse(context);

    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.UntrustedPeer);
  }

  [Test]
  public async Task Parse_UntrustedPeerWithoutAnyForwardedHeader_ReportsTheUntrustedPeerFirst()
  {
    var context = new DefaultHttpContext();
    context.Connection.RemoteIpAddress = IPAddress.Parse(UntrustedPeer);

    var result = CreateParser().Parse(context);

    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.UntrustedPeer);
  }

  [Test]
  public async Task Parse_TrustedProxyConfiguredAsABareAddress_Succeeds()
  {
    var options = CreateOptions();
    options.TrustedProxies = ["172.16.9.9"];
    var context = CreateContext(peer: "172.16.9.9");

    var result = new ForwardedRequestParser(Options.Create(options)).Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
  }

  [Test]
  public async Task Parse_TrustedProxyEntryThatIsNotAnAddress_IsIgnoredAndFailsClosed()
  {
    var options = CreateOptions();
    options.TrustedProxies = ["not-an-address"];
    var context = CreateContext();

    var result = new ForwardedRequestParser(Options.Create(options)).Parse(context);

    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.UntrustedPeer);
  }

  [Test]
  public async Task Parse_ForwardedForCarryingAChain_KeepsTheLeftmostAddress()
  {
    var context = CreateContext(forwardedFor: "198.51.100.4, 70.41.3.18, 10.0.0.5");

    var result = CreateParser().Parse(context);

    await Assert.That(result.Request?.ClientAddress?.ToString()).IsEqualTo(ClientAddress);
  }

  [Test]
  public async Task Parse_ForwardedForCarryingAPort_KeepsTheAddressOnly()
  {
    var context = CreateContext(forwardedFor: "198.51.100.4:51234");

    var result = CreateParser().Parse(context);

    await Assert.That(result.Request?.ClientAddress?.ToString()).IsEqualTo(ClientAddress);
  }

  [Test]
  public async Task Parse_ForwardedForCarryingAnUnparseableAddress_SucceedsWithoutAClientAddress()
  {
    // The client address is diagnostic only, so an obfuscated value never gates the decision.
    var context = CreateContext(forwardedFor: "unknown");

    var result = CreateParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Request?.ClientAddress).IsNull();
  }

  [Test]
  public async Task Parse_HostCoveredByAWildcardAllowedHost_Succeeds()
  {
    var context = CreateContext(host: ProtectedHost);

    var result = CreateWildcardParser().Parse(context);

    await Assert.That(result.IsSuccess).IsTrue();
    await Assert.That(result.Request?.Host.Host).IsEqualTo(ProtectedHost);
  }

  // A wildcard spans one label only, so in order: the apex it is anchored to, a host two labels below it, and
  // a sibling sharing the suffix without a label boundary.
  [Test]
  [Arguments("example.com")]
  [Arguments("a.b.example.com")]
  [Arguments("notexample.com")]
  public async Task Parse_HostOutsideAWildcardAllowedHost_FailsClosed(string value)
  {
    var context = CreateContext(host: value);

    var result = CreateWildcardParser().Parse(context);

    await Assert.That(result.IsSuccess).IsFalse();
    await Assert.That(result.Error).IsEqualTo(ForwardedRequestError.DisallowedHost);
  }

  private static ForwardedRequestParser CreateParser() => new(Options.Create(CreateOptions()));

  private static ForwardedRequestParser CreateWildcardParser()
  {
    var options = CreateOptions();
    options.AllowedHosts = ["*.example.com"];

    return new ForwardedRequestParser(Options.Create(options));
  }

  private static PsycheOptions CreateOptions() => new()
  {
    Authority = new Uri("https://idp.example.com/"),
    PublicOrigin = new Uri("https://auth.example.com"),
    ClientId = "psyche",
    ClientSecret = "secret",
    Audience = "psyche-api",
    AllowedHosts = ["auth.example.com", ProtectedHost, "example.com"],
    TrustedProxies = ["10.0.0.0/24"],
    CookieDomain = "example.com",
  };

  private static DefaultHttpContext CreateContext(
    string? method = "GET",
    string? proto = "https",
    string? host = ProtectedHost,
    string? path = "/dashboard?tab=1",
    string? forwardedFor = ClientAddress,
    string peer = TrustedPeer)
  {
    var context = new DefaultHttpContext();
    context.Connection.RemoteIpAddress = IPAddress.Parse(peer);

    SetHeader(context, PsycheHeaderNames.XForwardedMethod, method);
    SetHeader(context, PsycheHeaderNames.XForwardedProto, proto);
    SetHeader(context, PsycheHeaderNames.XForwardedHost, host);
    SetHeader(context, PsycheHeaderNames.XForwardedUri, path);
    SetHeader(context, PsycheHeaderNames.XForwardedFor, forwardedFor);

    return context;
  }

  private static void SetHeader(HttpContext context, string name, string? value)
  {
    if (value is not null)
    {
      context.Request.Headers[name] = value;
    }
  }
}
