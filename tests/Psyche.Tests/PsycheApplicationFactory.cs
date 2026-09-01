namespace Kritikos.Psyche.Tests;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

/// <summary>
/// Hosts the real <c>Program</c> in memory. Configuration is supplied in full so start-up validation
/// succeeds, and the authority is replaced by a static discovery document so no test reaches the network.
/// </summary>
/// <param name="settingOverrides">Keys layered over the defaults, a null value clearing the default.</param>
public sealed class PsycheApplicationFactory(IReadOnlyDictionary<string, string?> settingOverrides)
  : WebApplicationFactory<Program>
{
  /// <summary>Origin the service publishes itself on.</summary>
  public const string PublicOrigin = "https://auth.example.com";

  /// <summary>Host of <see cref="PublicOrigin"/>.</summary>
  public const string PublicHost = "auth.example.com";

  /// <summary>Host of the service the forwarded request was headed for.</summary>
  public const string ProtectedHost = "app.example.com";

  /// <summary>Landing URL used when a return URL cannot be reconstructed.</summary>
  public const string DefaultReturnUrl = "https://app.example.com/";

  /// <summary>Parent domain the session cookie is scoped to.</summary>
  public const string CookieDomain = "example.com";

  /// <summary>Name of the session cookie.</summary>
  public const string CookieName = "__Secure-Psyche.Session";

  /// <summary>Client identifier presented to the authority.</summary>
  public const string ClientId = "psyche";

  /// <summary>Issuer of the stubbed discovery document.</summary>
  public const string Issuer = "https://idp.example.com/";

  /// <summary>Authorization endpoint of the stubbed discovery document.</summary>
  public const string AuthorizationEndpoint = "https://idp.example.com/connect/authorize";

  /// <summary>End-session endpoint of the stubbed discovery document.</summary>
  public const string EndSessionEndpoint = "https://idp.example.com/connect/endsession";

  /// <summary>Redirect URI the authority is asked to return to.</summary>
  public const string RedirectUri = "https://auth.example.com/signin-oidc";

  private readonly IReadOnlyDictionary<string, string?> overrides = settingOverrides;

  /// <summary>
  /// Initializes a new instance of the <see cref="PsycheApplicationFactory"/> class on the default deployment.
  /// </summary>
  public PsycheApplicationFactory()
    : this(new Dictionary<string, string?>(StringComparer.Ordinal))
  {
  }

  /// <summary>
  /// Creates a client that reports every redirect rather than following it, so a challenge can be inspected.
  /// </summary>
  /// <returns>A client bound to the in-memory test server.</returns>
  public HttpClient CreateProbeClient()
    => CreateClient(new WebApplicationFactoryClientOptions
    {
      AllowAutoRedirect = false,
      BaseAddress = new Uri("https://psyche.internal/"),
    });

  /// <inheritdoc />
  protected override void ConfigureWebHost(IWebHostBuilder builder)
  {
    ArgumentNullException.ThrowIfNull(builder);

    // Production keeps the host at its strictest: HTTPS metadata is required and the return-url validator
    // refuses plain HTTP, matching how the service is actually deployed.
    builder.UseEnvironment("Production");
    builder.ConfigureAppConfiguration(configuration => configuration
      .AddInMemoryCollection(Settings())
      .AddInMemoryCollection(overrides));

    builder.ConfigureServices(services =>
    {
      services.AddSingleton<IStartupFilter, TestPeerAddressStartupFilter>();

      // The verify endpoint authenticates the cookie scheme by name, so the stand-in has to take that name
      // over rather than register a scheme of its own.
      services.Configure<AuthenticationOptions>(options =>
        options.SchemeMap[CookieAuthenticationDefaults.AuthenticationScheme].HandlerType =
          typeof(TestAuthenticationHandler));

      services.PostConfigure<OpenIdConnectOptions>(
        OpenIdConnectDefaults.AuthenticationScheme,
        options => options.ConfigurationManager =
          new StaticConfigurationManager<OpenIdConnectConfiguration>(Discovery()));
    });
  }

  private static OpenIdConnectConfiguration Discovery() => new()
  {
    Issuer = Issuer,
    AuthorizationEndpoint = AuthorizationEndpoint,
    TokenEndpoint = "https://idp.example.com/connect/token",
    UserInfoEndpoint = "https://idp.example.com/connect/userinfo",
    JwksUri = "https://idp.example.com/.well-known/jwks",
    EndSessionEndpoint = EndSessionEndpoint,
  };

  private static Dictionary<string, string?> Settings() => new(StringComparer.Ordinal)
  {
    ["Psyche:Authority"] = Issuer,
    ["Psyche:PublicOrigin"] = PublicOrigin,
    ["Psyche:ClientId"] = ClientId,
    ["Psyche:ClientSecret"] = "client-secret",
    ["Psyche:Audience"] = "psyche-api",
    ["Psyche:GroupsClaim"] = "groups",
    ["Psyche:NameClaim"] = "preferred_username",
    ["Psyche:EmailClaim"] = "email",
    ["Psyche:AllowedHosts:0"] = PublicHost,
    ["Psyche:AllowedHosts:1"] = ProtectedHost,
    ["Psyche:DefaultReturnUrl"] = DefaultReturnUrl,
    ["Psyche:TrustedProxies:0"] = "10.0.0.0/24",
    ["Psyche:CookieName"] = CookieName,
    ["Psyche:CookieDomain"] = CookieDomain,
    ["Psyche:SessionLifetime"] = "08:00:00",
  };
}
