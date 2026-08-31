using System.Diagnostics;

using Kritikos.Extensions.Options.DependencyInjection;
using Kritikos.Psyche.Core.Authorization;
using Kritikos.Psyche.Core.Configuration;
using Kritikos.Psyche.Core.Diagnostics;
using Kritikos.Psyche.Core.Forwarding;
using Kritikos.Psyche.Endpoints;

using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;

var builder = WebApplication.CreateBuilder(args);

// Pinned rather than derived from the content root, so the data-protection discriminator is stable
// across environments and replicas.
var applicationName = "Kritikos.Psyche";
var callbackPath = "/signin-oidc";
var signedOutCallbackPath = "/signout-callback-oidc";
var codeChallengeMethodParameter = "code_challenge_method";
var codeChallengeMethodS256 = "S256";
var issuerParameter = "iss";
var requireHttpsMetadata = !builder.Environment.IsDevelopment();

var signingAlgorithms = new[]
{
  SecurityAlgorithms.RsaSha256,
  SecurityAlgorithms.RsaSha384,
  SecurityAlgorithms.RsaSha512,
  SecurityAlgorithms.RsaSsaPssSha256,
  SecurityAlgorithms.RsaSsaPssSha384,
  SecurityAlgorithms.RsaSsaPssSha512,
  SecurityAlgorithms.EcdsaSha256,
  SecurityAlgorithms.EcdsaSha384,
  SecurityAlgorithms.EcdsaSha512,
};

builder.Services.AddOptionsDefinition<PsycheOptions>();

// Precomputes the trusted networks in its constructor, so it is registered once for the process.
builder.Services.AddSingleton<ForwardedRequestParser>();

// No named policy exists: the required group arrives per request and is evaluated imperatively.
builder.Services.AddSingleton<IAuthorizationHandler, GroupAuthorizationHandler>();
builder.Services.AddAuthorization();

var dataProtection = builder.Services.AddDataProtection()
  .SetApplicationName(applicationName)
  .SetDefaultKeyLifetime(TimeSpan.FromDays(30));

var keyRingPath = builder.Configuration
  .GetSection(PsycheOptions.Location)[nameof(PsycheOptions.DataProtectionKeyPath)];

if (!string.IsNullOrWhiteSpace(keyRingPath))
{
  dataProtection.PersistKeysToFileSystem(new DirectoryInfo(keyRingPath));
}

builder.Services
  .AddAuthentication(options =>
  {
    options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
  })
  .AddCookie()
  .AddOpenIdConnect()
  .AddJwtBearer();

builder.Services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
  .Configure<IOptions<PsycheOptions>>((cookie, psycheOptions) =>
  {
    var psyche = psycheOptions.Value;

    // The session cookie is written on the public origin but has to be presented on every protected
    // host, so it carries a parent Domain and cannot use the __Host- prefix.
    cookie.Cookie.Name = psyche.CookieName;
    cookie.Cookie.Domain = psyche.CookieDomain;
    cookie.Cookie.Path = "/";
    cookie.Cookie.HttpOnly = true;
    cookie.Cookie.IsEssential = true;
    cookie.Cookie.SameSite = SameSiteMode.Lax;
    cookie.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    cookie.ExpireTimeSpan = psyche.SessionLifetime;

    // Renewal would emit Set-Cookie on a 2xx allow response, which Traefik drops unless the cookie
    // is listed in addAuthCookiesToResponse.
    cookie.SlidingExpiration = false;
  });

builder.Services.AddOptions<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme)
  .Configure<IOptions<PsycheOptions>>((oidc, psycheOptions) =>
  {
    var psyche = psycheOptions.Value;
    var redirectUri = new Uri(psyche.PublicOrigin, callbackPath).AbsoluteUri;
    var postLogoutRedirectUri = new Uri(psyche.PublicOrigin, signedOutCallbackPath).AbsoluteUri;

    oidc.Authority = psyche.Authority.AbsoluteUri;
    oidc.ClientId = psyche.ClientId;
    oidc.ClientSecret = psyche.ClientSecret;
    oidc.ResponseType = OpenIdConnectResponseType.Code;
    oidc.RequireHttpsMetadata = requireHttpsMetadata;
    oidc.CallbackPath = callbackPath;
    oidc.SignedOutCallbackPath = signedOutCallbackPath;
    oidc.GetClaimsFromUserInfoEndpoint = true;

    // The session cookie is shared across subdomains and must stay small.
    oidc.SaveTokens = false;

    // The group check reads a claim by the name the authority emitted.
    oidc.MapInboundClaims = false;
    oidc.TokenValidationParameters.ValidAlgorithms = signingAlgorithms;

    // Zero, not the library's 5-minute default, which would accept an identity token that long expired.
    oidc.TokenValidationParameters.ClockSkew = TimeSpan.Zero;

    // Bounds the amplification an unknown kid can cause against the authority's JWKS endpoint.
    oidc.AutomaticRefreshInterval = TimeSpan.FromHours(12);
    oidc.RefreshInterval = TimeSpan.FromMinutes(5);

    oidc.Scope.Clear();

    // No provider-specific scope name appears here; the groups scope arrives through configuration.
    string[] scopes = ["openid", "profile", "email", .. psyche.Scopes];

    foreach (var scope in scopes)
    {
      if (!oidc.Scope.Contains(scope))
      {
        oidc.Scope.Add(scope);
      }
    }

    // Host-only cookies: every challenge is issued from the public origin, which is also the host
    // that serves the callback, so the __Host- prefix holds and a sibling subdomain cannot write them.
    oidc.CorrelationCookie.Name = "__Host-Psyche.Correlation.";
    oidc.CorrelationCookie.Domain = null;
    oidc.CorrelationCookie.Path = "/";
    oidc.CorrelationCookie.HttpOnly = true;
    oidc.CorrelationCookie.IsEssential = true;
    oidc.CorrelationCookie.SameSite = SameSiteMode.Lax;
    oidc.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;

    oidc.NonceCookie.Name = "__Host-Psyche.Nonce.";
    oidc.NonceCookie.Domain = null;
    oidc.NonceCookie.Path = "/";
    oidc.NonceCookie.HttpOnly = true;
    oidc.NonceCookie.IsEssential = true;
    oidc.NonceCookie.SameSite = SameSiteMode.Lax;
    oidc.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;

    oidc.Events.OnRedirectToIdentityProvider = context =>
    {
      // plain must never be negotiated, even if the authority advertises it.
      var challengeMethod = context.ProtocolMessage.GetParameter(codeChallengeMethodParameter);

      if (!string.Equals(challengeMethod, codeChallengeMethodS256, StringComparison.Ordinal))
      {
        throw new InvalidOperationException(
          "The authorization request did not negotiate PKCE with the S256 code challenge method.");
      }

      // The handler would otherwise compose this from Request.Scheme and Request.Host, which behind a
      // TLS-terminating proxy yields an origin the authority rejects.
      context.ProtocolMessage.RedirectUri = redirectUri;
      return Task.CompletedTask;
    };

    oidc.Events.OnRedirectToIdentityProviderForSignOut = context =>
    {
      context.ProtocolMessage.PostLogoutRedirectUri = postLogoutRedirectUri;
      return Task.CompletedTask;
    };

    oidc.Events.OnMessageReceived = async context =>
    {
      // RFC 9207: absence is tolerated for authorities that predate it, a mismatch is fatal.
      var issuer = context.ProtocolMessage.GetParameter(issuerParameter);

      if (string.IsNullOrEmpty(issuer))
      {
        return;
      }

      if (context.Options.ConfigurationManager is not { } configurationManager)
      {
        return;
      }

      var configuration = await configurationManager
        .GetConfigurationAsync(context.HttpContext.RequestAborted);

      if (!string.Equals(configuration.Issuer, issuer, StringComparison.Ordinal))
      {
        context.Fail("The authorization response was issued by an unexpected issuer.");
      }
    };

    oidc.Events.OnTicketReceived = context =>
    {
      // Anchors the session to this sign-in rather than to any property carried in from before it.
      if (context.Properties is { } properties)
      {
        var now = (context.Options.TimeProvider ?? TimeProvider.System).GetUtcNow();
        properties.IssuedUtc = now;
        properties.ExpiresUtc = now.Add(psyche.SessionLifetime);
      }

      return Task.CompletedTask;
    };
  });

builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
  .Configure<IOptions<PsycheOptions>>((jwt, psycheOptions) =>
  {
    var psyche = psycheOptions.Value;

    jwt.Authority = psyche.Authority.AbsoluteUri;
    jwt.Audience = psyche.Audience;
    jwt.RequireHttpsMetadata = requireHttpsMetadata;
    jwt.MapInboundClaims = false;
    jwt.AutomaticRefreshInterval = TimeSpan.FromHours(12);
    jwt.RefreshInterval = TimeSpan.FromMinutes(5);

    jwt.TokenValidationParameters = new TokenValidationParameters
    {
      ValidateIssuer = true,
      ValidateIssuerSigningKey = true,
      ValidateLifetime = true,

      // Stated in both directions: an unvalidated audience accepts every token the authority issued.
      ValidateAudience = psyche.Audience is not null,
      ValidAudience = psyche.Audience,
      RequireSignedTokens = true,
      RequireExpirationTime = true,

      // Zero, not the library's 5-minute default, which would extend every token's life by that much.
      ClockSkew = TimeSpan.Zero,
      ValidAlgorithms = signingAlgorithms,
    };
  });

builder.Services.AddProblemDetails(options =>
{
  options.CustomizeProblemDetails = context =>
  {
    // Traefik returns a non-2xx body verbatim to an unauthenticated client, so nothing beyond the
    // status, a generic title and a correlation handle may appear here.
    context.ProblemDetails.Detail = null;
    context.ProblemDetails.Instance = null;
    context.ProblemDetails.Extensions.Clear();
    context.ProblemDetails.Extensions["traceId"] =
      Activity.Current?.Id ?? context.HttpContext.TraceIdentifier;
  };
});

builder.Services.AddOpenApi(options => options.AddDocumentTransformer((document, _, _) =>
{
  document.Info = new OpenApiInfo
  {
    Title = "Psyche",
    Version = "v1",
    Description = "Forward-authentication service for Traefik, gating protected services on group membership.",
    Contact = new OpenApiContact
    {
      Name = "Kritikos IO",
      Url = new Uri("https://github.com/akritikos/Psyche"),
    },
  };

  return Task.CompletedTask;
}));

var app = builder.Build();

// Deferred past ValidateOnStart, so a misconfigured host reports its validation failure rather than
// a null reference, and so the build-time OpenAPI generator can construct the host without options.
app.Lifetime.ApplicationStarted.Register(() =>
{
  var startupLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger(applicationName);
  var startupOptions = app.Services.GetRequiredService<IOptions<PsycheOptions>>().Value;

  if (string.IsNullOrWhiteSpace(startupOptions.DataProtectionKeyPath))
  {
    startupLogger.KeyRingNotPersisted();
  }

  if (startupOptions.Audience is null)
  {
    startupLogger.AudienceValidationDisabled();
  }
});

// ForwardedHeadersMiddleware is deliberately absent: ForwardedRequestParser owns every X-Forwarded-*
// header on the verification path, and the middleware would overwrite the connection's remote address
// and relocate those headers to X-Original-*, defeating every check that follows.
app.UseExceptionHandler();

app.UseAuthentication();
app.UseAuthorization();

if (app.Environment.IsDevelopment())
{
  app.MapOpenApi();
}

// Nothing else may be mapped: Traefik grants access on any 2xx, so a catch-all or root endpoint would be a
// complete authorization bypass. /signin-oidc stays with the OpenID Connect handler's middleware.
app.MapVerifyEndpoints();
app.MapSessionEndpoints();

await app.RunAsync();

/// <summary>
/// Entry point of the Psyche host.
/// </summary>
/// <remarks>
/// Declared explicitly so integration tests can bootstrap the host through
/// <c>WebApplicationFactory&lt;Program&gt;</c>; top-level statements otherwise emit an internal type.
/// </remarks>
public partial class Program;
