# Psyche

An ASP.NET Core authentication gateway for [Traefik]'s [ForwardAuth] middleware: Traefik asks Psyche whether a request may proceed, and Psyche answers with an allow, a challenge, or a redirect to an OpenID Connect provider.

> [!NOTE]
> Psyche is in early development. The endpoints, configuration keys, and header names below match the current implementation, but remain subject to change until the first tagged release.

## How It Works

Traefik forwards the original request's method, headers, and URI to Psyche and interprets the response: **any 2xx means allow**, and every other status — including a `302` — is returned to the client verbatim. Headers listed in `authResponseHeaders` are copied from Psyche's response onto the request that reaches the upstream service.

> [!IMPORTANT]
> Because *any* 2xx grants access, Psyche is deny-by-default: `/api/v1/verify` returns `204` only after an affirmative authorization success, and nothing else is mapped that could produce a 2xx on the verification path. Every other outcome is a `302`, a `401`, or a `403`.

Which check runs is decided from the credentials on the request rather than from a rule table: an `Authorization: Bearer` header selects bearer-token validation, anything else is evaluated against the session cookie. A caller without credentials is redirected when the request looks like a top-level navigation (`Sec-Fetch-Mode: navigate`, or `Accept: text/html` for clients that omit fetch metadata) and answered with `401` otherwise.

```mermaid
sequenceDiagram
    participant Client
    participant Traefik
    participant Psyche
    participant IdP as OIDC Provider
    participant Upstream

    Client->>Traefik: GET /media
    Traefik->>Psyche: GET /api/v1/verify?group=media
    alt Bearer token or valid session
        Psyche->>IdP: Validate against JWKS / discovery metadata
        Psyche-->>Traefik: 204 + identity headers
        Traefik->>Upstream: GET /media + identity headers
    else Browser without a session
        Psyche-->>Traefik: 302 to /api/v1/session/challenge on PublicOrigin
        Traefik-->>Client: 302
        Client->>Psyche: GET /api/v1/session/challenge?rd=original URL
        Psyche-->>Client: 302 to the authority
        Client->>IdP: Authenticate
        IdP-->>Client: 302 to /signin-oidc on PublicOrigin
        Client->>Psyche: GET /signin-oidc
        Psyche-->>Client: 302 back to the original URL, session cookie set
    else API client without credentials
        Psyche-->>Traefik: 401 ProblemDetails
        Traefik-->>Client: 401 ProblemDetails
    end
```

### The Two-Hop Interactive Redirect

`/api/v1/verify` never issues the OpenID Connect challenge itself. That request arrives on the *protected service's* host, where the host-only correlation and nonce cookies would be written for a host that never serves the callback. It returns a `302` to `/api/v1/session/challenge` on `Psyche:PublicOrigin` instead, carrying the original URL in an `rd` query parameter, and the challenge is issued only there — on the one host that also serves `/signin-oidc`.

The consequence for routing is load-bearing: `/api/v1/session/*` and `/signin-oidc` must be routed on `PublicOrigin` through a router that carries **no** `forwardAuth` middleware. Attaching it there deadlocks the login, because the challenge endpoint would then require the session it exists to establish. The `rd` value is re-validated at the challenge endpoint against `Psyche:AllowedHosts` rather than trusted from the hop that composed it.

## Getting Started

1. Run Psyche next to Traefik:

   ```bash
   docker compose up -d psyche
   ```

1. Point a `forwardAuth` middleware at it, declaring which group the protected service requires:

   ```yaml
   http:
     middlewares:
       psyche-media:
         forwardAuth:
           address: "http://psyche:8080/api/v1/verify?group=media"
           trustForwardHeader: false
           preserveLocationHeader: true
           forwardBody: false
           maxBodySize: 0
           # maxResponseBodySize requires Traefik v3.7 or later; omit it on earlier minors.
           maxResponseBodySize: 65536
           authResponseHeaders:
             - X-Forwarded-User
             - X-Forwarded-Email
             - X-Forwarded-Groups
           addAuthCookiesToResponse:
             - __Secure-Psyche.Session
   ```

1. Attach the middleware to a router:

   ```yaml
   labels:
     - "traefik.http.routers.jellyfin.middlewares=psyche-media@file"
   ```

1. Publish Psyche's own public origin through a **second router**, carrying no `forwardAuth` middleware:

   ```yaml
   http:
     routers:
       psyche-public:
         rule: "Host(`auth.example.com`)"
         service: psyche
         # Deliberately no middlewares: forwardAuth here deadlocks the login.
     services:
       psyche:
         loadBalancer:
           servers:
             - url: "http://psyche:8080"
   ```

The required group travels on the middleware address query string, one middleware definition per group. Protecting another service means adding another `forwardAuth` definition to Traefik — Psyche is never redeployed or reconfigured for it.

For local development, run the API directly:

```bash
dotnet run --project src/Psyche
```

### Middleware Options That Matter

| Option | Value | Why |
| --- | --- | --- |
| `trustForwardHeader` | `false` | On Traefik v3.0–v3.6 `true` means "prefer the *client's* `X-Forwarded-*` values over the observed ones", with no IP check in the middleware — any external client could then dictate the host, the URI, the method, or its own identity. On v3.7 `false` means "delete every inbound `X-Forwarded-*`, then regenerate from the observed connection". `false` is the correct posture on every v3.x minor. |
| `preserveLocationHeader` | `true` | With the default `false`, Traefik resolves a `Location` header against Psyche's *internal* address and prefixes it with the auth server's domain. Psyche also returns an absolute URL, so the redirect is correct either way — both defences are applied. |
| `forwardBody` | `false` | The default, stated explicitly so nobody enables it. The verification endpoint takes no body, and forwarding one is pure attack surface. |
| `maxBodySize` | `0` | Rejects any request body outright, since none is ever needed. |
| `maxResponseBodySize` | `65536` | **Traefik v3.7+ only.** When Psyche's response body exceeds the limit, Traefik converts the response into a bare `401` and discards the intended status — which is why the `ProblemDetails` bodies are deliberately small. |
| `authResponseHeaders` | the three identity headers | Traefik deletes each listed header from the inbound request before copying Psyche's value onto it, so an upstream cannot read one an attacker supplied. |
| `addAuthCookiesToResponse` | the session cookie name | On an *allow* (2xx) response Traefik drops `Set-Cookie` unless the cookie name is listed. Psyche sets `SlidingExpiration = false` precisely so the allow path emits none today; listing the cookie keeps the middleware correct regardless. |

### Endpoints

| Route | Method | Purpose | Responses |
| --- | --- | --- | --- |
| `/api/v1/verify` | `GET` | The forward-authentication decision endpoint. Requires exactly one `group` query parameter matching `^[A-Za-z0-9._-]{1,64}$`; an absent, repeated, or malformed value is a hard deny. | `204` allow, `302` interactive challenge, `401` bearer challenge, `403` deny |
| `/api/v1/session/challenge` | `GET` | Issues the OpenID Connect challenge, redirecting to `rd` after sign-in. | `302`, or `403` when `rd` fails validation and no `DefaultReturnUrl` is set |
| `/api/v1/session/signout` | `POST` | Clears the session cookie and signs out at the authority. | `302` |
| `/api/v1/session` | `GET` | Returns the subject, e-mail, and groups of the current session. Accepts the session cookie or a bearer token. | `200`, `401` |
| `/signin-oidc` | `GET` | The OpenID Connect callback, handled by the authentication middleware rather than mapped as a route. | `302` |
| `/signout-callback-oidc` | `GET` | The post-logout callback. | `302` |

On an allow, Psyche writes `X-Forwarded-User`, `X-Forwarded-Email`, and `X-Forwarded-Groups` — all three on every allow, empty when the claim is absent, groups comma-separated — sourced from `Psyche:NameClaim`, `Psyche:EmailClaim`, and `Psyche:GroupsClaim` respectively.

## Features

- **Verification chosen from the credentials presented** — bearer-token validation for machine-to-machine callers, cookie-backed OIDC sessions with an interactive redirect for browsers, with no ordered rule table to keep in sync.
- **Provider-agnostic OpenID Connect** — the authority's [discovery document] drives endpoint and JWKS resolution; no provider-specific code paths.
- **Group requirements declared by the caller** — the protected service names the group it requires on the query string of its own Traefik middleware address, so onboarding a new service needs no Psyche redeploy or configuration change.
- **Identity propagation** — resolved name, email, and group claims are handed back through `authResponseHeaders` for upstream services that consume them.
- **`ProblemDetails` responses** — denials carry [RFC 9457] payloads holding only a status, a generic title, and a trace identifier, because Traefik returns them to the client verbatim.
- **Configuration through options** — bound and validated with [Kritikos.Extensions.Options], so a malformed configuration fails at startup rather than on the first request.

## Configuration

Every setting binds from `appsettings.json` and is overridable by environment variable using the standard `Section__Key` convention. List values take an index suffix, for example `Psyche__AllowedHosts__0`.

| Setting | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `Psyche:Authority` | `Psyche__Authority` | _placeholder_ | OpenID Connect authority backing both the bearer and the interactive flows. Must be HTTPS, unless it targets a loopback address. |
| `Psyche:PublicOrigin` | `Psyche__PublicOrigin` | _placeholder_ | Psyche's own externally reachable origin. A bare origin carrying neither path nor query; its host must appear in `Psyche:AllowedHosts`. |
| `Psyche:ClientId` | `Psyche__ClientId` | _placeholder_ | Client identifier used for the interactive redirect flow. |
| `Psyche:ClientSecret` | `Psyche__ClientSecret` | _placeholder_ | Client secret for the interactive redirect flow. Supply it from the environment or a secret store; never commit it. |
| `Psyche:Audience` | `Psyche__Audience` | _placeholder_ | Audience every bearer token must carry. Mandatory: an unvalidated audience accepts every token the authority ever issued, including one minted for an unrelated client. |
| `Psyche:Scopes` | `Psyche__Scopes__0` | `[]` | Scopes requested in addition to `openid`, `profile`, and `email`. |
| `Psyche:GroupsClaim` | `Psyche__GroupsClaim` | `groups` | Claim type inspected for group membership. Both shapes a generic authority emits are understood: one claim per group, and a single claim whose value is a JSON array. |
| `Psyche:NameClaim` | `Psyche__NameClaim` | `preferred_username` | Claim projected into `X-Forwarded-User`. |
| `Psyche:EmailClaim` | `Psyche__EmailClaim` | `email` | Claim projected into `X-Forwarded-Email`. |
| `Psyche:AllowedHosts` | `Psyche__AllowedHosts__0` | _placeholder, at least one_ | Hosts Psyche is willing to reconstruct a return URL for, each either a bare hostname or a `*.example.com` wildcard. A wildcard spans exactly one label, as in a TLS certificate, so `a.b.example.com` needs an entry of its own; it must be anchored to at least two labels, so `*.com` is rejected; and it does not cover its own apex. A forwarded host matching no entry is denied. |
| `Psyche:DefaultReturnUrl` | `Psyche__DefaultReturnUrl` | `null` | Landing URL used when a return URL cannot be reconstructed or fails validation. Its host must be listed in `Psyche:AllowedHosts`. When unset, that case is a `403`. |
| `Psyche:TrustedProxies` | `Psyche__TrustedProxies__0` | _placeholder, at least one_ | Addresses or CIDR ranges permitted to call the verification endpoint, matched against the connection's remote address. |
| `Psyche:CookieName` | `Psyche__CookieName` | `__Secure-Psyche.Session` | Name of the session cookie. |
| `Psyche:CookieDomain` | `Psyche__CookieDomain` | `null` | Domain the session cookie is scoped to. Required unless `Psyche:AllowedHosts` contains exactly the host of `Psyche:PublicOrigin`, and it must be a parent domain of every allowed host — of the anchor domain, for a wildcard entry. A wildcard entry therefore cannot be combined with a host-only cookie. |
| `Psyche:SessionLifetime` | `Psyche__SessionLifetime` | `08:00:00` | How long an authenticated session remains valid. |
| `Psyche:DataProtectionKeyPath` | `Psyche__DataProtectionKeyPath` | `null` | Directory holding the persisted data-protection key ring. When unset the key ring is ephemeral and every restart invalidates every session; this is logged at startup. |

> [!IMPORTANT]
> The settings marked _placeholder_ carry values in `appsettings.json` that exist solely so `dotnet build` can start the host long enough to emit the OpenAPI document. They resolve to nothing: the hostnames sit under the reserved `.invalid` TLD and the trusted proxy is a documentation-only address from [RFC 5737]. Every deployment must override all seven. A deployment that does not override them starts, but denies every request — its callers are untrusted, its forwarded hosts disallowed, and its authority undiscoverable — so the failure surfaces in the logs rather than at startup.

> [!IMPORTANT]
> `Psyche:CookieDomain` is the key whose omission produces an infinite redirect loop rather than an error: the session cookie is written on the host of `Psyche:PublicOrigin` yet must be presented on the host of every protected service. Startup validation enforces it, so a misconfiguration fails fast instead of looping in a browser.

> [!NOTE]
> The root-level `AllowedHosts` key is ASP.NET Core's own host-filtering setting and is unrelated to `Psyche:AllowedHosts`.

## Caveats

> [!CAUTION]
> Psyche must never be reachable from outside the proxy network, because it authenticates its caller as a proxy by connection address: `Psyche:TrustedProxies` is matched against `Connection.RemoteIpAddress`, which cannot be forged across a TCP connection but proves nothing once anyone can open one. Publish it with `expose`, never `ports`, and attach it to the proxy network only.

> [!CAUTION]
> Psyche deliberately does **not** call `UseForwardedHeaders`. That middleware would overwrite `Connection.RemoteIpAddress` with a client-supplied value, destroying the trusted-peer check the whole design rests on, and relocate the forwarded values onto `X-Original-*` headers, defeating every stage that follows. The `X-Forwarded-*` headers on the verification path are parsed by `ForwardedRequestParser` and by nothing else.

> [!WARNING]
> Traefik's `authResponseHeaders` delete-and-replace only matches the canonical header form, so `X_Forwarded_User` or `X.Forwarded.User` can survive as aliases. On **Traefik v3.7+** set the entry point's `aliasHeadersStrategy: delete` to drop them. On earlier minors, `authResponseHeadersRegex: "^X-Forwarded-(User|Email|Groups)$"` narrows the copied set but does not address aliasing — upstream services should read only the canonical names.

> [!WARNING]
> `Psyche:Audience` must name a value the authority actually emits in `aud`, which is **not** the client identifier on most providers. Keycloak in particular states that "the frontend client itself is not automatically added to the access token audience" — the client lands in `azp`, and `aud` holds only what an *Audience* or *Audience Resolve* protocol mapper puts there. Setting `Psyche:Audience` to the client id without adding that mapper rejects every bearer token. Configure a hardcoded *Audience* mapper on a client scope and set this to the same value.

> [!NOTE]
> `Psyche:DataProtectionKeyPath` is optional and weakens a deployment when omitted, emitting a startup warning rather than failing. Check the logs of a first deployment.

## Building

The repository follows the [kritikos-io .NET template][template]: artifacts land under `artifacts/`, package versions are centrally managed in `Directory.Packages.props`, and versioning is derived from git history by GitVersion.

```bash
dotnet build Psyche.slnx
dotnet test Psyche.slnx
```

A multi-stage Dockerfile lives in [docker/Dockerfile](./docker/Dockerfile), and [compose.yaml](./compose.yaml) at the repository root drives it — that is the file `docker compose up -d psyche` runs. It was generated from [docker/compose.sample.yaml](./docker/compose.sample.yaml), the template's illustration of every Dockerfile target, which is kept for reference only. Psyche builds with `RUNTIME_BASE: web`, publishes no host port, and persists its data-protection key ring to a named volume. OpenAPI documents emitted at build time are linted with [Spectral], configured through `.spectral.yaml` at the repository root.

[ForwardAuth]: https://doc.traefik.io/traefik/middlewares/http/forwardauth/
[Kritikos.Extensions.Options]: https://nuget.kritikos.io/packages/Kritikos.Extensions.Options
[RFC 5737]: https://www.rfc-editor.org/rfc/rfc5737
[RFC 9457]: https://www.rfc-editor.org/rfc/rfc9457
[Spectral]: https://github.com/stoplightio/spectral
[Traefik]: https://traefik.io/
[discovery document]: https://openid.net/specs/openid-connect-discovery-1_0.html
[template]: https://github.com/kritikos-io/templates-dotnet
