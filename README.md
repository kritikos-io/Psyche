# Psyche

An ASP.NET Core authentication gateway for [Traefik]'s [ForwardAuth] middleware: Traefik asks Psyche whether a request may proceed, and Psyche answers with an allow, a challenge, or a redirect to an OpenID Connect provider.

> [!NOTE]
> Psyche is in early development. Endpoints, configuration keys, and header names described below are the intended design and will change until the first tagged release.

## How It Works

Traefik forwards the original request's method, headers, and URI to Psyche and interprets the response: **any 2xx means allow**, and every other status — including a `302` — is returned to the client verbatim. Headers listed in `authResponseHeaders` are copied from Psyche's response onto the request that reaches the upstream service.

```mermaid
sequenceDiagram
    participant Client
    participant Traefik
    participant Psyche
    participant IdP as OIDC Provider
    participant Upstream

    Client->>Traefik: GET /media
    Traefik->>Psyche: GET /api/v1/verify (original headers)
    alt Bearer token or valid session
        Psyche->>IdP: Validate against JWKS / discovery metadata
        Psyche-->>Traefik: 204 + identity headers
        Traefik->>Upstream: GET /media + identity headers
    else Browser without a session
        Psyche-->>Traefik: 302 to authorisation endpoint
        Traefik-->>Client: 302 to authorisation endpoint
    else API client without credentials
        Psyche-->>Traefik: 401 ProblemDetails
        Traefik-->>Client: 401 ProblemDetails
    end
```

## Getting Started

1. Run Psyche next to Traefik:

   ```bash
   docker compose up -d psyche
   ```

2. Point a `forwardAuth` middleware at it, declaring which group the protected service requires:

   ```yaml
   http:
     middlewares:
       psyche-media:
         forwardAuth:
           address: "http://psyche:8080/api/v1/verify?group=media"
           trustForwardHeader: true
           authResponseHeaders:
             - X-Forwarded-User
             - X-Forwarded-Email
             - X-Forwarded-Groups
   ```

3. Attach the middleware to a router:

   ```yaml
   labels:
     - "traefik.http.routers.jellyfin.middlewares=psyche-media@file"
   ```

For local development, run the API directly:

```bash
dotnet run --project src/Psyche
```

## Features

- **Pluggable verification per rule** — bearer-token validation for machine-to-machine callers, cookie-backed OIDC sessions with an interactive redirect for browsers, or both on the same route.
- **Provider-agnostic OpenID Connect** — the authority's [discovery document] drives endpoint and JWKS resolution; no provider-specific code paths.
- **Group requirements declared by the caller** — a protected service names the group it requires in its own Traefik middleware definition, so onboarding a new service needs no Psyche redeploy or configuration change.
- **Identity propagation** — resolved subject, email, and group claims are handed back through `authResponseHeaders` for upstream services that consume them.
- **`ProblemDetails` responses** — denials carry [RFC 9457] payloads instead of bare status codes.
- **Configuration through options** — bound and validated with [Kritikos.Extensions.Options], so a malformed configuration fails at startup rather than on the first request.

## Configuration

Every setting binds from `appsettings.json` and is overridable by environment variable using the standard `Section__Key` convention.

| Setting               | Environment variable   | Description                                                                     |
| --------------------- | ---------------------- | ------------------------------------------------------------------------------- |
| `Psyche:Authority`    | `Psyche__Authority`    | OpenID Connect authority whose discovery document is used for validation.       |
| `Psyche:ClientId`     | `Psyche__ClientId`     | Client identifier used for the interactive redirect flow.                       |
| `Psyche:ClientSecret` | `Psyche__ClientSecret` | Client secret for the interactive redirect flow.                                |
| `Psyche:GroupsClaim`  | `Psyche__GroupsClaim`  | Claim inspected for group membership.                                           |
| `Psyche:Rules`        | `Psyche__Rules__0__…`  | Ordered match rules selecting the verification mode per host, path, and method. |

> [!CAUTION]
> Psyche must never be reachable from outside the proxy network. Anything able to call `/api/v1/verify` directly, or to spoof `X-Forwarded-*` headers on the way in, can influence an authorisation decision — keep `trustForwardHeader` meaningful by terminating all external traffic at Traefik.

## Building

The repository follows the [kritikos-io .NET template][template]: artifacts land under `artifacts/`, package versions are centrally managed in `Directory.Packages.props`, and versioning is derived from git history by GitVersion.

```bash
dotnet build Psyche.slnx
dotnet test Psyche.slnx
```

A multi-stage Dockerfile lives in [docker/Dockerfile](./docker/Dockerfile); [compose.sample.yaml](./docker/compose.sample.yaml) shows how its targets are driven. Psyche builds with `RUNTIME_BASE: web`. OpenAPI documents emitted at build time are linted with [Spectral], configured through `.spectral.yaml` at the repository root.

[ForwardAuth]: https://doc.traefik.io/traefik/middlewares/http/forwardauth/
[Kritikos.Extensions.Options]: https://nuget.kritikos.io/packages/Kritikos.Extensions.Options
[RFC 9457]: https://www.rfc-editor.org/rfc/rfc9457
[Spectral]: https://github.com/stoplightio/spectral
[Traefik]: https://traefik.io/
[discovery document]: https://openid.net/specs/openid-connect-discovery-1_0.html
[template]: https://github.com/kritikos-io/templates-dotnet
