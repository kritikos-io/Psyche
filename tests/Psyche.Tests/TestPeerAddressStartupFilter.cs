namespace Kritikos.Psyche.Tests;

using System.Net;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Assigns the connection's remote address before any application middleware observes it, standing in for the
/// Kestrel connection the production host would supply.
/// </summary>
public sealed class TestPeerAddressStartupFilter : IStartupFilter
{
  /// <summary>Request header naming the address the connection should appear to originate from.</summary>
  public const string PeerHeader = "X-Test-Peer";

  private static readonly IPAddress TrustedPeer = IPAddress.Parse("10.0.0.5");

  /// <inheritdoc />
  public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
  {
    ArgumentNullException.ThrowIfNull(next);

    return builder =>
    {
      builder.Use(async (context, continuation) =>
      {
        context.Connection.RemoteIpAddress = ResolvePeer(context.Request);
        await continuation(context);
      });

      next(builder);
    };
  }

  private static IPAddress ResolvePeer(HttpRequest request)
    => request.Headers.TryGetValue(PeerHeader, out var candidate)
      && IPAddress.TryParse(candidate.ToString(), out var address)
        ? address
        : TrustedPeer;
}
