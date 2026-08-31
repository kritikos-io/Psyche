namespace Kritikos.Psyche.Core.Diagnostics;

using System.Security.Cryptography;
using System.Text;

using Kritikos.Psyche.Core.Forwarding;

using Microsoft.Extensions.Logging;

/// <summary>
/// Every log event emitted by Psyche, and the single choke point for redaction.
/// </summary>
/// <remarks>
/// No template here may carry an <c>Authorization</c> or <c>Cookie</c> header, a raw token, or a
/// session identifier. Subject correlation goes through <see cref="HashSubject"/>, which emits a
/// truncated digest rather than the subject itself.
/// </remarks>
internal static partial class PsycheLog
{
  /// <summary>
  /// Logs rejection of a request that did not arrive from a trusted proxy.
  /// </summary>
  /// <param name="logger">The logger.</param>
  /// <param name="remoteAddress">The remote peer address that was rejected.</param>
  [LoggerMessage(
    EventId = 1001,
    Level = LogLevel.Warning,
    Message = "Rejected forwarded request from untrusted peer {RemoteAddress}.")]
  public static partial void UntrustedPeerRejected(this ILogger logger, string remoteAddress);

  /// <summary>
  /// Logs rejection of a structurally invalid forwarded request.
  /// </summary>
  /// <param name="logger">The logger.</param>
  /// <param name="error">The validation failure that caused the rejection.</param>
  /// <param name="host">The forwarded host, as supplied by the proxy.</param>
  /// <remarks>
  /// The host has not been validated at this point, so it is sanitised before it reaches a log sink.
  /// </remarks>
  public static void ForwardedRequestRejected(this ILogger logger, ForwardedRequestError error, string host)
    => ForwardedRequestRejectedCore(logger, error, Sanitise(host));

  /// <summary>
  /// Logs rejection caused by an absent or malformed <c>group</c> query parameter.
  /// </summary>
  /// <param name="logger">The logger.</param>
  [LoggerMessage(
    EventId = 1003,
    Level = LogLevel.Warning,
    Message = "Rejected forwarded request: the group parameter is absent or malformed.")]
  public static partial void InvalidGroupParameter(this ILogger logger);

  /// <summary>
  /// Logs an authenticated principal being denied because it lacks the required group.
  /// </summary>
  /// <param name="logger">The logger.</param>
  /// <param name="group">The group that was required.</param>
  /// <param name="subject">The raw subject identifier, hashed here rather than by the caller.</param>
  /// <remarks>
  /// The digest is computed only when the event will actually be emitted, so a disabled log level
  /// costs nothing on the deny path.
  /// </remarks>
  public static void AuthorizationDenied(this ILogger logger, string group, string? subject)
  {
    ArgumentNullException.ThrowIfNull(logger);

    if (logger.IsEnabled(LogLevel.Information))
    {
      var subjectHash = HashSubject(subject);
      AuthorizationDeniedCore(logger, group, subjectHash);
    }
  }

  /// <summary>
  /// Logs an interactive sign-in challenge being issued to a browser client.
  /// </summary>
  /// <param name="logger">The logger.</param>
  /// <param name="host">The forwarded host the caller was trying to reach.</param>
  [LoggerMessage(
    EventId = 1005,
    Level = LogLevel.Information,
    Message = "Issued interactive challenge for host {Host}.")]
  public static partial void InteractiveChallengeIssued(this ILogger logger, string host);

  /// <summary>
  /// Logs a bearer challenge being issued to a programmatic client.
  /// </summary>
  /// <param name="logger">The logger.</param>
  /// <param name="host">The forwarded host the caller was trying to reach.</param>
  [LoggerMessage(
    EventId = 1006,
    Level = LogLevel.Information,
    Message = "Issued bearer challenge for host {Host}.")]
  public static partial void BearerChallengeIssued(this ILogger logger, string host);

  /// <summary>
  /// Logs that the data protection key ring is held in memory only, so every restart invalidates
  /// issued cookies.
  /// </summary>
  /// <param name="logger">The logger.</param>
  [LoggerMessage(
    EventId = 1007,
    Level = LogLevel.Warning,
    Message = "The data protection key ring is not persisted; issued cookies will not survive a restart.")]
  public static partial void KeyRingNotPersisted(this ILogger logger);

  /// <summary>
  /// Logs that token audience validation has been switched off.
  /// </summary>
  /// <param name="logger">The logger.</param>
  [LoggerMessage(
    EventId = 1008,
    Level = LogLevel.Warning,
    Message = "Audience validation is disabled; tokens issued for any audience will be accepted.")]
  public static partial void AudienceValidationDisabled(this ILogger logger);

  /// <summary>
  /// Logs rejection of a sign-in return URL that is not an allowed destination.
  /// </summary>
  /// <param name="logger">The logger.</param>
  /// <remarks>
  /// The rejected value is deliberately absent from the template: it is attacker-supplied, and an
  /// open-redirect attempt is fully described by the fact that it was rejected.
  /// </remarks>
  [LoggerMessage(
    EventId = 1009,
    Level = LogLevel.Warning,
    Message = "Rejected a sign-in return URL that is not an allowed destination.")]
  public static partial void ReturnUrlRejected(this ILogger logger);

  /// <summary>
  /// Produces a stable, non-reversible correlation handle for a subject.
  /// </summary>
  /// <param name="subject">The subject identifier, or <see langword="null"/> when unauthenticated.</param>
  /// <returns>The first eight lowercase hex characters of the SHA-256 digest of the subject.</returns>
  public static string HashSubject(string? subject)
  {
    if (string.IsNullOrEmpty(subject))
    {
      return "anonymous";
    }

    var digest = SHA256.HashData(Encoding.UTF8.GetBytes(subject));
    return Convert.ToHexStringLower(digest.AsSpan(0, 4));
  }

  [LoggerMessage(
    EventId = 1002,
    Level = LogLevel.Warning,
    Message = "Rejected forwarded request for host {Host}: {Error}.")]
  private static partial void ForwardedRequestRejectedCore(
    ILogger logger,
    ForwardedRequestError error,
    string host);

  [LoggerMessage(
    EventId = 1004,
    Level = LogLevel.Information,
    Message = "Authorization denied for subject {SubjectHash}: group {Group} is not present.")]
  private static partial void AuthorizationDeniedCore(ILogger logger, string group, string subjectHash);

  private static string Sanitise(string value)
  {
    const int MaxLength = 128;

    if (string.IsNullOrEmpty(value))
    {
      return "(absent)";
    }

    var length = Math.Min(value.Length, MaxLength);
    var buffer = new char[length];

    for (var i = 0; i < length; i++)
    {
      var character = value[i];
      buffer[i] = char.IsControl(character) ? '\uFFFD' : character;
    }

    return new string(buffer);
  }
}
