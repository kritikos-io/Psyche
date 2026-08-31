namespace Kritikos.Psyche.Core.Diagnostics;

using System.Diagnostics;
using System.Diagnostics.Metrics;

/// <summary>
/// Tracing and metric primitives for the forward-authentication component.
/// </summary>
/// <remarks>
/// Every tag value is drawn from a closed enumeration and is never sourced from a header, claim, or
/// query value, keeping metric cardinality bounded and preventing credential material from leaking
/// into a dimension.
/// </remarks>
public static class PsycheTelemetry
{
  /// <summary>
  /// Name shared by the component's activity source and meter.
  /// </summary>
  public const string Name = "Kritikos.Psyche.ForwardAuth";

  /// <summary>
  /// Name of the activity covering a single forward-authentication decision.
  /// </summary>
  public const string AuthorizeActivityName = "AuthorizeForwardedRequest";

  /// <summary>
  /// Tag carrying the <see cref="Outcome"/> of a decision.
  /// </summary>
  public const string OutcomeTagName = "kritikos.psyche.outcome";

  /// <summary>
  /// Tag carrying the <see cref="Reason"/> behind a decision.
  /// </summary>
  public const string ReasonTagName = "kritikos.psyche.reason";

  /// <summary>
  /// Activity source for the forward-authentication component. Wrap every
  /// <c>StartActivity</c> call in a <c>using</c> so activities are disposed on all paths.
  /// </summary>
  public static readonly ActivitySource ActivitySource = new(Name);

  /// <summary>
  /// Meter for the forward-authentication component.
  /// </summary>
  public static readonly Meter Meter = new(Name);

  private static readonly Counter<long> AuthDecisions = Meter.CreateCounter<long>(
    "psyche_auth_decisions_total",
    unit: "{decision}",
    description: "Forward-authentication decisions, dimensioned by outcome and reason.");

  /// <summary>
  /// Closed set of decisions the forward-authentication endpoint can return.
  /// </summary>
  public enum Outcome
  {
    /// <summary>The request was authorized.</summary>
    Allow,

    /// <summary>The request was rejected outright.</summary>
    Deny,

    /// <summary>The caller was asked to authenticate.</summary>
    Challenge,

    /// <summary>The decision could not be made because of an unexpected failure.</summary>
    Error,
  }

  /// <summary>
  /// Closed set of reasons explaining an <see cref="Outcome"/>.
  /// </summary>
  public enum Reason
  {
    /// <summary>The principal carried the required group.</summary>
    GroupMatched,

    /// <summary>The principal was authenticated but lacked the required group.</summary>
    GroupMissing,

    /// <summary>The <c>group</c> query parameter was absent or malformed.</summary>
    InvalidGroupParameter,

    /// <summary>The request did not originate from a trusted proxy.</summary>
    UntrustedPeer,

    /// <summary>The forwarded request headers were missing or inconsistent.</summary>
    MalformedForwardedRequest,

    /// <summary>No usable credential was presented.</summary>
    Unauthenticated,

    /// <summary>An unhandled failure occurred while deciding.</summary>
    Unexpected,
  }

  /// <summary>
  /// Records a single forward-authentication decision.
  /// </summary>
  /// <param name="outcome">The decision returned to the proxy.</param>
  /// <param name="reason">The reason behind the decision.</param>
  public static void RecordDecision(Outcome outcome, Reason reason)
    => AuthDecisions.Add(
      1,
      new KeyValuePair<string, object?>(OutcomeTagName, ToTagValue(outcome)),
      new KeyValuePair<string, object?>(ReasonTagName, ToTagValue(reason)));

  private static string ToTagValue(Outcome outcome) => outcome switch
  {
    Outcome.Allow => "allow",
    Outcome.Deny => "deny",
    Outcome.Challenge => "challenge",
    Outcome.Error => "error",
    _ => "unknown",
  };

  private static string ToTagValue(Reason reason) => reason switch
  {
    Reason.GroupMatched => "group_matched",
    Reason.GroupMissing => "group_missing",
    Reason.InvalidGroupParameter => "invalid_group_parameter",
    Reason.UntrustedPeer => "untrusted_peer",
    Reason.MalformedForwardedRequest => "malformed_forwarded_request",
    Reason.Unauthenticated => "unauthenticated",
    Reason.Unexpected => "unexpected",
    _ => "unknown",
  };
}
