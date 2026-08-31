namespace Kritikos.Psyche.Core.Forwarding;

/// <summary>
/// The outcome of parsing a Traefik forward-authentication request.
/// </summary>
/// <param name="Request">The parsed request, or <see langword="null"/> when parsing failed.</param>
/// <param name="Error">
/// The reason parsing failed, or <see cref="ForwardedRequestError.None"/> when it succeeded.
/// </param>
public sealed record ForwardedRequestParseResult(ForwardedRequest? Request, ForwardedRequestError Error)
{
  /// <summary>
  /// Gets a value indicating whether the request was parsed successfully.
  /// </summary>
  public bool IsSuccess => Error == ForwardedRequestError.None && Request is not null;

  /// <summary>
  /// Creates a successful result.
  /// </summary>
  /// <param name="request">The parsed request.</param>
  /// <returns>A successful result wrapping <paramref name="request"/>.</returns>
  public static ForwardedRequestParseResult Success(ForwardedRequest request)
  {
    ArgumentNullException.ThrowIfNull(request);

    return new ForwardedRequestParseResult(request, ForwardedRequestError.None);
  }

  /// <summary>
  /// Creates a failed result.
  /// </summary>
  /// <param name="error">The reason parsing failed.</param>
  /// <returns>A failed result carrying <paramref name="error"/>.</returns>
  public static ForwardedRequestParseResult Failure(ForwardedRequestError error)
    => new(null, error);
}
