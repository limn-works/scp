// The outlets example from `bindings/swift/README.md`, copied byte for byte
// below this header. `ReadmeQuickStartTests` fails when the copy and the
// README block differ, so the README block compiles as written. Edit both
// copies together.

import Foundation
import SCP

/// Calls the `forecast` outlet twice: once as a stream, once through a session.
func forecastTwice(ctx: Context, sourceContextId: String, ucanToken: String) async throws -> (Aggregate, String) {
    let input = Data(#"{"city":"Berlin"}"#.utf8)

    // ctx.outlets.invoke opens one stream with no session; aggregate() drains it.
    let stream = ctx.outlets.invoke(outletId: "forecast", input: input, ucanToken: ucanToken)
    let aggregate = try await stream.aggregate()

    // ctx.outlets.sessions.invoke calls through a session that open() returned.
    let session = try await ctx.outlets.sessions.open(outletId: "forecast", sourceContextId: sourceContextId)
    let output = try await ctx.outlets.sessions.invoke(sessionId: session, input: input, ucanToken: ucanToken)
    try await ctx.outlets.sessions.close(sessionId: session)
    return (aggregate, output)
}
