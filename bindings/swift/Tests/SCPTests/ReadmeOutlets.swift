// The outlets example from `bindings/swift/README.md`, copied byte for byte
// below this header. `ReadmeQuickStartTests` fails when the copy and the
// README block differ, so the README block compiles as written. Edit both
// copies together.

import Foundation
import SCP

/// Reads the context's outlets, then calls the `weather` outlet as a stream,
/// through a session, and from another context.
func callWeather(
    ctx: Context,
    sourceContextId: ContextId,
    targetContextId: ContextId,
    ucanToken: String
) async throws {
    // list and get read the context's registered outlets.
    guard let weather = try await ctx.outlets.list().first(where: { $0.name == "weather" }) else {
        return
    }
    let registration = try await ctx.outlets.get(outletId: weather.outletId)
    print("Registered at: \(registration.registeredAt)")

    // invoke: one stream, drained to its End aggregate.
    let aggregate = try await ctx.outlets.invoke(
        outletId: weather.outletId,
        inputJson: #"{"city":"Berlin"}"#,
        ucanToken: ucanToken
    ).aggregate()
    print("Aggregate: \(aggregate.value)")

    // sessions.open, sessions.invoke, sessions.close: calls through an open session.
    let sessionId = try await ctx.outlets.sessions.open(outletId: weather.outletId, sourceContextId: sourceContextId)
    let output = try await ctx.outlets.sessions.invoke(
        sessionId: sessionId,
        inputJson: #"{"city":"Paris"}"#,
        ucanToken: ucanToken
    )
    print("Session output: \(output)")
    try await ctx.outlets.sessions.close(sessionId: sessionId)

    // invokeCrossContext: an outlet of another context, from this one.
    let crossOutput = try await ctx.outlets.invokeCrossContext(options: InvokeCrossContextOptions(
        target: targetContextId,
        outletId: weather.outletId,
        inputJson: #"{"city":"Rome"}"#,
        ucanToken: ucanToken,
        chainDepth: 0
    ))
    print("Cross-context output: \(crossOutput)")
}
