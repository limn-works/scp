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

    // invokeCrossContextSaga: an outlet of another context, from this one,
    // as a saga that blocks until it commits. The caller is the identity ctx
    // is bound to, and the source is ctx itself.
    let saga = try await ctx.outlets.invokeCrossContextSaga(options: InvokeCrossContextSagaOptions(
        target: targetContextId,
        outletId: weather.outletId,
        inputJson: #"{"city":"Rome"}"#,
        assertedNonceHex: freshNonceHex(),
        timestampMs: UInt64(Date().timeIntervalSince1970 * 1000),
        chainDepth: 0
    ))
    print("Saga \(saga.sagaId) committed")

    // invokeCrossContextStreamingSaga: the same call as a stream of chunks.
    let streamed = try await ctx.outlets.invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions(
        target: targetContextId,
        outletId: weather.outletId,
        inputJson: #"{"city":"Oslo"}"#,
        assertedNonceHex: freshNonceHex(),
        timestampMs: UInt64(Date().timeIntervalSince1970 * 1000),
        chainDepth: 0,
        ucanToken: ucanToken,
        estimatedChunkCount: 8
    )).aggregate()
    print("Streamed aggregate: \(streamed.value)")
}

/// 16 random bytes as 32 hex characters, the saga's freshness nonce.
func freshNonceHex() -> String {
    (0 ..< 16).map { _ in String(format: "%02x", UInt8.random(in: 0 ... 255)) }.joined()
}
