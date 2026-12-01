// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//
//  ResourceAdvertisementRetryTests.swift
//  ReticulumSwiftTests
//
//  An advertised resource the receiver neither requests nor rejects is advertised again and,
//  after MAX_ADV_RETRIES, cancelled (RNS/Resource.py:588-605). Without it the sender waits
//  until the link ends.
//

import XCTest
import CryptoKit
@testable import ReticulumSwift

final class ResourceAdvertisementRetryTests: XCTestCase {

    private actor SendLog {
        private(set) var packets: [Data] = []
        func record(_ data: Data) { packets.append(data) }

        func count(context: UInt8) -> Int {
            packets.filter { (raw: Data) in (try? Packet(from: raw))?.context == context }.count
        }
    }

    /// An active responder link with a session token. Its RTT is 0, so an advertisement times
    /// out after the processing grace alone (1 s).
    private func makeActiveLink() async throws -> Link {
        let identity = Identity()
        let destination = Destination(identity: identity, appName: "test", aspects: ["adv-retry"])
        var requestData = Data()
        requestData.append(Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation)
        requestData.append(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
        requestData.append(IncomingLinkRequest.encodeSignaling(mtu: 500, mode: LinkConstants.MODE_DEFAULT))
        let header = PacketHeader(headerType: .header1,
                                  hasContext: false,
                                  transportType: .broadcast,
                                  destinationType: .single,
                                  packetType: .linkRequest,
                                  hopCount: 0)
        let packet = Packet(header: header, destination: destination.hash, context: 0x00, data: requestData)
        let incoming = try IncomingLinkRequest(data: requestData, packet: packet)
        let link = Link(incomingRequest: incoming, destination: destination, identity: identity)
        try await link.deriveResponderKeys()
        await link._setStateForTesting(.active)
        return link
    }

    private func waitUntil(timeout: TimeInterval, _ condition: () async -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await condition() { return }
            try await Task.sleep(for: .milliseconds(50))
        }
    }

    func testUnansweredAdvertisementIsSentAgain() async throws {
        let log = SendLog()
        let link = try await makeActiveLink()
        await link.setSendCallback { (data: Data) in await log.record(data) }

        let resource = try await link.sendResource(data: Data(repeating: 0x41, count: 300))
        let advertisement = ResourcePacketContext.resourceAdvertisement
        let first = await log.count(context: advertisement)
        XCTAssertEqual(first, 1)

        try await waitUntil(timeout: 3) { await log.count(context: advertisement) > first }

        let sent = await log.count(context: advertisement)
        XCTAssertEqual(sent, 2, "No part request within the timeout: advertise again")
        let state = await resource.state
        XCTAssertEqual(state, .advertised)
        await resource.cancel()
    }

    func testUnansweredAdvertisementIsCancelledAfterRetries() async throws {
        let log = SendLog()
        let link = try await makeActiveLink()
        await link.setSendCallback { (data: Data) in await log.record(data) }

        let resource = try await link.sendResource(data: Data(repeating: 0x42, count: 300))
        // `cancel()` marks the resource failed before it sends the cancel; the slot frees last.
        try await waitUntil(timeout: 9) { await link.outgoingResourceCount == 0 }

        let state = await resource.state
        XCTAssertEqual(state, .failed, "Python cancels after MAX_ADV_RETRIES unanswered re-advertisements")
        let adverts = await log.count(context: ResourcePacketContext.resourceAdvertisement)
        XCTAssertEqual(adverts, 5, "The first advertisement and MAX_ADV_RETRIES (4) more")
        let cancels = await log.count(context: ResourcePacketContext.resourceCancel)
        XCTAssertEqual(cancels, 1, "The receiver is told the resource is gone")
        let outgoing = await link.outgoingResourceCount
        XCTAssertEqual(outgoing, 0, "The link is free for the next resource")
    }

    /// Guard: once the resource leaves ADVERTISED, nothing advertises it again.
    func testCancelledResourceIsNotAdvertisedAgain() async throws {
        let log = SendLog()
        let link = try await makeActiveLink()
        await link.setSendCallback { (data: Data) in await log.record(data) }

        let resource = try await link.sendResource(data: Data(repeating: 0x43, count: 300))
        await resource.cancel()
        try await Task.sleep(for: .milliseconds(2_500))

        let adverts = await log.count(context: ResourcePacketContext.resourceAdvertisement)
        XCTAssertEqual(adverts, 1)
    }
}
