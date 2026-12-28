// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2026 Torlando Tech LLC

//
//  Link+Identify.swift
//  ReticulumSwift
//
//  Link extension for peer identity authentication.
//  Allows the initiator to reveal their identity to the remote peer.
//
//  Matches Python RNS Link.py identify() for interoperability.
//

import Foundation
import os.log

private let identifyLogger = Logger(subsystem: "reticulum.module", category: "Link")

// MARK: - Identify Packet Context

/// Packet context values for link identification.
/// NOTE: Use LinkConstants.CONTEXT_LINKIDENTIFY (0xFB) for wire format.
public enum IdentifyPacketContext {
    /// Initiator revealing identity to responder (legacy - use LinkConstants.CONTEXT_LINKIDENTIFY)
    @available(*, deprecated, message: "Use LinkConstants.CONTEXT_LINKIDENTIFY (0xFB) instead")
    public static let linkIdentify: UInt8 = 0x0A
}

// MARK: - Identify Callbacks

/// Protocol for receiving identity notifications on a link.
///
/// Implement this protocol to be notified when the remote peer
/// identifies themselves over an established link.
public protocol IdentifyCallbacks: AnyObject, Sendable {
    /// Called when the remote peer identifies themselves.
    ///
    /// This is called after receiving and validating a LINKIDENTIFY packet
    /// from the remote peer containing their signed identity proof.
    ///
    /// - Parameter identity: The verified identity of the remote peer
    func remoteIdentified(_ identity: Identity) async
}

// MARK: - Link Identify Extension

extension Link {
    /// Reveal identity to remote peer.
    ///
    /// Sends a signed proof of identity over the encrypted link.
    /// Only the link initiator can call identify(); the responder receives
    /// the identification via the IdentifyCallbacks protocol.
    ///
    /// The proof format is:
    /// - public_keys (64 bytes): encryption public key (32) + signing public key (32)
    /// - signature (64 bytes): Ed25519 signature of (link_id + public_keys)
    ///
    /// Total proof size: 128 bytes
    ///
    /// - Parameter identity: An arbitrary Identity to reveal to the remote peer
    ///   (NOT required to match the link's local identity — RNS reveals any
    ///   presented identity; initiator anonymity is preserved until this call).
    /// - Throws: LinkError only on a genuine crypto/send failure. A guard
    ///   failure (non-initiator or non-ACTIVE link) is a SILENT no-op, NOT a
    ///   throw — see below.
    public func identify(identity: Identity) async throws {
        // RNS guard (Link.py:468): `if self.initiator and self.status ==
        // Link.ACTIVE`. Any other state — responder, PENDING/HANDSHAKE, STALE,
        // CLOSED — is a SILENT no-op (no throw, no packet emitted), NOT an error.
        // Backs test_link_identify_on_pending_link_is_noop and makes identify on
        // a non-initiator link harmless. (Use strict `.active`, matching
        // status == ACTIVE, rather than the broader isEstablished which also
        // covers STALE.)
        guard initiator, state == .active else { return }

        guard let send = sendCallback else { return }

        // RNS signs link_id + identity.get_public_key() with the PRESENTED
        // identity (Link.py:469-471). There is intentionally NO check that the
        // identity equals the link's own local identity — identify() may reveal
        // an arbitrary identity. (The former `identity.hash == localIdentity.hash`
        // rejection was a Swift-only restriction; removed — see port-deviations.md.)
        // Build proof: sign(link_id + public_keys)
        let publicKeys = identity.publicKeys // 64 bytes (enc + sig)
        var signedData = linkId
        signedData.append(publicKeys)

        let signature = try identity.sign(signedData)

        // Build packet payload: public_keys + signature (128 bytes total)
        // NO context byte in payload - context goes in wire format
        var proofData = publicKeys
        proofData.append(signature)

        // Encrypt the proof data
        let encrypted = try encrypt(proofData)

        // Build proper RNS packet with context in wire format
        // This matches Python RNS Link.identify() packet structure
        let header = PacketHeader(
            headerType: .header1,
            hasContext: true,
            hasIFAC: false,
            transportType: .broadcast,
            destinationType: .link,
            packetType: .data,
            hopCount: 0
        )

        let packet = Packet(
            header: header,
            destination: linkId,
            transportAddress: nil,
            context: LinkConstants.CONTEXT_LINKIDENTIFY,  // 0xFB in wire format
            data: encrypted
        )

        let packetBytes = packet.encode()
        let linkIdHex = linkId.prefix(8).map { String(format: "%02x", $0) }.joined()
        identifyLogger.info("Sending LINKIDENTIFY packet (\(packetBytes.count, privacy: .public) bytes) for link \(linkIdHex, privacy: .public)")

        try await send(packetBytes)
    }
}
