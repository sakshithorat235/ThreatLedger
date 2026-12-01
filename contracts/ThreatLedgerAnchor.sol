// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ThreatLedgerAnchor
/// @notice Public, append-only registry of ThreatLedger block hashes.
///         Each consortium node periodically anchors its chain tip here. Once
///         anchored, a block hash can never be changed or removed, so a later
///         rewrite of the consortium ledger is detectable by anyone.
contract ThreatLedgerAnchor {
    struct Anchor {
        uint64 height;
        uint64 timestamp;
        address submitter;
    }

    struct Latest {
        bytes32 blockHash;
        uint64 height;
    }

    /// @dev First anchor of each block hash wins; re-anchoring is a no-op revert.
    mapping(bytes32 => Anchor) private anchors;
    mapping(address => Latest) private latestBySubmitter;
    uint256 public anchorCount;

    event Anchored(address indexed submitter, uint64 indexed height, bytes32 indexed blockHash);

    error AlreadyAnchored(bytes32 blockHash);
    error ZeroHash();

    function anchor(bytes32 blockHash, uint64 height) external {
        if (blockHash == bytes32(0)) revert ZeroHash();
        if (anchors[blockHash].timestamp != 0) revert AlreadyAnchored(blockHash);
        anchors[blockHash] = Anchor(height, uint64(block.timestamp), msg.sender);
        if (height >= latestBySubmitter[msg.sender].height) {
            latestBySubmitter[msg.sender] = Latest(blockHash, height);
        }
        anchorCount += 1;
        emit Anchored(msg.sender, height, blockHash);
    }

    function getAnchor(bytes32 blockHash)
        external
        view
        returns (bool exists, uint64 height, uint64 timestamp, address submitter)
    {
        Anchor memory a = anchors[blockHash];
        return (a.timestamp != 0, a.height, a.timestamp, a.submitter);
    }

    function latestOf(address submitter) external view returns (bytes32 blockHash, uint64 height) {
        Latest memory l = latestBySubmitter[submitter];
        return (l.blockHash, l.height);
    }
}
