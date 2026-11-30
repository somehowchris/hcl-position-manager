# `hpm-fork-proofs`

Ephemeral Foundry Anvil Ethereum Mainnet and Base real-EOA signed settlement fork proofs (`ADR-003`).

## Core Invariants
- Zero account impersonation or state cheats; the clock moves only through `ChainClock`. `vm.prank`, `anvil_impersonateAccount`, `--auto-impersonate`, `anvil_setBalance` and every other `anvil_*`, `hardhat_*` or `evm_*` method except `evm_increaseTime` and `evm_mine` are permanently banned (`ADR-003` C8).
- Real ECDSA-signed EIP-1559 transactions executed end-to-end against live ephemeral `anvil` nodes via `hpm-exec`.
- Every request reaches the node through the harness's `NodeLink` and names a method of the closed `NodeMethod` set; the clients a proof gets from the harness talk to its loopback gateway, which serves reads, and signed sends only under the harness's `WritePermit`.

## Threat model

The harness is built to withstand accidental interference, and to make it impossible for a proof to use the wrong node, binary, block or method without failing:

- **Parallel tests and port reuse.** The harness talks to a node only after the child's own `Listening on 127.0.0.1:<port>` line. Every request then goes over a fresh connection. After the connect and before the first byte is written, the link checks that the child still holds that listening socket (on Linux, its descriptor still names the socket inode) and has not exited. No connection is reused and no request is retried. The clients the harness hands out talk to a gateway on a loopback port of the test process, at a random path. The gateway refuses everything once the node exits or is retired, and it stops before the node is sent `SIGTERM`.
- **Child crashes.** A node that exits is never replaced without notice. Every later request is refused, and `finish` reports the exit.
- **Cancellation.**
  - A clock advance dropped inside its pair, or before it has shown its gate after the move, is abandoned. The harness retires its link, freezes the node (or kills it when the stop cannot be confirmed) and refuses every later call.
  - Standalone mining uses the same retirement guard until it confirms the requested head.
  - A dropped send still reaches the node and stays unsettled until its receipt is seen. The next writer waits for that receipt; a transaction that never settles freezes the node and retires the harness.
- **Stale files from killed runs.** Checked copies live in a private 0700 root, `$TMPDIR/hpm-fork-proofs-<uid>`. Each copy's lock file is held by its process until the copy is removed. A later qualification removes only copies whose lock is free, and from those only the copy and its lock file.
- **A slow or flaky RPC.**
  - Startup waits per node and source, with the upstream retries of DD-23.
  - Reads fail loudly rather than fall back to another endpoint.
  - A transport failure on a write retires the node, because the write's outcome is unknown.
  - A submitted transaction has `SETTLE_TIMEOUT` to show its receipt.
- **Wrong binary, block or method.**
  - The binary is the pinned build: its digest is compiled in and checked on the copy's open file, which is the file that runs.
  - The block is the pin, checked against the head after spawn. A gate reading must name the block the clock asked about.
  - The method is a `NodeMethod`. Only `ChainClock` sends the two clock RPCs, and handed-out clients send transactions only under the write permit.

It does not defend against a malicious process running as the same user. Such a process can read and write everything the harness can: the private staging root, the copy the node runs, the node's descriptors in `/proc`, its loopback port, and the harness's own source and build. Where it costs little, the harness hardens anyway:

- it refuses a staging root that another user owns or can enter;
- the copy and its directory are read-only;
- on Linux the copy runs from the open file that was hashed;
- the gateway's path is random.

What such a process can still do:

- make the copy writable and rewrite it in place;
- talk to the node's port directly instead of through the gateway;
- take a port the moment it is freed.

Fork execution requires Linux with readable `/proc` listener and descriptor tables. The harness refuses startup when it cannot verify which child owns the listener. Binary qualification can still recheck file identity and digest on platforms that lack descriptor-based execution.
