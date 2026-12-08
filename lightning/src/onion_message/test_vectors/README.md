OMv2 fixtures are copied from `proposals/onion-messages-v2/onion-message-v2-test.json`
in lightning/bolts revision `16609edd72932228b663d58a73ffd988f9cc5cba`:
https://github.com/lightning/bolts/blob/16609edd72932228b663d58a73ffd988f9cc5cba/proposals/onion-messages-v2/onion-message-v2-test.json

`v2-direct.hex` is vector 1, including its wire type and length prefix.
It uses path secret `63` repeated 32 times, onion session secret `03` repeated
32 times, and node secrets `41` (Alice), `42` (Bob), `43` (Carol), `44` (Dave).
Expected bytes come from the proposal's independent Python implementation.

`v2-direct.hex` is also Bob's input in vector 1's `decrypt.hops` section.
`v2-direct-hop-{1,2}.hex` contains the messages processed by Carol and Dave.
`v2-negative-{0,1,2,3}.hex` contains the four negative examples: a changed
payload at Carol, backtracking at Bob, a self loop at Bob, and an invalid
payload length at Bob. They retain the wire type and length prefix.

`v2-max.hex` is vector 3: all eight routing slots, permitted three-hop
cycles, and a 64520-byte end-to-end payload. Per-hop message hashes in the
integration test are copied from the same vector's `decrypt.hops` section.
