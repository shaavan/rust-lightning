// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Focused checks for onion-message routing, construction, and processing.

use super::*;
use crate::blinded_path::EmptyNodeIdLookUp;
use crate::ln::peer_handler::IgnoringMessageHandler;
use crate::sync::Arc;
use crate::util::test_utils::{pubkey, TestKeysInterface, TestLogger, TestNodeSigner};
use bitcoin::network::Network;

/// Returns independently selectable version support for connection negotiation.
fn features(v1: bool, v2: bool) -> InitFeatures {
	let mut features = InitFeatures::empty();
	if v1 {
		features.set_onion_messages_v1_optional();
	}
	if v2 {
		features.set_onion_messages_v2_optional();
	}
	features
}

/// A controlled router lets tests distinguish router policy from messenger validation.
struct ControlledRouter {
	path: Mutex<OnionMessagePath>,
	peers: Mutex<Vec<PublicKey>>,
}
impl MessageRouter for ControlledRouter {
	fn find_path_v1(
		&self, _: PublicKey, peers: Vec<PublicKey>, _: Destination,
	) -> Result<OnionMessagePath, ()> {
		*self.peers.lock().unwrap() = peers;
		Ok(self.path.lock().unwrap().clone())
	}
	fn find_path_v2(
		&self, _: PublicKey, peers: Vec<PublicKey>, _: PublicKey,
	) -> Result<OnionMessagePath, ()> {
		*self.peers.lock().unwrap() = peers;
		Ok(self.path.lock().unwrap().clone())
	}
	fn create_blinded_paths<T: secp256k1::Signing + secp256k1::Verification>(
		&self, _: PublicKey, _: ReceiveAuthKey, _: MessageContext, _: Vec<MessageForwardNode>,
		_: &Secp256k1<T>,
	) -> Result<Vec<BlindedMessagePath>, ()> {
		Err(())
	}
}

type TestMessenger = OnionMessenger<
	Arc<TestKeysInterface>,
	Arc<TestNodeSigner>,
	Arc<TestLogger>,
	EmptyNodeIdLookUp,
	Arc<ControlledRouter>,
	IgnoringMessageHandler,
	IgnoringMessageHandler,
	IgnoringMessageHandler,
	RecordingHandler,
>;

/// Builds an isolated messenger; tests explicitly connect only the peers they need.
fn messenger(id: u8, destination: PublicKey) -> TestMessenger {
	OnionMessenger::new(
		Arc::new(TestKeysInterface::new(&[id; 32], Network::Testnet)),
		Arc::new(TestNodeSigner::new(SecretKey::from_slice(&[id; 32]).unwrap())),
		Arc::new(TestLogger::new()),
		EmptyNodeIdLookUp {},
		Arc::new(ControlledRouter {
			path: Mutex::new(OnionMessagePath {
				intermediate_nodes: Vec::new(),
				destination: Destination::Node(destination),
				first_node_addresses: Vec::new(),
			}),
			peers: Mutex::new(Vec::new()),
		}),
		IgnoringMessageHandler {},
		IgnoringMessageHandler {},
		IgnoringMessageHandler {},
		RecordingHandler::new(),
	)
}

/// Negotiates features without relying on either node's default advertisement.
fn connect(node: &TestMessenger, peer: PublicKey, v1: bool, v2: bool) {
	node.peer_connected(
		peer,
		&msgs::Init { features: features(v1, v2), networks: None, remote_network_address: None },
		false,
	)
	.unwrap();
}

/// The sender participates in loop checks, and the receiver consumes one routing slot.
#[test]
fn v2_route_boundaries_and_loops() {
	let sender = pubkey(1);
	let hops: Vec<_> = (2..=10).map(pubkey).collect();
	for len in [1, 8] {
		assert_eq!(validate_route_v2(sender, hops[..len].iter()), Ok(()));
	}
	for route in [
		vec![],
		hops.clone(),
		vec![sender],
		vec![hops[0], sender],
		vec![hops[0], hops[0]],
		vec![hops[0], hops[1], hops[0]],
	] {
		assert_eq!(validate_route_v2(sender, route.iter()), Err(SendError::InvalidRoute));
	}
	// A cycle through three distinct nodes does not immediately reverse an edge.
	assert_eq!(validate_route_v2(sender, [hops[0], hops[1], hops[2], hops[0]].iter()), Ok(()));
}

/// A custom router cannot override negotiated support or return a different destination.
#[test]
fn v2_messenger_validates_router_results_and_peer_support() {
	let receiver = pubkey(9);
	let node = messenger(1, receiver);
	connect(&node, pubkey(2), true, false);
	connect(&node, pubkey(3), false, true);
	connect(&node, pubkey(4), true, true);
	assert!(node.find_path_v2(receiver).is_ok());
	let mut peers = node.message_router.peers.lock().unwrap().clone();
	peers.sort();
	let mut expected = vec![pubkey(3), pubkey(4)];
	expected.sort();
	assert_eq!(peers, expected);
	for hops in [
		vec![pubkey(2)],
		vec![pubkey(1)],
		vec![pubkey(3), pubkey(1)],
		vec![pubkey(3), pubkey(3)],
		(2..=9).map(pubkey).collect(),
	] {
		node.message_router.path.lock().unwrap().intermediate_nodes = hops;
		assert_eq!(node.find_path_v2(receiver).err(), Some(SendError::PathNotFound));
	}
	node.message_router.path.lock().unwrap().intermediate_nodes.clear();
	node.message_router.path.lock().unwrap().destination = Destination::Node(pubkey(8));
	assert_eq!(node.find_path_v2(receiver).err(), Some(SendError::PathNotFound));
	let blinded = BlindedMessagePath::one_hop(
		receiver,
		ReceiveAuthKey([42; 32]),
		MessageContext::Custom(vec![]),
		false,
		&*node.entropy_source,
		&node.secp_ctx,
	);
	node.message_router.path.lock().unwrap().destination = Destination::BlindedPath(blinded);
	assert_eq!(node.find_path_v2(receiver).err(), Some(SendError::PathNotFound));
	node.message_router.path.lock().unwrap().destination = Destination::Node(receiver);
	connect(&node, receiver, true, false);
	// A connected destination's negotiated features take precedence over router approval.
	assert_eq!(node.find_path_v2(receiver).err(), Some(SendError::PathNotFound));
	node.peer_disconnected(receiver);
	connect(&node, receiver, true, true);
	assert!(node.find_path_v2(receiver).is_ok());
}

/// Both built-in routers support direct peers without requiring a gossip announcement.
#[test]
fn v2_builtin_routers_require_support_or_reachable_announcement() {
	let logger = Arc::new(TestLogger::new());
	let graph = Arc::new(NetworkGraph::new(Network::Testnet, logger));
	let entropy = Arc::new(TestKeysInterface::new(&[42; 32], Network::Testnet));
	let default = DefaultMessageRouter::new(Arc::clone(&graph), Arc::clone(&entropy));
	let node_ids = NodeIdMessageRouter::new(graph, entropy);
	for found in [
		default.find_path_v2(pubkey(1), vec![pubkey(2)], pubkey(2)),
		node_ids.find_path_v2(pubkey(1), vec![pubkey(2)], pubkey(2)),
	] {
		let path = found.unwrap();
		assert_eq!(path.destination, Destination::Node(pubkey(2)));
		assert!(path.intermediate_nodes.is_empty());
		assert!(path.first_node_addresses.is_empty());
	}
	assert!(default.find_path_v2(pubkey(1), vec![], pubkey(2)).is_err());
	assert!(node_ids.find_path_v2(pubkey(1), vec![], pubkey(2)).is_err());
	assert!(default.find_path_v2(pubkey(1), vec![pubkey(1)], pubkey(1)).is_err());
	assert!(node_ids.find_path_v2(pubkey(1), vec![pubkey(1)], pubkey(1)).is_err());
	// Routers that have not opted in must not accidentally supply an OMv2 route.
	assert!(NullMessageRouter {}.find_path_v2(pubkey(1), vec![], pubkey(2)).is_err());
}

/// Once reception is implemented, both init and node announcements advertise OMv2.
#[test]
fn v2_advertisement_is_enabled_with_receiving() {
	let node = messenger(1, pubkey(2));
	assert!(node.provided_init_features(pubkey(2)).supports_onion_messages_v1());
	assert!(node.provided_init_features(pubkey(2)).supports_onion_messages_v2());
	assert!(node.provided_node_features().supports_onion_messages_v2());
}

/// Gossip-only destinations need both advertised support and an address we can connect to.
#[test]
fn v2_announced_destination_needs_features_and_address() {
	use crate::routing::test_utils::channel_announcement;
	use crate::types::features::ChannelFeatures;
	let graph = Arc::new(NetworkGraph::new(Network::Testnet, Arc::new(TestLogger::new())));
	let secp = Secp256k1::new();
	let channel = channel_announcement(
		&SecretKey::from_slice(&[1; 32]).unwrap(),
		&SecretKey::from_slice(&[2; 32]).unwrap(),
		ChannelFeatures::empty(),
		42,
		&secp,
	);
	graph.update_channel_from_announcement_no_lookup(&channel).unwrap();
	let router = DefaultMessageRouter::new(
		Arc::clone(&graph),
		Arc::new(TestKeysInterface::new(&[42; 32], Network::Testnet)),
	);
	let address = SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: 9735 };
	let mut announcement = msgs::UnsignedNodeAnnouncement {
		features: NodeFeatures::empty(),
		timestamp: 1,
		node_id: NodeId::from_pubkey(&pubkey(2)),
		rgb: [0; 3],
		alias: crate::routing::gossip::NodeAlias([0; 32]),
		addresses: vec![address.clone()],
		excess_address_data: Vec::new(),
		excess_data: Vec::new(),
	};
	graph.update_node_from_unsigned_announcement(&announcement).unwrap();
	assert!(router.find_path_v2(pubkey(1), vec![], pubkey(2)).is_err());
	announcement.timestamp += 1;
	announcement.features.set_onion_messages_v2_optional();
	announcement.addresses.clear();
	graph.update_node_from_unsigned_announcement(&announcement).unwrap();
	assert!(router.find_path_v2(pubkey(1), vec![], pubkey(2)).is_err());
	announcement.timestamp += 1;
	announcement.addresses.push(address.clone());
	graph.update_node_from_unsigned_announcement(&announcement).unwrap();
	let path = router.find_path_v2(pubkey(1), vec![], pubkey(2)).unwrap();
	assert_eq!(path.first_node_addresses, vec![address]);
	assert_eq!(path.destination, Destination::Node(pubkey(2)));

	// The graph provides a usable route, but the peer's live connection can report that
	// it supports neither version. That newer information must override the announced route.
	let mut node = messenger(1, pubkey(2));
	node.intercept_messages_for_offline_peers = true;
	*node.message_router.path.lock().unwrap() = path;
	let instructions =
		MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(pubkey(2)) };
	assert_eq!(
		node.send_onion_message_v1(CustomBytes(vec![42]), instructions.clone()),
		Ok(SendSuccess::BufferedAwaitingConnection(pubkey(2)))
	);
	let queued = crate::util::test_utils::expect_onion_message_v1(
		node.message_recipients.lock().unwrap().get(&pubkey(2)).unwrap().pending_messages()[0]
			.clone(),
	);
	connect(&node, pubkey(2), false, false);
	assert_eq!(node.find_path_v2(pubkey(2)).err(), Some(SendError::PathNotFound));
	assert_eq!(
		node.send_onion_message_v1(CustomBytes(vec![42]), instructions),
		Err(SendError::InvalidFirstHop(pubkey(2)))
	);
	// Negotiating neither version drops the pending V1 message and leaves a connected,
	// empty queue that the peer manager can poll without a panic.
	assert!(node.next_onion_message_for_peer(pubkey(2)).is_none());
	assert_eq!(
		node.enqueue_forwarded_onion_message_v1(
			Some(pubkey(3)),
			NextMessageHop::NodeId(pubkey(2)),
			queued,
			format_args!("")
		),
		Err(SendError::InvalidFirstHop(pubkey(2)))
	);
	// This peer is connected, so neither a connection request nor offline interception applies.
	node.process_pending_events(&|event| -> Result<(), ReplayEvent> {
		panic!("unexpected event for a connected unsupported peer: {:?}", event);
	});
}

/// Raw custom bytes allow size-boundary tests without involving a built-in application protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CustomBytes(Vec<u8>);
impl OnionMessageContents for CustomBytes {
	fn tlv_type(&self) -> u64 {
		4242
	}
	#[cfg(not(c_bindings))]
	fn msg_type(&self) -> &'static str {
		"test bytes"
	}
	#[cfg(c_bindings)]
	fn msg_type(&self) -> String {
		"test bytes".to_owned()
	}
}
impl Writeable for CustomBytes {
	fn write<W: crate::util::ser::Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		w.write_all(&self.0)
	}
}

/// Negotiating V2 alone must not make a peer usable by the existing V1 sender or forwarder.
#[test]
fn v1_queue_is_filtered_by_negotiated_support() {
	let peer = pubkey(2);
	let node = messenger(1, peer);
	let instructions =
		MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(peer) };
	node.send_onion_message_v1(CustomBytes(vec![42]), instructions.clone()).unwrap();
	connect(&node, peer, false, true);
	assert!(node.next_onion_message_for_peer(peer).is_none());
	assert_eq!(
		node.send_onion_message_v1(CustomBytes(vec![42]), instructions.clone()),
		Err(SendError::InvalidFirstHop(peer))
	);
	node.find_path_v1(Destination::Node(peer)).unwrap();
	assert!(node.message_router.peers.lock().unwrap().is_empty());
	node.peer_disconnected(peer);
	node.send_onion_message_v1(CustomBytes(vec![43]), instructions).unwrap();
	connect(&node, peer, true, false);
	// Reconnecting with V1 support preserves the pending V1 message.
	let message = crate::util::test_utils::expect_onion_message_v1(
		node.next_onion_message_for_peer(peer).unwrap(),
	);
	node.peer_disconnected(peer);
	connect(&node, peer, false, true);
	assert_eq!(
		node.forward_onion_message_v1(message, &peer),
		Err(SendError::InvalidFirstHop(peer))
	);
}

/// Supplies exact reference secrets, failing if construction consumes unexpected randomness.
struct FixedEntropy(Mutex<VecDeque<[u8; 32]>>);
impl FixedEntropy {
	/// The constructor requests the route-blinding secret before the onion session secret.
	fn new(path: u8, session: u8) -> Self {
		Self(Mutex::new(vec![[path; 32], [session; 32]].into_iter().collect()))
	}
}
impl EntropySource for FixedEntropy {
	fn get_secure_random_bytes(&self) -> [u8; 32] {
		self.0.lock().unwrap().pop_front().expect("unexpected entropy request")
	}
}

/// Uses the custom TLV type assigned to the proposal's direct-message vector.
#[derive(Debug)]
struct VectorMessage;
impl OnionMessageContents for VectorMessage {
	fn tlv_type(&self) -> u64 {
		65
	}
	#[cfg(not(c_bindings))]
	fn msg_type(&self) -> &'static str {
		"reference message"
	}
	#[cfg(c_bindings)]
	fn msg_type(&self) -> String {
		"reference message".to_owned()
	}
}
impl Writeable for VectorMessage {
	fn write<W: crate::util::ser::Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		w.write_all(b"hello onion messages v2")
	}
}

/// Compare all routing slots, payload layers, and authentication bytes with an independent vector.
#[test]
fn v2_construction_matches_proposal_vector() {
	use bitcoin::hex::FromHex;
	let entropy = FixedEntropy::new(0x63, 3);
	let packet = create_onion_message_packet_v2(
		&entropy,
		&Secp256k1::new(),
		pubkey(0x41),
		&[pubkey(0x42), pubkey(0x43), pubkey(0x44)],
		VectorMessage,
	)
	.unwrap();
	let expected = Vec::<u8>::from_hex(include_str!("test_vectors/v2-direct.hex").trim()).unwrap();
	// PacketV2 excludes the two-byte wire type and the two-byte packet length.
	assert_eq!(packet.encode(), expected[4..]);
	assert!(entropy.0.lock().unwrap().is_empty());
}

/// Each size class must fit its largest custom message and promote the next byte to the next class.
#[test]
fn v2_construction_payload_size_boundaries() {
	for (index, size) in V2_PAYLOAD_LENGTHS.iter().enumerate() {
		// Type 4242 occupies three bytes; the value length occupies one or three bytes.
		let overhead = if index == 0 { 6 } else { 8 };
		let contents = CustomBytes(vec![42; size - overhead]);
		let packet = create_onion_message_packet_v2(
			&FixedEntropy::new(9, 10),
			&Secp256k1::new(),
			pubkey(1),
			&[pubkey(2)],
			contents,
		)
		.unwrap();
		assert_eq!(packet.e2e_payload.len(), *size);
		assert_eq!(packet.serialized_length(), 1 + 33 + 33 + 912 + size + 32);
		let next = create_onion_message_packet_v2(
			&FixedEntropy::new(9, 10),
			&Secp256k1::new(),
			pubkey(1),
			&[pubkey(2)],
			CustomBytes(vec![42; size - overhead + 1]),
		);
		match V2_PAYLOAD_LENGTHS.get(index + 1) {
			Some(next_size) => assert_eq!(next.unwrap().e2e_payload.len(), *next_size),
			None => assert_eq!(next.err(), Some(SendError::TooBigPacket)),
		}
	}
	// Eight hops fill the header exactly, without increasing its size.
	let hops: Vec<_> = (2..=9).map(pubkey).collect();
	let packet = create_onion_message_packet_v2(
		&FixedEntropy::new(9, 10),
		&Secp256k1::new(),
		pubkey(1),
		&hops,
		CustomBytes(vec![]),
	)
	.unwrap();
	assert_eq!(packet.routing_header.len(), 912);
}

/// Controls both serialization passes so failures and changing lengths can be checked.
#[derive(Debug)]
struct TestContents {
	typ: u64,
	lengths: [usize; 2],
	fail_on_write: Option<usize>,
	writes: core::cell::Cell<usize>,
}
impl TestContents {
	/// Starts with the same one-byte contents on both serialization passes.
	fn new(typ: u64) -> Self {
		Self { typ, lengths: [1, 1], fail_on_write: None, writes: core::cell::Cell::new(0) }
	}
}
impl OnionMessageContents for TestContents {
	fn tlv_type(&self) -> u64 {
		self.typ
	}
	#[cfg(not(c_bindings))]
	fn msg_type(&self) -> &'static str {
		"test contents"
	}
	#[cfg(c_bindings)]
	fn msg_type(&self) -> String {
		"test contents".to_owned()
	}
}
impl Writeable for TestContents {
	fn write<W: crate::util::ser::Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		let write_number = self.writes.get() + 1;
		self.writes.set(write_number);
		if self.fail_on_write == Some(write_number) {
			return Err(io::Error::new(io::ErrorKind::InvalidData, "test failure"));
		}
		let len = if write_number == 1 { self.lengths[0] } else { self.lengths[1] };
		w.write_all(&vec![42; len])
	}
}

/// Reject invalid input before drawing secrets or allowing inconsistent serialization into a packet.
#[test]
fn v2_construction_rejects_invalid_inputs() {
	let entropy = FixedEntropy::new(9, 10);
	let secp = Secp256k1::new();
	// Built-in application types are reserved even when supplied through custom contents.
	for typ in [
		64, 66, 68, 70, // Offers
		72, 74, 75540, 75542, 75544, 75546, // Async Payments
		65536, 65538, 65550, // DNS Resolver
	] {
		let contents = TestContents::new(typ);
		assert_eq!(
			create_onion_message_packet_v2(&entropy, &secp, pubkey(1), &[pubkey(2)], contents)
				.err(),
			Some(SendError::InvalidMessage),
			"built-in TLV type {} must be rejected",
			typ
		);
	}
	for (contents, expected) in [
		(TestContents::new(63), SendError::InvalidMessage),
		(
			TestContents { lengths: [64520, 64520], ..TestContents::new(4242) },
			SendError::TooBigPacket,
		),
		(TestContents { lengths: [1, 2], ..TestContents::new(4242) }, SendError::InvalidMessage),
		(TestContents { lengths: [2, 1], ..TestContents::new(4242) }, SendError::InvalidMessage),
		(
			TestContents { fail_on_write: Some(1), ..TestContents::new(4242) },
			SendError::InvalidMessage,
		),
		(
			TestContents { fail_on_write: Some(2), ..TestContents::new(4242) },
			SendError::InvalidMessage,
		),
	] {
		assert_eq!(
			create_onion_message_packet_v2(&entropy, &secp, pubkey(1), &[pubkey(2)], contents)
				.err(),
			Some(expected)
		);
	}
	for route in
		[vec![], vec![pubkey(1)], vec![pubkey(2), pubkey(1)], (2..=10).map(pubkey).collect()]
	{
		assert_eq!(
			create_onion_message_packet_v2(&entropy, &secp, pubkey(1), &route, CustomBytes(vec![]))
				.err(),
			Some(SendError::InvalidRoute)
		);
	}
	assert_eq!(entropy.0.lock().unwrap().len(), 2);
	for (path, session) in [(0, 10), (9, 0)] {
		assert!(matches!(
			create_onion_message_packet_v2(
				&FixedEntropy::new(path, session),
				&secp,
				pubkey(1),
				&[pubkey(2)],
				CustomBytes(vec![])
			),
			Err(SendError::Secp256k1(_))
		));
	}
	// Both odd and even custom types remain valid, including neighbors of reserved types.
	for typ in [65, 4242, 65537, 75541] {
		let contents = TestContents::new(typ);
		assert!(
			create_onion_message_packet_v2(
				&FixedEntropy::new(9, 10),
				&secp,
				pubkey(1),
				&[pubkey(2)],
				contents
			)
			.is_ok(),
			"custom TLV type {} must remain valid",
			typ
		);
	}
}

/// The shared Sphinx extension must preserve V1 output when no additional HMAC input is supplied.
#[test]
fn sphinx_hmac_extension_preserves_v1_and_visits_hops_backwards() {
	let keys = || {
		onion_utils::construct_onion_message_v2_keys(
			&Secp256k1::new(),
			&[pubkey(2), pubkey(3)],
			&SecretKey::from_slice(&[9; 32]).unwrap(),
		)
		.into_iter()
		.map(|(keys, _)| keys)
		.collect()
	};
	let payloads = vec![CustomBytes(vec![1; 16]), CustomBytes(vec![2; 16])];
	let old: PacketV1 =
		onion_utils::construct_onion_message_packet(payloads.clone(), keys(), [42; 32], 1300)
			.unwrap();
	let mut visited = Vec::new();
	let unchanged: PacketV1 = onion_utils::construct_onion_message_packet_with_hmac_data(
		payloads.clone(),
		keys(),
		[42; 32],
		1300,
		|hop, _| visited.push(hop),
	)
	.unwrap();
	assert_eq!(old, unchanged);
	assert_eq!(visited, vec![1, 0]);
	let changed: PacketV1 = onion_utils::construct_onion_message_packet_with_hmac_data(
		payloads.clone(),
		keys(),
		[42; 32],
		1300,
		|_, hmac| hmac.input(&[42]),
	)
	.unwrap();
	assert_ne!(old.hmac, changed.hmac);
	assert!(onion_utils::construct_onion_message_packet::<_, PacketV1>(
		payloads,
		vec![],
		[42; 32],
		1300
	)
	.is_err());
}

/// Makes the wire wrapper without relying on an incoming decoder, which is added later.
fn v2_message(contents: CustomBytes) -> OnionMessageV2 {
	OnionMessageV2 {
		onion_routing_packet: create_onion_message_packet_v2(
			&FixedEntropy::new(9, 10),
			&Secp256k1::new(),
			pubkey(1),
			&[pubkey(2)],
			contents,
		)
		.unwrap(),
	}
}

/// Connection events are drained explicitly so tests can distinguish sending from forwarding.
fn events(node: &TestMessenger) -> Vec<Event> {
	let events = core::cell::RefCell::new(Vec::new());
	node.process_pending_events(&|event| {
		events.borrow_mut().push(event);
		Ok(())
	});
	events.into_inner()
}

/// Type 515 and the bounded packet length must frame exactly the packet bytes.
#[test]
fn v2_wire_encoding_and_rejected_framing() {
	use crate::ln::wire::Encode;
	let message = v2_message(CustomBytes(vec![42]));
	assert_eq!(OnionMessageV2::TYPE, 515);
	let encoded = message.encode();
	assert_eq!(u16::from_be_bytes([encoded[0], encoded[1]]) as usize, encoded.len() - 2);
	assert_eq!(&encoded[2..], &message.onion_routing_packet.encode());
	let mut malformed = message.clone();
	malformed.onion_routing_packet.version = 1;
	assert!(malformed.write(&mut Vec::new()).is_err());
	malformed = message;
	malformed.onion_routing_packet.e2e_payload.pop();
	assert!(malformed.write(&mut Vec::new()).is_err());
	let largest = v2_message(CustomBytes(vec![42; 64512]));
	assert_eq!(largest.serialized_length() + 2, 65535);
}

/// Mixed versions must leave the queue in the order they were accepted.
#[test]
fn v2_sending_preserves_mixed_fifo_and_filters_on_connection() {
	let peer = pubkey(2);
	for (v1, v2) in [(true, false), (false, true), (true, true)] {
		let node = messenger(1, peer);
		let first: OnionMessage = v2_message(CustomBytes(vec![1])).into();
		let last: OnionMessage = v2_message(CustomBytes(vec![3])).into();
		node.enqueue_outbound_onion_message(first.clone(), peer, vec![]).unwrap();
		node.send_onion_message_v1(
			CustomBytes(vec![2]),
			MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(peer) },
		)
		.unwrap();
		node.enqueue_outbound_onion_message(last.clone(), peer, vec![]).unwrap();
		let queued: Vec<_> = node
			.message_recipients
			.lock()
			.unwrap()
			.get(&peer)
			.unwrap()
			.pending_messages()
			.iter()
			.cloned()
			.collect();
		let expected: Vec<_> = queued
			.into_iter()
			.filter(|message| match message {
				OnionMessage::V1(_) => v1,
				OnionMessage::V2(_) => v2,
			})
			.collect();
		connect(&node, peer, v1, v2);
		let actual: Vec<_> =
			core::iter::from_fn(|| node.next_onion_message_for_peer(peer)).collect();
		assert_eq!(actual, expected);
		if v2 {
			assert_eq!(actual.first(), Some(&first));
			assert_eq!(actual.last(), Some(&last));
		}
	}
}

/// An unavailable initial peer requests a connection; unsupported negotiated peers reject sending.
#[test]
fn v2_send_connection_event_and_expiry() {
	let peer = pubkey(2);
	let node = messenger(1, peer);
	let address = SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: 9735 };
	node.message_router.path.lock().unwrap().first_node_addresses.push(address.clone());
	assert_eq!(
		node.send_onion_message_v2(CustomBytes(vec![42]), peer),
		Ok(SendSuccess::BufferedAwaitingConnection(peer))
	);
	assert!(matches!(events(&node).as_slice(), [Event::ConnectionNeeded { node_id, addresses }]
        if *node_id == peer && addresses == &vec![address]));
	for _ in 0..=MAX_TIMER_TICKS {
		node.timer_tick_occurred();
	}
	connect(&node, peer, true, true);
	assert!(node.next_onion_message_for_peer(peer).is_none());
	node.peer_disconnected(peer);
	connect(&node, peer, true, false);
	assert_eq!(
		node.send_onion_message_v2(CustomBytes(vec![42]), peer),
		Err(SendError::PathNotFound)
	);
	// The queue must also reject a version mismatch if the caller bypasses pathfinding.
	assert_eq!(
		node.enqueue_outbound_onion_message(v2_message(CustomBytes(vec![])).into(), peer, vec![]),
		Err(SendError::InvalidFirstHop(peer))
	);
}

/// V1 and V2 consume the same per-peer byte budget, and draining the queue restores capacity.
#[test]
fn v2_shares_buffer_limits_with_v1() {
	let peer = pubkey(2);
	let node = messenger(1, peer);
	connect(&node, peer, true, true);
	let message: OnionMessage = v2_message(CustomBytes(vec![42; 64512])).into();
	let mut count = 0;
	while node.enqueue_outbound_onion_message(message.clone(), peer, vec![]).is_ok() {
		count += 1;
		assert!(count <= 5, "the per-peer budget must bound the queue");
	}
	assert!(count > 0);
	assert_eq!(
		node.send_onion_message_v1(
			CustomBytes(vec![]),
			MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(peer) }
		),
		Err(SendError::BufferFull)
	);
	while node.next_onion_message_for_peer(peer).is_some() {}
	assert_eq!(node.send_onion_message_v2(CustomBytes(vec![]), peer), Ok(SendSuccess::Buffered));
}

/// Records application delivery separately from parsing so relays can be checked for opacity.
struct RecordingHandler {
	deliveries: Mutex<Vec<(CustomBytes, Option<Vec<u8>>, bool)>>,
	parsed_types: Mutex<Vec<u64>>,
	response: Mutex<Option<ResponseInstruction>>,
}
impl RecordingHandler {
	/// Starts without an automatic reply or expected application messages.
	fn new() -> Self {
		Self {
			deliveries: Mutex::new(Vec::new()),
			parsed_types: Mutex::new(Vec::new()),
			response: Mutex::new(None),
		}
	}
}
impl CustomOnionMessageHandler for RecordingHandler {
	type CustomMessage = CustomBytes;
	fn handle_custom_message(
		&self, message: CustomBytes, context: Option<Vec<u8>>, responder: Option<Responder>,
	) -> Option<(CustomBytes, ResponseInstruction)> {
		self.deliveries.lock().unwrap().push((message, context, responder.is_some()));
		self.response
			.lock()
			.unwrap()
			.take()
			.map(|instructions| (CustomBytes(vec![99]), instructions))
	}
	fn read_custom_message<R: io::Read>(
		&self, typ: u64, r: &mut R,
	) -> Result<Option<CustomBytes>, msgs::DecodeError> {
		self.parsed_types.lock().unwrap().push(typ);
		if typ == 65 || typ == 4242 {
			Ok(Some(CustomBytes(crate::io_extras::read_to_end(r)?)))
		} else {
			Ok(None)
		}
	}
	fn release_pending_custom_messages(&self) -> Vec<(CustomBytes, MessageSendInstructions)> {
		Vec::new()
	}
}

/// Reads the proposal's complete wire encoding through the bounded message decoder.
fn reference_message(hex: &str) -> OnionMessageV2 {
	use crate::util::ser::LengthReadable;
	use bitcoin::hex::FromHex;
	let bytes = Vec::<u8>::from_hex(hex.trim()).unwrap();
	assert_eq!(&bytes[..2], &[2, 3]);
	OnionMessageV2::read_from_fixed_length_buffer(&mut &bytes[2..]).unwrap()
}

/// Each hop must reproduce the independently generated message expected by the next hop.
#[test]
fn v2_peeling_matches_proposal_hops() {
	let messages = [
		reference_message(include_str!("test_vectors/v2-direct.hex")),
		reference_message(include_str!("test_vectors/v2-direct-hop-1.hex")),
		reference_message(include_str!("test_vectors/v2-direct-hop-2.hex")),
	];
	for index in 0..3 {
		let id = 0x42 + index as u8;
		let node = messenger(id, pubkey(id + 1));
		let peeled = peel_onion_message_v2(
			&messages[index],
			pubkey(id - 1),
			&node.secp_ctx,
			&node.node_signer,
			&node.custom_handler,
		)
		.unwrap();
		match peeled {
			PeeledOnionV2::Forward(next, message) => {
				assert!(index < 2);
				assert_eq!(next, pubkey(id + 1));
				assert_eq!(message, messages[index + 1]);
				assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
			},
			PeeledOnionV2::Custom(contents) => {
				assert_eq!(index, 2);
				assert_eq!(contents, CustomBytes(b"hello onion messages v2".to_vec()));
			},
		}
	}
}

/// The independently authenticated negative examples must fail before application delivery.
#[test]
fn v2_rejects_proposal_negative_vectors() {
	use crate::util::ser::LengthReadable;
	use bitcoin::hex::FromHex;
	for (fixture, node_id, peer_id) in [
		(include_str!("test_vectors/v2-negative-0.hex"), 0x43, 0x42),
		(include_str!("test_vectors/v2-negative-1.hex"), 0x42, 0x41),
		(include_str!("test_vectors/v2-negative-2.hex"), 0x42, 0x41),
		(include_str!("test_vectors/v2-negative-3.hex"), 0x42, 0x41),
	] {
		let node = messenger(node_id, pubkey(99));
		let bytes = Vec::<u8>::from_hex(fixture.trim()).unwrap();
		if let Ok(message) = OnionMessageV2::read_from_fixed_length_buffer(&mut &bytes[2..]) {
			assert!(peel_onion_message_v2(
				&message,
				pubkey(peer_id),
				&node.secp_ctx,
				&node.node_signer,
				&node.custom_handler
			)
			.is_err());
			node.handle_onion_message_v2(pubkey(peer_id), &message);
		}
		assert!(node.custom_handler.deliveries.lock().unwrap().is_empty());
		assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
		assert!(events(&node).is_empty());
	}
}

/// Header and payload authentication must both be checked before decoding application contents.
#[test]
fn v2_rejects_tampered_packet_fields() {
	let original = v2_message(CustomBytes(vec![42]));
	let node = messenger(2, pubkey(3));
	for field in 0..5 {
		let mut message = original.clone();
		let packet = &mut message.onion_routing_packet;
		match field {
			0 => packet.routing_header[0] ^= 1,
			1 => packet.e2e_payload[0] ^= 1,
			2 => packet.hmac[0] ^= 1,
			3 => packet.path_key = pubkey(99),
			_ => packet.public_key = pubkey(98),
		}
		assert!(peel_onion_message_v2(
			&message,
			pubkey(1),
			&node.secp_ctx,
			&node.node_signer,
			&node.custom_handler
		)
		.is_err());
	}
	assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
}

/// Incoming framing must reject mismatched lengths, unknown versions, and invalid curve points.
#[test]
fn v2_wire_decode_boundaries() {
	use crate::util::ser::LengthReadable;
	for size in V2_PAYLOAD_LENGTHS {
		let mut message = v2_message(CustomBytes(vec![]));
		message.onion_routing_packet.e2e_payload.resize(size, 0);
		let bytes = message.encode();
		assert_eq!(
			OnionMessageV2::read_from_fixed_length_buffer(&mut &bytes[..]).unwrap(),
			message
		);
	}
	let original = v2_message(CustomBytes(vec![])).encode();
	for index in [0, 1, 2, 3, 36] {
		let mut bytes = original.clone();
		bytes[index] = if index == 2 { 1 } else { 0 };
		// Ensure even the high length byte changes, rather than accidentally testing valid input.
		if bytes == original {
			bytes[index] ^= 1;
		}
		assert!(OnionMessageV2::read_from_fixed_length_buffer(&mut &bytes[..]).is_err());
	}
	for len in [0, 1, 2, 68, original.len() - 1] {
		assert!(OnionMessageV2::read_from_fixed_length_buffer(&mut &original[..len]).is_err());
	}
	let mut trailing = original;
	trailing.push(0);
	assert!(OnionMessageV2::read_from_fixed_length_buffer(&mut &trailing[..]).is_err());
}

/// TLV framing, canonical ordering, and the one-application-message rule hold without cryptography.
#[test]
fn v2_payload_parser_enforces_tlv_boundaries() {
	let handler = RecordingHandler::new();
	for bytes in [vec![0, 3, 65, 1, 42, 0, 0], vec![0, 5, 1, 0, 65, 1, 42]] {
		let payload = PayloadV2::read(&mut &bytes[..], &handler).unwrap();
		assert_eq!(payload.message, CustomBytes(vec![42]));
	}
	for bytes in [
		vec![],
		vec![0],
		vec![0, 0],
		vec![0, 4, 65, 2, 42],
		vec![0, 3, 65, 2, 42],
		vec![0, 4, 65, 0, 67, 0],
		vec![0, 4, 65, 0, 65, 0],
		vec![0, 4, 67, 0, 65, 0],
		vec![0, 2, 64, 0],
		vec![0, 2, 66, 0],
		vec![0, 2, 68, 0],
		vec![0, 2, 70, 0],
		vec![0, 2, 67, 0],
		vec![0, 3, 253, 0, 65],
		vec![0, 4, 2, 0, 65, 0],
		vec![0, 10, 65, 255, 255, 255, 255, 255, 255, 255, 255, 255],
	] {
		assert!(PayloadV2::read(&mut &bytes[..], &handler).is_err(), "accepted {:?}", bytes);
	}
}

/// Forwarding cannot open a connection or deliver custom contents at an intermediate node.
#[test]
fn v2_forwarding_requires_connected_supporting_peer() {
	let incoming = reference_message(include_str!("test_vectors/v2-direct.hex"));
	let expected = reference_message(include_str!("test_vectors/v2-direct-hop-1.hex"));
	for support in [None, Some(false), Some(true)] {
		let node = messenger(0x42, pubkey(0x43));
		if let Some(v2) = support {
			connect(&node, pubkey(0x43), true, v2);
		}
		node.handle_onion_message_v2(pubkey(0x41), &incoming);
		match support {
			Some(true) => assert_eq!(
				node.next_onion_message_for_peer(pubkey(0x43)),
				Some(expected.clone().into())
			),
			_ => assert!(node.next_onion_message_for_peer(pubkey(0x43)).is_none()),
		}
		assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
		assert!(node.custom_handler.deliveries.lock().unwrap().is_empty());
		assert!(events(&node).is_empty());
	}
}

/// Direct reception supplies no context or responder and does not queue a returned V1 response.
#[test]
fn v2_custom_delivery_has_no_context_or_automatic_reply() {
	let node = messenger(2, pubkey(1));
	let reply = BlindedMessagePath::one_hop(
		pubkey(1),
		ReceiveAuthKey([42; 32]),
		MessageContext::Custom(vec![]),
		false,
		&*node.entropy_source,
		&node.secp_ctx,
	);
	*node.custom_handler.response.lock().unwrap() = Some(Responder::new(reply).respond());
	node.handle_onion_message_v2(pubkey(1), &v2_message(CustomBytes(vec![42])));
	assert_eq!(
		*node.custom_handler.deliveries.lock().unwrap(),
		vec![(CustomBytes(vec![42]), None, false)]
	);
	assert!(node.message_recipients.lock().unwrap().is_empty());
	assert!(events(&node).is_empty());
}

/// Re-authenticates deliberate final-hop mutations so tests reach checks beyond the outer HMAC.
fn authenticated_final_mutation(
	mutate: impl FnOnce(&mut [u8; V2_HOP_DATA_PLAINTEXT_LEN], &mut Vec<u8>),
) -> OnionMessageV2 {
	let (path, keys, delta) = single_hop_keys();
	let mut message = v2_message(CustomBytes(vec![42]));
	let packet = &mut message.onion_routing_packet;
	ChaCha20::new(Key::new(delta), Nonce::new([0; 12]), 0).apply_keystream(&mut packet.e2e_payload);
	let mut hop_data = [0; V2_HOP_DATA_PLAINTEXT_LEN];
	mutate(&mut hop_data, &mut packet.e2e_payload);
	ChaCha20::new(Key::new(keys.rho), Nonce::new([0; 12]), 0)
		.apply_keystream(&mut packet.routing_header);
	let encrypted = ChaChaPolyWriteAdapter::new(path.rho, &WithoutLength(&hop_data[..])).encode();
	packet.routing_header[..encrypted.len()].copy_from_slice(&encrypted);
	ChaCha20::new(Key::new(keys.rho), Nonce::new([0; 12]), 0)
		.apply_keystream(&mut packet.routing_header);
	ChaCha20::new(Key::new(delta), Nonce::new([0; 12]), 0).apply_keystream(&mut packet.e2e_payload);
	let mut hmac = HmacEngine::<Sha256>::new(&keys.mu);
	hmac.input(&packet.routing_header);
	hmac.input(&packet.e2e_payload);
	packet.hmac = Hmac::from_engine(hmac).to_byte_array();
	message
}

/// An authenticated final slot still needs zero routing padding; an unknown path id grants no context.
#[test]
fn v2_authenticated_final_padding_and_unknown_path_id() {
	let node = messenger(2, pubkey(1));
	let invalid = authenticated_final_mutation(|hop, _| hop[32] = 1);
	assert!(peel_onion_message_v2(
		&invalid,
		pubkey(1),
		&node.secp_ctx,
		&node.node_signer,
		&node.custom_handler
	)
	.is_err());
	let unknown_path = authenticated_final_mutation(|hop, payload| {
		hop[..32].fill(42);
		// End-to-end padding has no application meaning and may contain nonzero bytes.
		*payload.last_mut().unwrap() = 99;
	});
	node.handle_onion_message_v2(pubkey(1), &unknown_path);
	assert_eq!(
		*node.custom_handler.deliveries.lock().unwrap(),
		vec![(CustomBytes(vec![42]), None, false)]
	);
	let builtin = authenticated_final_mutation(|_, payload| {
		payload[..4].copy_from_slice(&[0, 2, 64, 0]);
	});
	node.custom_handler.parsed_types.lock().unwrap().clear();
	node.handle_onion_message_v2(pubkey(1), &builtin);
	assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
	assert_eq!(node.custom_handler.deliveries.lock().unwrap().len(), 1);
}

/// Recognizing only a prefix of a TLV value must not silently discard extra application bytes.
#[test]
fn v2_payload_parser_rejects_partial_custom_reads() {
	struct PrefixHandler;
	impl CustomOnionMessageHandler for PrefixHandler {
		type CustomMessage = CustomBytes;
		fn handle_custom_message(
			&self, _: CustomBytes, _: Option<Vec<u8>>, _: Option<Responder>,
		) -> Option<(CustomBytes, ResponseInstruction)> {
			None
		}
		fn read_custom_message<R: io::Read>(
			&self, _: u64, r: &mut R,
		) -> Result<Option<CustomBytes>, msgs::DecodeError> {
			let mut prefix = [0];
			r.read_exact(&mut prefix)?;
			Ok(Some(CustomBytes(prefix.to_vec())))
		}
		fn release_pending_custom_messages(&self) -> Vec<(CustomBytes, MessageSendInstructions)> {
			vec![]
		}
	}
	assert!(PayloadV2::read(&mut &[0, 4, 65, 2, 42, 43][..], &PrefixHandler).is_err());
	let handler = RecordingHandler::new();
	let oversized_record = [0, 10, 65, 255, 255, 255, 255, 255, 255, 255, 255, 255];
	assert!(PayloadV2::read(&mut &oversized_record[..], &handler).is_err());
	assert!(handler.parsed_types.lock().unwrap().is_empty());
}

/// Reuses the fixed fixture's secrets when crafting authenticated negative cases.
fn single_hop_keys() -> (utils::BlindedNodeKeys, onion_utils::OnionKeys, [u8; 32]) {
	let secp = Secp256k1::new();
	let mut path = utils::construct_blinded_node_keys(
		&secp,
		&[pubkey(2)],
		&SecretKey::from_slice(&[9; 32]).unwrap(),
	);
	let path = path.pop().unwrap();
	let (keys, delta) = onion_utils::construct_onion_message_v2_keys(
		&secp,
		&[path.blinded_node_id],
		&SecretKey::from_slice(&[10; 32]).unwrap(),
	)
	.pop()
	.unwrap();
	(path, keys, delta)
}

/// A valid outer HMAC cannot make an invalid Poly1305 routing-slot tag acceptable.
#[test]
fn v2_routing_slot_authentication_is_required() {
	let node = messenger(2, pubkey(1));
	let (_, keys, _) = single_hop_keys();
	let mut message = v2_message(CustomBytes(vec![42]));
	let packet = &mut message.onion_routing_packet;
	packet.routing_header[81] ^= 1;
	let mut hmac = HmacEngine::<Sha256>::new(&keys.mu);
	hmac.input(&packet.routing_header);
	hmac.input(&packet.e2e_payload);
	packet.hmac = Hmac::from_engine(hmac).to_byte_array();
	assert!(peel_onion_message_v2(
		&message,
		pubkey(1),
		&node.secp_ctx,
		&node.node_signer,
		&node.custom_handler
	)
	.is_err());
	assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
}

/// Forwarding must respect the same per-peer budget as local sends, without connection events.
#[test]
fn v2_forwarding_drops_when_outbound_buffer_is_full() {
	let node = messenger(0x42, pubkey(0x43));
	connect(&node, pubkey(0x43), true, true);
	let message: OnionMessage = v2_message(CustomBytes(vec![42; 64512])).into();
	for _ in 0..5 {
		node.enqueue_outbound_onion_message(message.clone(), pubkey(0x43), vec![]).unwrap();
	}
	let incoming = reference_message(include_str!("test_vectors/v2-direct.hex"));
	node.handle_onion_message_v2(pubkey(0x41), &incoming);
	let queued = node.message_recipients.lock().unwrap();
	assert_eq!(queued.get(&pubkey(0x43)).unwrap().pending_messages().len(), 5);
	drop(queued);
	assert!(events(&node).is_empty());
}

/// Moves queued packets across explicit links, including wire serialization at every hop.
fn deliver_route(nodes: &[TestMessenger], route: &[usize]) {
	use crate::util::ser::LengthReadable;
	for pair in route.windows(2) {
		let from = pair[0];
		let to = pair[1];
		while let Some(message) = nodes[from].next_onion_message_for_peer(pubkey(to as u8 + 1)) {
			match message {
				OnionMessage::V1(message) => {
					let bytes = message.encode();
					let decoded =
						OnionMessageV1::read_from_fixed_length_buffer(&mut &bytes[..]).unwrap();
					nodes[to].handle_onion_message_v1(pubkey(from as u8 + 1), &decoded);
				},
				OnionMessage::V2(message) => {
					let bytes = message.encode();
					assert!(bytes.len() + 2 <= 65535);
					let decoded =
						OnionMessageV2::read_from_fixed_length_buffer(&mut &bytes[..]).unwrap();
					nodes[to].handle_onion_message_v2(pubkey(from as u8 + 1), &decoded);
				},
			}
		}
	}
}

/// Builds only the links on a sender-selected route; repeated nodes reuse the same messenger.
fn network_for_route(route: &[usize]) -> Vec<TestMessenger> {
	let destination = pubkey(*route.last().unwrap() as u8 + 1);
	let nodes: Vec<_> =
		(0..=*route.iter().max().unwrap()).map(|i| messenger(i as u8 + 1, destination)).collect();
	nodes[0].message_router.path.lock().unwrap().intermediate_nodes =
		route[1..route.len() - 1].iter().map(|i| pubkey(*i as u8 + 1)).collect();
	for pair in route.windows(2) {
		connect(&nodes[pair[0]], pubkey(pair[1] as u8 + 1), true, true);
		connect(&nodes[pair[1]], pubkey(pair[0] as u8 + 1), true, true);
	}
	nodes
}

/// Exercise the complete sender-to-handler path at hop and payload boundaries, including cycles.
#[test]
fn v2_end_to_end_routes_and_payload_sizes() {
	for route in [vec![0, 1], vec![0, 1, 2], (0..=8).collect(), vec![0, 1, 2, 3, 1, 2, 3, 1, 4]] {
		for size in [0, 250, 251, 4096, 64512] {
			let nodes = network_for_route(&route);
			let receiver = *route.last().unwrap();
			let contents = CustomBytes(vec![42; size]);
			assert_eq!(
				nodes[0].send_onion_message_v2(contents.clone(), pubkey(receiver as u8 + 1)),
				Ok(SendSuccess::Buffered)
			);
			deliver_route(&nodes, &route);
			for (index, node) in nodes.iter().enumerate() {
				let received = node.custom_handler.deliveries.lock().unwrap();
				if index == receiver {
					assert_eq!(*received, vec![(contents.clone(), None, false)]);
				} else {
					assert!(received.is_empty());
					assert!(node.custom_handler.parsed_types.lock().unwrap().is_empty());
				}
				assert!(node
					.message_recipients
					.lock()
					.unwrap()
					.values()
					.all(|recipient| recipient.pending_messages().is_empty()));
				assert!(events(node).is_empty());
			}
		}
	}
}

/// Both versions remain usable together, and an application can send an explicit V2 response.
#[test]
fn v1_and_v2_coexist_and_v2_reply_is_explicit() {
	let route = vec![0, 1, 2];
	let nodes = network_for_route(&route);
	nodes[0]
		.send_onion_message_v1(
			CustomBytes(vec![1]),
			MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(pubkey(3)) },
		)
		.unwrap();
	nodes[0].send_onion_message_v2(CustomBytes(vec![2]), pubkey(3)).unwrap();
	nodes[0]
		.send_onion_message_v1(
			CustomBytes(vec![3]),
			MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(pubkey(3)) },
		)
		.unwrap();
	deliver_route(&nodes, &route);
	assert_eq!(
		*nodes[2].custom_handler.deliveries.lock().unwrap(),
		vec![
			(CustomBytes(vec![1]), None, false),
			(CustomBytes(vec![2]), None, false),
			(CustomBytes(vec![3]), None, false)
		]
	);
	assert!(nodes[1].custom_handler.deliveries.lock().unwrap().is_empty());
	*nodes[2].message_router.path.lock().unwrap() = OnionMessagePath {
		intermediate_nodes: vec![pubkey(2)],
		destination: Destination::Node(pubkey(1)),
		first_node_addresses: vec![],
	};
	nodes[2].send_onion_message_v2(CustomBytes(vec![4]), pubkey(1)).unwrap();
	deliver_route(&nodes, &[2, 1, 0]);
	assert_eq!(
		*nodes[0].custom_handler.deliveries.lock().unwrap(),
		vec![(CustomBytes(vec![4]), None, false)]
	);
}

/// Pending V2 traffic cannot exhaust the budget reserved for messages to connected peers.
#[test]
fn v2_pending_connection_budget_preserves_connected_capacity() {
	let node = messenger(1, pubkey(2));
	let message: OnionMessage = v2_message(CustomBytes(vec![42; 64512])).into();
	let mut bytes = 0;
	// Reserve valid keys 253 and 254 for the disconnected and connected capacity checks below.
	'fill: for peer in 2..253 {
		for _ in 0..5 {
			match node.enqueue_outbound_onion_message(message.clone(), pubkey(peer), vec![]) {
				Ok(_) => bytes += message.serialized_length(),
				Err(SendError::BufferFull) => break 'fill,
				result => panic!("unexpected enqueue result {:?}", result),
			}
		}
	}
	assert!(bytes >= MAX_PENDING_CONNECTION_BUFFER_SIZE);
	assert!(bytes < MAX_TOTAL_BUFFER_SIZE);
	assert_eq!(
		node.enqueue_outbound_onion_message(message.clone(), pubkey(253), vec![]),
		Err(SendError::BufferFull)
	);
	connect(&node, pubkey(254), true, true);
	assert_eq!(
		node.enqueue_outbound_onion_message(message, pubkey(254), vec![]),
		Ok(SendSuccess::Buffered)
	);
}

/// Independent maximum-size reference output checks eight slots and repeated-node routing together.
#[test]
fn v2_maximum_size_reference_route() {
	use bitcoin::hex::FromHex;
	let mut message = reference_message(include_str!("test_vectors/v2-max.hex"));
	assert_eq!(message.serialized_length() + 2, 65535);
	let ids = [0x42, 0x43, 0x44, 0x42, 0x43, 0x44, 0x42, 0x45];
	let hashes = [
		"3895fdc9b1709f6afceac618ebe308c0e8d73cc3bf17c611cb9b4c30d6d92418",
		"f602a792561ab2e721e59b5c87d6f6014d1ae608e8bd8a2240251bc208d7e95b",
		"70090aa6455f8e7b784014e0039ef56ba225764b8a8cba803ebcf86a8185a11c",
		"410b2cb4dc5cd38b34efbad7df38ecda92e62990230725dc3710f136497ed9b3",
		"8889ac8793ea30aa89164b88e29f90e06a5fbc55037f856a416951b921c3c253",
		"2ea278b5f5db3e67749eb8d91eaab9a0ee195afbed9acef187162760bc7faa01",
		"f70dc1af7af05a5226abbb4384025f4ed0505ea724853d358a889a901746749b",
		"42a3cd379e38f0bd05b7ea7565eb1fc6115ebd3762a949003042283947330d00",
	];
	let mut previous = pubkey(0x41);
	for (index, id) in ids.iter().enumerate() {
		let mut wire = vec![2, 3];
		wire.extend(message.encode());
		assert_eq!(
			Sha256::hash(&wire).to_byte_array().as_slice(),
			Vec::<u8>::from_hex(hashes[index]).unwrap().as_slice()
		);
		let node = messenger(*id, pubkey(99));
		match peel_onion_message_v2(
			&message,
			previous,
			&node.secp_ctx,
			&node.node_signer,
			&node.custom_handler,
		)
		.unwrap()
		{
			PeeledOnionV2::Forward(next, forwarded) => {
				assert!(index < 7);
				assert_eq!(next, pubkey(ids[index + 1]));
				message = forwarded;
			},
			PeeledOnionV2::Custom(contents) => {
				assert_eq!(index, 7);
				assert_eq!(contents, CustomBytes(b"maximum size".to_vec()));
			},
		}
		previous = pubkey(*id);
	}
}
