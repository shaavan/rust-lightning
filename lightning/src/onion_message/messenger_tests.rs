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
	IgnoringMessageHandler,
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
		IgnoringMessageHandler {},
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

/// Capability negotiation must not enable advertisement before reception is implemented.
#[test]
fn v2_advertisement_is_deferred() {
	let node = messenger(1, pubkey(2));
	assert!(node.provided_init_features(pubkey(2)).supports_onion_messages_v1());
	assert!(!node.provided_init_features(pubkey(2)).supports_onion_messages_v2());
	assert!(!node.provided_node_features().supports_onion_messages_v2());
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
