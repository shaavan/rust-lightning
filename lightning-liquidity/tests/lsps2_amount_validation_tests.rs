// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

#![cfg(all(test, feature = "time"))]

mod common;

use common::{create_service_and_client_nodes, get_lsps_message, LSPSNodes, LiquidityNode};

use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use lightning::ln::functional_test_utils::{
	create_chanmon_cfgs, create_network, create_node_cfgs, create_node_chanmgrs, Node,
};
use lightning::ln::peer_handler::CustomMessageHandler;
use lightning_liquidity::events::LiquidityEvent;
use lightning_liquidity::lsps0::ser::{LSPSDateTime, LSPSRequestId, RawLSPSMessage};
use lightning_liquidity::lsps2::client::LSPS2ClientConfig;
use lightning_liquidity::lsps2::event::{LSPS2ClientEvent, LSPS2ServiceEvent};
use lightning_liquidity::lsps2::msgs::{LSPS2BuyRequest, LSPS2GetInfoResponse};
use lightning_liquidity::lsps2::service::LSPS2ServiceConfig;
use lightning_liquidity::utils::time::DefaultTimeProvider;
use lightning_liquidity::{LiquidityClientConfig, LiquidityServiceConfig};
use lightning_types::amount::LightningAmount;
use serde_json::{json, Value};
use std::sync::Arc;

const PROMISE_SECRET: [u8; 32] = [42; 32];

fn opening_fee_params_json(max_msat: u64) -> Value {
	json!({
		"min_fee_msat": "0",
		"proportional": 0,
		"valid_until": "2035-01-01T00:00:00Z",
		"min_lifetime": 144,
		"max_client_to_self_delay": 144,
		"min_payment_size_msat": "0",
		"max_payment_size_msat": max_msat.to_string(),
		"promise": "",
	})
}

fn sign_opening_fee_params(params: &mut Value, client_id: PublicKey) {
	// Authenticate even oversized amounts so a bad promise cannot mask missing bounds checks.
	let mut hmac = HmacEngine::<Sha256>::new(&PROMISE_SECRET);
	hmac.input(&client_id.serialize());
	hmac.input(&params["min_fee_msat"].as_str().unwrap().parse::<u64>().unwrap().to_be_bytes());
	hmac.input(&(params["proportional"].as_u64().unwrap() as u32).to_be_bytes());
	let valid_until = params["valid_until"].as_str().unwrap().parse::<LSPSDateTime>().unwrap();
	hmac.input(valid_until.to_rfc3339().as_bytes());
	hmac.input(&(params["min_lifetime"].as_u64().unwrap() as u32).to_be_bytes());
	hmac.input(&(params["max_client_to_self_delay"].as_u64().unwrap() as u32).to_be_bytes());
	hmac.input(
		&params["min_payment_size_msat"].as_str().unwrap().parse::<u64>().unwrap().to_be_bytes(),
	);
	hmac.input(
		&params["max_payment_size_msat"].as_str().unwrap().parse::<u64>().unwrap().to_be_bytes(),
	);
	let promise = Hmac::<Sha256>::from_engine(hmac);
	params["promise"] = json!(format!("{promise:x}"));
}

fn setup_nodes<'a, 'b, 'c>(nodes: Vec<Node<'a, 'b, 'c>>) -> LSPSNodes<'a, 'b, 'c> {
	let service_config = LiquidityServiceConfig {
		lsps1_service_config: None,
		lsps2_service_config: Some(LSPS2ServiceConfig { promise_secret: PROMISE_SECRET }),
		lsps5_service_config: None,
		advertise_service: true,
	};
	let client_config = LiquidityClientConfig {
		lsps1_client_config: None,
		lsps2_client_config: Some(LSPS2ClientConfig::default()),
		lsps5_client_config: None,
	};
	create_service_and_client_nodes(
		nodes,
		service_config,
		client_config,
		Arc::new(DefaultTimeProvider),
	)
}

fn check_get_info_response(
	client: &LiquidityNode<'_, '_, '_>, service_id: PublicKey, menu: Value, accepted: bool,
	case: &str,
) {
	let response = json!({"opening_fee_params_menu": menu});
	// Parsing must remain permissive; the handler enforces the monetary bound.
	let expected: LSPS2GetInfoResponse = serde_json::from_value(response.clone()).unwrap();
	let request_id = client
		.liquidity_manager
		.lsps2_client_handler()
		.unwrap()
		.request_opening_params(service_id, None);
	let _request = get_lsps_message!(client, service_id);
	let message = RawLSPSMessage {
		payload: json!({"jsonrpc": "2.0", "id": request_id, "result": response}).to_string(),
	};
	let result = client.liquidity_manager.handle_custom_message(message, service_id);
	assert_eq!(result.is_ok(), accepted, "get_info must enforce MAX_MONEY: {case}");
	match client.liquidity_manager.next_event().unwrap() {
		LiquidityEvent::LSPS2Client(LSPS2ClientEvent::OpeningParametersReady {
			request_id: event_id,
			counterparty_node_id,
			opening_fee_params_menu,
		}) if accepted => {
			assert_eq!(event_id, request_id);
			assert_eq!(counterparty_node_id, service_id);
			assert_eq!(opening_fee_params_menu, expected.opening_fee_params_menu);
		},
		LiquidityEvent::LSPS2Client(LSPS2ClientEvent::GetInfoFailed {
			request_id: event_id,
			counterparty_node_id,
			error,
		}) if !accepted => {
			assert_eq!(event_id, request_id);
			assert_eq!(counterparty_node_id, service_id);
			assert_eq!(error.code, -32603, "{case}");
		},
		event => panic!("Unexpected get_info event for {case}: {event:?}"),
	}
	assert!(client.liquidity_manager.next_event().is_none(), "{case}");
	assert!(client.liquidity_manager.get_and_clear_pending_msg().is_empty(), "{case}");
}

#[test]
fn lsps2_get_info_amount_bounds() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let LSPSNodes { service_node, client_node } = setup_nodes(nodes);
	let service_id = service_node.inner.node.get_our_node_id();
	let max_msat = LightningAmount::MAX_MONEY.to_msat();
	let valid_params = opening_fee_params_json(max_msat);

	for field in ["min_fee_msat", "min_payment_size_msat", "max_payment_size_msat"] {
		for amount in [max_msat, max_msat + 1, u64::MAX] {
			for index in 0..2 {
				let mut menu = json!([valid_params, valid_params]);
				menu[index][field] = json!(amount.to_string());
				let case = format!("menu[{index}].{field} = {amount}");
				check_get_info_response(&client_node, service_id, menu, amount <= max_msat, &case);
				check_get_info_response(
					&client_node,
					service_id,
					json!([valid_params]),
					true,
					"valid parameters after previous response",
				);
			}
		}
	}
}

fn check_buy_request(
	service: &LiquidityNode<'_, '_, '_>, client_id: PublicKey, mut params: Value,
	payment_size_msat: Option<u64>, error_code: Option<i32>, case: &str,
) {
	sign_opening_fee_params(&mut params, client_id);
	let mut request = json!({"opening_fee_params": params});
	if let Some(amount) = payment_size_msat {
		request["payment_size_msat"] = json!(amount.to_string());
	}
	let expected: LSPS2BuyRequest = serde_json::from_value(request.clone()).unwrap();
	let request_id = LSPSRequestId(case.to_string());
	let message = RawLSPSMessage {
		payload: json!({
			"jsonrpc": "2.0", "id": request_id, "method": "lsps2.buy", "params": request,
		})
		.to_string(),
	};
	let result = service.liquidity_manager.handle_custom_message(message, client_id);
	assert_eq!(result.is_ok(), error_code.is_none(), "buy must enforce MAX_MONEY: {case}");
	let handler = service.liquidity_manager.lsps2_service_handler().unwrap();
	if let Some(error_code) = error_code {
		let response = get_lsps_message!(service, client_id);
		let response: Value = serde_json::from_str(&response.payload).unwrap();
		assert_eq!(response["id"], json!(request_id));
		assert_eq!(response["error"]["code"], json!(error_code), "{case}");
		assert!(response.get("result").is_none(), "{case}");
		assert!(
			handler
				.invoice_parameters_generated(&client_id, request_id, 42, 144, true, 42)
				.is_err(),
			"Rejected request must not remain pending: {case}"
		);
	} else {
		match service.liquidity_manager.next_event().unwrap() {
			LiquidityEvent::LSPS2Service(LSPS2ServiceEvent::BuyRequest {
				request_id: event_id,
				counterparty_node_id,
				opening_fee_params,
				payment_size,
			}) => {
				assert_eq!(event_id, request_id);
				assert_eq!(counterparty_node_id, client_id);
				assert_eq!(opening_fee_params, expected.opening_fee_params);
				assert_eq!(payment_size, expected.payment_size);
			},
			event => panic!("Unexpected buy event for {case}: {event:?}"),
		}
		// Complete each request, reusing the fixture channel to avoid accumulating channels.
		handler
			.invoice_parameters_generated(&client_id, request_id.clone(), 42, 144, true, 42)
			.unwrap();
		let response = get_lsps_message!(service, client_id);
		let response: Value = serde_json::from_str(&response.payload).unwrap();
		assert_eq!(response["id"], json!(request_id));
		assert!(response.get("result").is_some(), "{case}");
		assert!(response.get("error").is_none(), "{case}");
	}
	assert!(service.liquidity_manager.next_event().is_none(), "{case}");
	assert!(service.liquidity_manager.get_and_clear_pending_msg().is_empty(), "{case}");
}

#[test]
fn lsps2_buy_opening_fee_amount_bounds() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let LSPSNodes { service_node, client_node } = setup_nodes(nodes);
	let client_id = client_node.inner.node.get_our_node_id();
	let max_msat = LightningAmount::MAX_MONEY.to_msat();
	let valid_params = opening_fee_params_json(max_msat);

	for field in ["min_fee_msat", "min_payment_size_msat", "max_payment_size_msat"] {
		for amount in [max_msat, max_msat + 1, u64::MAX] {
			let mut params = valid_params.clone();
			params[field] = json!(amount.to_string());
			let case = format!("{field} = {amount}");
			check_buy_request(
				&service_node,
				client_id,
				params,
				None,
				(amount > max_msat).then_some(201),
				&case,
			);
			check_buy_request(
				&service_node,
				client_id,
				valid_params.clone(),
				None,
				None,
				&format!("valid parameters after {case}"),
			);
		}
	}
}

#[test]
fn lsps2_buy_payment_size_amount_bounds() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let LSPSNodes { service_node, client_node } = setup_nodes(nodes);
	let client_id = client_node.inner.node.get_our_node_id();
	let max_msat = LightningAmount::MAX_MONEY.to_msat();

	for amount in [max_msat, max_msat + 1, u64::MAX] {
		let max_payment_size = if amount > max_msat { u64::MAX } else { max_msat };
		let case = format!("payment_size_msat = {amount}");
		// The payment bound must be enforced independently of the advertised maximum.
		check_buy_request(
			&service_node,
			client_id,
			opening_fee_params_json(max_payment_size),
			Some(amount),
			(amount > max_msat).then_some(203),
			&case,
		);
		check_buy_request(
			&service_node,
			client_id,
			opening_fee_params_json(max_msat),
			Some(1),
			None,
			&format!("valid payment after {case}"),
		);
	}
}
