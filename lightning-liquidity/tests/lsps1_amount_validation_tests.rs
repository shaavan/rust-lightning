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

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::Amount;
use lightning::ln::functional_test_utils::{
	create_chanmon_cfgs, create_network, create_node_cfgs, create_node_chanmgrs, Node,
};
use lightning::ln::peer_handler::CustomMessageHandler;
use lightning::offers::offer::OfferBuilder;
use lightning_invoice::{Currency, InvoiceBuilder, PaymentHash, PaymentSecret};
use lightning_liquidity::events::LiquidityEvent;
use lightning_liquidity::lsps0::ser::{LSPSRequestId, RawLSPSMessage};
use lightning_liquidity::lsps1::client::LSPS1ClientConfig;
use lightning_liquidity::lsps1::event::{LSPS1ClientEvent, LSPS1ServiceEvent};
use lightning_liquidity::lsps1::msgs::{
	LSPS1CreateOrderResponse, LSPS1Options, LSPS1OrderId, LSPS1PaymentInfo,
};
use lightning_liquidity::lsps1::service::LSPS1ServiceConfig;
use lightning_liquidity::utils::time::DefaultTimeProvider;
use lightning_liquidity::{LiquidityClientConfig, LiquidityServiceConfig};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

fn options_json(max_sat: u64) -> Value {
	json!({
		"min_required_channel_confirmations": 0,
		"min_funding_confirms_within_blocks": 6,
		"supports_zero_channel_reserve": true,
		"max_channel_expiry_blocks": 144,
		"min_initial_client_balance_sat": "0",
		"max_initial_client_balance_sat": max_sat.to_string(),
		"min_initial_lsp_balance_sat": "0",
		"max_initial_lsp_balance_sat": max_sat.to_string(),
		"min_channel_balance_sat": "0",
		"max_channel_balance_sat": max_sat.to_string(),
	})
}

fn order_json(lsp_sat: u64, client_sat: u64) -> Value {
	json!({
		"lsp_balance_sat": lsp_sat.to_string(),
		"client_balance_sat": client_sat.to_string(),
		"required_channel_confirmations": 0,
		"funding_confirms_within_blocks": 6,
		"channel_expiry_blocks": 144,
		"token": null,
		"announce_channel": true,
	})
}

fn payment_json() -> Value {
	let secp_ctx = Secp256k1::new();
	let secret_key = SecretKey::from_slice(&[42; 32]).unwrap();
	let public_key = PublicKey::from_secret_key(&secp_ctx, &secret_key);
	let invoice = InvoiceBuilder::new(Currency::Bitcoin)
		.description("LSPS1 amount validation".to_string())
		.payment_hash(PaymentHash([42; 32]))
		.payment_secret(PaymentSecret([42; 32]))
		.duration_since_epoch(Duration::from_secs(1_700_000_000))
		.min_final_cltv_expiry_delta(18)
		.build_signed(|hash| secp_ctx.sign_ecdsa_recoverable(hash, &secret_key))
		.unwrap();
	let offer = OfferBuilder::new(public_key).build().unwrap();
	assert_eq!(invoice.amount_milli_satoshis(), None);
	assert_eq!(offer.amount(), None);

	// Valid amountless payment requests must not conceal invalid LSPS1 totals.
	json!({
		"bolt11": {
			"state": "EXPECT_PAYMENT",
			"expires_at": "2035-01-01T00:00:00Z",
			"fee_total_sat": "0",
			"order_total_sat": "0",
			"invoice": invoice.to_string(),
		},
		"bolt12": {
			"state": "EXPECT_PAYMENT",
			"expires_at": "2035-01-01T00:00:00Z",
			"fee_total_sat": "0",
			"order_total_sat": "0",
			"offer": offer.to_string(),
		},
		"onchain": {
			"state": "EXPECT_PAYMENT",
			"expires_at": "2035-01-01T00:00:00Z",
			"fee_total_sat": "0",
			"order_total_sat": "0",
			"address": "bc1p5uvtaxzkjwvey2tfy49k5vtqfpjmrgm09cvs88ezyy8h2zv7jhas9tu4yr",
			"min_onchain_payment_confirmations": 1,
			"min_fee_for_0conf": 253,
		},
	})
}

fn setup_nodes<'a, 'b, 'c>(nodes: Vec<Node<'a, 'b, 'c>>) -> LSPSNodes<'a, 'b, 'c> {
	// Deliberately permissive local options ensure oversized requests would otherwise
	// pass the service's checks against its advertised limits.
	let service_config = LiquidityServiceConfig {
		lsps1_service_config: Some(LSPS1ServiceConfig {
			supported_options: serde_json::from_value(options_json(u64::MAX)).unwrap(),
		}),
		lsps2_service_config: None,
		lsps5_service_config: None,
		advertise_service: true,
	};
	let client_config = LiquidityClientConfig {
		lsps1_client_config: Some(LSPS1ClientConfig { max_channel_fees_msat: None }),
		lsps2_client_config: None,
		lsps5_client_config: None,
	};
	create_service_and_client_nodes(
		nodes,
		service_config,
		client_config,
		Arc::new(DefaultTimeProvider),
	)
}

fn check_options_response(
	client: &LiquidityNode<'_, '_, '_>, service_id: PublicKey, options: Value, accepted: bool,
	case: &str,
) {
	// Parsing must remain permissive; reject invalid values when handling the message.
	let expected: LSPS1Options = serde_json::from_value(options.clone()).unwrap();
	let request_id = client
		.liquidity_manager
		.lsps1_client_handler()
		.unwrap()
		.request_supported_options(service_id);
	let _request = get_lsps_message!(client, service_id);
	let response = RawLSPSMessage {
		payload: json!({"jsonrpc": "2.0", "id": request_id, "result": options}).to_string(),
	};
	let result = client.liquidity_manager.handle_custom_message(response, service_id);
	assert_eq!(result.is_ok(), accepted, "get_info must enforce MAX_MONEY: {case}");
	match client.liquidity_manager.next_event().unwrap() {
		LiquidityEvent::LSPS1Client(LSPS1ClientEvent::SupportedOptionsReady {
			request_id: event_id,
			counterparty_node_id,
			supported_options,
		}) if accepted => {
			assert_eq!(event_id, request_id);
			assert_eq!(counterparty_node_id, service_id);
			assert_eq!(supported_options, expected);
		},
		LiquidityEvent::LSPS1Client(LSPS1ClientEvent::SupportedOptionsRequestFailed {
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
fn lsps1_get_info_amount_bounds() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let LSPSNodes { service_node, client_node } = setup_nodes(nodes);
	let service_id = service_node.inner.node.get_our_node_id();
	let max_sat = Amount::MAX_MONEY.to_sat();
	let valid_options = options_json(max_sat);

	for field in [
		"min_initial_client_balance_sat",
		"max_initial_client_balance_sat",
		"min_initial_lsp_balance_sat",
		"max_initial_lsp_balance_sat",
		"min_channel_balance_sat",
		"max_channel_balance_sat",
	] {
		for amount in [max_sat, max_sat + 1, u64::MAX] {
			let mut options = valid_options.clone();
			options[field] = json!(amount.to_string());
			let case = format!("{field} = {amount}");
			check_options_response(&client_node, service_id, options, amount <= max_sat, &case);
			check_options_response(
				&client_node,
				service_id,
				valid_options.clone(),
				true,
				"valid options after previous response",
			);
		}
	}
}

fn check_order_response(
	client: &LiquidityNode<'_, '_, '_>, service_id: PublicKey, response: Value, get_order: bool,
	accepted: bool, case: &str,
) {
	let expected: LSPS1CreateOrderResponse = serde_json::from_value(response.clone()).unwrap();
	let handler = client.liquidity_manager.lsps1_client_handler().unwrap();
	let request_id = if get_order {
		handler.check_order_status(&service_id, LSPS1OrderId("amount-validation".to_string()))
	} else {
		handler.create_order(&service_id, serde_json::from_value(order_json(0, 0)).unwrap(), None)
	};
	let _request = get_lsps_message!(client, service_id);
	let message = RawLSPSMessage {
		payload: json!({"jsonrpc": "2.0", "id": request_id, "result": response}).to_string(),
	};
	let result = client.liquidity_manager.handle_custom_message(message, service_id);
	assert_eq!(result.is_ok(), accepted, "order responses must enforce MAX_MONEY: {case}");
	let event = client.liquidity_manager.next_event().unwrap();
	if accepted {
		assert_eq!(
			matches!(event, LiquidityEvent::LSPS1Client(LSPS1ClientEvent::OrderStatus { .. })),
			get_order,
			"{case}"
		);
	}
	match event {
		LiquidityEvent::LSPS1Client(LSPS1ClientEvent::OrderCreated {
			request_id: event_id,
			counterparty_node_id,
			order_id,
			order,
			payment,
			channel,
		})
		| LiquidityEvent::LSPS1Client(LSPS1ClientEvent::OrderStatus {
			request_id: event_id,
			counterparty_node_id,
			order_id,
			order,
			payment,
			channel,
		}) if accepted => {
			assert_eq!(event_id, request_id);
			assert_eq!(counterparty_node_id, service_id);
			assert_eq!(order_id, expected.order_id);
			assert_eq!(order, expected.order);
			assert_eq!(payment, expected.payment);
			assert_eq!(channel, expected.channel);
		},
		LiquidityEvent::LSPS1Client(LSPS1ClientEvent::OrderRequestFailed {
			request_id: event_id,
			counterparty_node_id,
			error,
		}) if !accepted => {
			assert_eq!(event_id, request_id);
			assert_eq!(counterparty_node_id, service_id);
			assert_eq!(error.code, -32603, "{case}");
		},
		event => panic!("Unexpected order response event for {case}: {event:?}"),
	}
	assert!(client.liquidity_manager.next_event().is_none(), "{case}");
	assert!(client.liquidity_manager.get_and_clear_pending_msg().is_empty(), "{case}");
}

#[test]
fn lsps1_order_response_amount_bounds() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let LSPSNodes { service_node, client_node } = setup_nodes(nodes);
	let service_id = service_node.inner.node.get_our_node_id();
	let max_sat = Amount::MAX_MONEY.to_sat();
	let mut valid_response = order_json(0, 0);
	valid_response["order_id"] = json!("amount-validation");
	valid_response["created_at"] = json!("2025-01-01T00:00:00Z");
	valid_response["order_state"] = json!("CREATED");
	valid_response["payment"] = payment_json();
	valid_response["channel"] = Value::Null;

	for get_order in [false, true] {
		for field in [
			"/lsp_balance_sat",
			"/client_balance_sat",
			"/payment/bolt11/fee_total_sat",
			"/payment/bolt11/order_total_sat",
			"/payment/bolt12/fee_total_sat",
			"/payment/bolt12/order_total_sat",
			"/payment/onchain/fee_total_sat",
			"/payment/onchain/order_total_sat",
		] {
			for amount in [max_sat, max_sat + 1, u64::MAX] {
				let mut response = valid_response.clone();
				*response.pointer_mut(field).unwrap() = json!(amount.to_string());
				let case = format!("get_order={get_order}, {field} = {amount}");
				check_order_response(
					&client_node,
					service_id,
					response,
					get_order,
					amount <= max_sat,
					&case,
				);
				check_order_response(
					&client_node,
					service_id,
					valid_response.clone(),
					get_order,
					true,
					"valid order after previous response",
				);
			}
		}

		let mut response = valid_response.clone();
		response["lsp_balance_sat"] = json!(max_sat.to_string());
		response["client_balance_sat"] = json!("1");
		check_order_response(
			&client_node,
			service_id,
			response,
			get_order,
			false,
			"individually valid balances whose sum exceeds MAX_MONEY",
		);
		check_order_response(
			&client_node,
			service_id,
			valid_response.clone(),
			get_order,
			true,
			"valid order after invalid channel balance",
		);
	}
}

fn check_create_order_request(
	service: &LiquidityNode<'_, '_, '_>, client_id: PublicKey, order: Value,
	payment: &LSPS1PaymentInfo, accepted: bool, case: &str,
) {
	let request_id = LSPSRequestId(case.to_string());
	let message = RawLSPSMessage {
		payload: json!({
			"jsonrpc": "2.0", "id": request_id, "method": "lsps1.create_order", "params": order,
		})
		.to_string(),
	};
	let result = service.liquidity_manager.handle_custom_message(message, client_id);
	assert_eq!(result.is_ok(), accepted, "create_order must enforce MAX_MONEY: {case}");
	let handler = service.liquidity_manager.lsps1_service_handler().unwrap();
	if accepted {
		match service.liquidity_manager.next_event().unwrap() {
			LiquidityEvent::LSPS1Service(LSPS1ServiceEvent::RequestForPaymentDetails {
				request_id: event_id,
				counterparty_node_id,
				order: event_order,
				..
			}) => {
				assert_eq!(event_id, request_id);
				assert_eq!(counterparty_node_id, client_id);
				assert_eq!(event_order, serde_json::from_value(order).unwrap());
			},
			event => panic!("Unexpected create_order event for {case}: {event:?}"),
		}
		handler.send_payment_details(request_id.clone(), client_id, payment.clone()).unwrap();
		let response = get_lsps_message!(service, client_id);
		let response: Value = serde_json::from_str(&response.payload).unwrap();
		assert_eq!(response["id"], json!(request_id));
		assert!(response.get("result").is_some(), "{case}");
		assert!(response.get("error").is_none(), "{case}");
	} else {
		let response = get_lsps_message!(service, client_id);
		let response: Value = serde_json::from_str(&response.payload).unwrap();
		assert_eq!(response["id"], json!(request_id));
		assert_eq!(response["error"]["code"], json!(-32602), "{case}");
		assert!(response.get("result").is_none(), "{case}");
		// Use otherwise valid payment details to prove no rejected request was registered.
		assert!(
			handler.send_payment_details(request_id, client_id, payment.clone()).is_err(),
			"Rejected request must not remain pending: {case}"
		);
	}
	assert!(service.liquidity_manager.next_event().is_none(), "{case}");
	assert!(service.liquidity_manager.get_and_clear_pending_msg().is_empty(), "{case}");
}

#[test]
fn lsps1_create_order_request_amount_bounds() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let LSPSNodes { service_node, client_node } = setup_nodes(nodes);
	let client_id = client_node.inner.node.get_our_node_id();
	let max_sat = Amount::MAX_MONEY.to_sat();
	let mut payment = payment_json();
	// No onchain option: the requests deliberately omit a refund address.
	payment["onchain"] = Value::Null;
	let payment = serde_json::from_value(payment).unwrap();

	for field in ["lsp_balance_sat", "client_balance_sat"] {
		for amount in [max_sat, max_sat + 1, u64::MAX] {
			let mut order = order_json(0, 0);
			order[field] = json!(amount.to_string());
			let case = format!("{field} = {amount}");
			check_create_order_request(
				&service_node,
				client_id,
				order,
				&payment,
				amount <= max_sat,
				&case,
			);
			check_create_order_request(
				&service_node,
				client_id,
				order_json(1, 0),
				&payment,
				true,
				&format!("valid request after {case}"),
			);
		}
	}
	check_create_order_request(
		&service_node,
		client_id,
		order_json(max_sat, 1),
		&payment,
		false,
		"individually valid balances whose sum exceeds MAX_MONEY",
	);
	check_create_order_request(
		&service_node,
		client_id,
		order_json(1, 0),
		&payment,
		true,
		"valid request after invalid channel balance",
	);
}
