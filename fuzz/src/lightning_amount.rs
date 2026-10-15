// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

use bitcoin::Amount;
use lightning::types::amount::{AmountConversionError, LightningAmount};

use crate::utils::test_logger;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

fn check_amount(msat: u64) -> LightningAmount {
	let amount = LightningAmount::from_msat(msat);
	let wide = u128::from(msat);
	assert_eq!(amount.to_msat(), msat);
	assert_eq!(u128::from(amount.to_sat_floor()), wide / 1000);
	assert_eq!(u128::from(amount.to_sat_ceil()), (wide + 999) / 1000);
	assert_eq!(u128::from(amount.to_sat_rounded()), (wide + 500) / 1000);
	assert_eq!(amount.to_string(), format!("{} msat", msat));
	assert!(!format!("{:?}", amount).is_empty());

	let cloned = amount.clone();
	assert_eq!(amount, cloned);
	let mut original_hash = DefaultHasher::new();
	let mut cloned_hash = DefaultHasher::new();
	amount.hash(&mut original_hash);
	cloned.hash(&mut cloned_hash);
	assert_eq!(original_hash.finish(), cloned_hash.finish());

	let expected_msat = u64::try_from(wide * 1000).ok();
	assert_eq!(LightningAmount::from_sat(msat).map(|a| a.to_msat()), expected_msat);
	assert_eq!(
		LightningAmount::try_from(Amount::from_sat(msat)).map(|a| a.to_msat()),
		expected_msat.ok_or(AmountConversionError::Overflow)
	);
	if let Some(expected_msat) = expected_msat {
		assert_eq!(LightningAmount::from_sat_unchecked(msat).to_msat(), expected_msat);
	}

	let expected_sat = if wide % 1000 == 0 {
		Ok((wide / 1000) as u64)
	} else {
		Err(AmountConversionError::SubSatoshiPrecision)
	};
	assert_eq!(Amount::try_from(amount).map(|a| a.to_sat()), expected_sat);
	if let Ok(sat) = expected_sat {
		assert_eq!(LightningAmount::try_from(Amount::from_sat(sat)), Ok(amount));
	}
	amount
}

#[inline]
pub fn do_test(data: &[u8]) {
	// Zero-pad short words so even single-byte mutations exercise the APIs.
	let values = data.chunks(8).map(|bytes| {
		let mut word = [0; 8];
		word[..bytes.len()].copy_from_slice(bytes);
		u64::from_le_bytes(word)
	});
	let mut operands = values.clone();
	let lhs = operands.next().unwrap_or(0);
	let rhs = operands.next().unwrap_or(0);
	let scalar = operands.next().unwrap_or(0);
	let a = check_amount(lhs);
	let b = check_amount(rhs);
	check_amount(scalar);
	let x = u128::from(lhs);
	let y = u128::from(rhs);
	let n = u128::from(scalar);

	assert_eq!(a == b, lhs == rhs);
	assert_eq!(a.cmp(&b), lhs.cmp(&rhs));
	assert_eq!(a.partial_cmp(&b), lhs.partial_cmp(&rhs));
	let sum = u64::try_from(x + y).ok();
	let difference = x.checked_sub(y).map(|v| v as u64);
	assert_eq!(a.checked_add(b).map(|v| v.to_msat()), sum);
	assert_eq!(a.checked_sub(b).map(|v| v.to_msat()), difference);
	assert_eq!(a.saturating_sub(b).to_msat(), difference.unwrap_or(0));
	assert_eq!(a.checked_mul(scalar).map(|v| v.to_msat()), u64::try_from(x * n).ok());
	let quotient = if n == 0 { None } else { Some((x / n) as u64) };
	let ceiling = if n == 0 { None } else { Some(((x + n - 1) / n) as u64) };
	assert_eq!(a.checked_div(scalar).map(|v| v.to_msat()), quotient);
	assert_eq!(a.checked_div_ceil(scalar).map(|v| v.to_msat()), ceiling);

	// These APIs document panics for out-of-range inputs. Only call them when the independent
	// reference fits, since the fuzz runners abort on panics, including expected ones.
	if let Some(sum) = sum {
		assert_eq!((a + b).to_msat(), sum);
		assert_eq!(a.unchecked_add(b).to_msat(), sum);
		let mut assigned = a;
		assigned += b;
		assert_eq!(assigned.to_msat(), sum);
	}
	if let Some(difference) = difference {
		assert_eq!((a - b).to_msat(), difference);
		assert_eq!(a.unchecked_sub(b).to_msat(), difference);
		let mut assigned = a;
		assigned -= b;
		assert_eq!(assigned.to_msat(), difference);
	}
	let total: u128 = values.clone().map(u128::from).sum();
	if let Ok(total) = u64::try_from(total) {
		assert_eq!(
			values.map(LightningAmount::from_msat).sum::<LightningAmount>().to_msat(),
			total
		);
	}

	assert_eq!(LightningAmount::default(), LightningAmount::ZERO);
	assert_eq!(LightningAmount::ZERO.to_msat(), 0);
	assert_eq!(LightningAmount::ONE_MSAT.to_msat(), 1);
	assert_eq!(LightningAmount::ONE_SAT.to_msat(), 1000);
	assert_eq!(LightningAmount::ONE_BTC.to_msat(), 100_000_000_000);
	assert_eq!(LightningAmount::MAX_MONEY.to_msat(), Amount::MAX_MONEY.to_sat() * 1000);
	assert_eq!(LightningAmount::MIN, LightningAmount::ZERO);
	assert_eq!(LightningAmount::MAX.to_msat(), u64::MAX);
	for error in [AmountConversionError::Overflow, AmountConversionError::SubSatoshiPrecision] {
		assert_eq!(error.clone(), error);
		assert!(!error.to_string().is_empty());
		assert!(!format!("{:?}", error).is_empty());
	}
}

pub fn lightning_amount_test<Out: test_logger::Output>(data: &[u8], _out: Out) {
	do_test(data);
}

#[no_mangle]
pub extern "C" fn lightning_amount_run(data: *const u8, datalen: usize) {
	do_test(unsafe { std::slice::from_raw_parts(data, datalen) });
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn boundaries() {
		let values = [
			0,
			1,
			499,
			500,
			999,
			1000,
			1001,
			u64::MAX / 1000,
			u64::MAX / 1000 + 1,
			LightningAmount::MAX_MONEY.to_msat() - 1,
			LightningAmount::MAX_MONEY.to_msat(),
			LightningAmount::MAX_MONEY.to_msat() + 1,
			u64::MAX - 999,
			u64::MAX - 1,
			u64::MAX,
		];
		let mut data = [0; 24];
		for a in values {
			for b in values {
				for scalar in values {
					data[..8].copy_from_slice(&a.to_le_bytes());
					data[8..16].copy_from_slice(&b.to_le_bytes());
					data[16..].copy_from_slice(&scalar.to_le_bytes());
					do_test(&data);
				}
			}
		}
		for len in 0..24 {
			do_test(&data[..len]);
		}
		do_test(&[0; 256]);
		do_test(&[1; 256]);
	}
}
