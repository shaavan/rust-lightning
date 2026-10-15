// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! A type for representing lightning-specific amounts in millisatoshis.

use core::fmt;
use core::iter::Sum;
use core::ops::{Add, AddAssign, Sub, SubAssign};

/// An amount of money denominated in millisatoshis (msat), the smallest unit used in the Lightning
/// Network.
///
/// While the Bitcoin base layer uses satoshis as its smallest unit, Lightning Network payments
/// can be denominated in millisatoshis (1/1000 of a satoshi), allowing for finer-grained payment
/// amounts.
///
/// This type can represent any [`u64`] number of millisatoshis. Its constructors do not enforce
/// [`Self::MAX_MONEY`]; callers must check that limit when accepting monetary values.
///
/// Arithmetic operators panic on overflow or underflow, including in release builds. Use the
/// `checked_` methods to handle these errors explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LightningAmount {
	msat: u64,
}

impl LightningAmount {
	/// The zero amount.
	pub const ZERO: LightningAmount = LightningAmount { msat: 0 };

	/// Exactly one millisatoshi.
	pub const ONE_MSAT: LightningAmount = LightningAmount { msat: 1 };

	/// Exactly one satoshi.
	pub const ONE_SAT: LightningAmount = LightningAmount { msat: 1000 };

	/// Exactly one bitcoin.
	pub const ONE_BTC: LightningAmount = LightningAmount { msat: 100_000_000_000 };

	/// The maximum Bitcoin supply of 21 million bitcoin, expressed in millisatoshis.
	pub const MAX_MONEY: LightningAmount = LightningAmount { msat: 2_100_000_000_000_000_000 };

	/// The minimum representable amount, equal to [`Self::ZERO`].
	pub const MIN: LightningAmount = Self::ZERO;

	/// The maximum representable amount, which exceeds [`Self::MAX_MONEY`].
	pub const MAX: LightningAmount = LightningAmount { msat: u64::MAX };

	/// Constructs a new [`LightningAmount`] from the given number of millisatoshis.
	pub const fn from_msat(msat: u64) -> Self {
		Self { msat }
	}

	/// Constructs a new [`LightningAmount`] from the given number of satoshis.
	///
	/// Returns `None` if converting to millisatoshis would overflow.
	pub const fn from_sat(sat: u64) -> Option<Self> {
		match sat.checked_mul(1000) {
			Some(msat) => Some(Self { msat }),
			None => None,
		}
	}

	/// Constructs a new [`LightningAmount`] from satoshis without checking for overflow.
	///
	/// On overflow, panics if overflow checks are enabled and wraps otherwise.
	pub const fn from_sat_unchecked(sat: u64) -> Self {
		Self { msat: sat * 1000 }
	}

	/// Returns the amount in millisatoshis.
	pub const fn to_msat(&self) -> u64 {
		self.msat
	}

	/// Returns the amount in satoshis, rounded to the nearest satoshi.
	///
	/// Ties (i.e., exactly 500 sub-satoshi millisatoshis) round up.
	pub const fn to_sat_rounded(&self) -> u64 {
		self.msat / 1000 + (self.msat % 1000 >= 500) as u64
	}

	/// Returns the amount in satoshis, rounded up (ceiling).
	pub const fn to_sat_ceil(&self) -> u64 {
		self.msat.div_ceil(1000)
	}

	/// Returns the amount in satoshis, rounded down (floor).
	pub const fn to_sat_floor(&self) -> u64 {
		self.msat / 1000
	}

	/// Adds two amounts, returning `None` on overflow.
	pub fn checked_add(self, rhs: Self) -> Option<Self> {
		self.msat.checked_add(rhs.msat).map(Self::from_msat)
	}

	/// Subtracts two amounts, returning `None` on underflow.
	pub fn checked_sub(self, rhs: Self) -> Option<Self> {
		self.msat.checked_sub(rhs.msat).map(Self::from_msat)
	}

	/// Multiplies an amount by an integer, returning `None` on overflow.
	pub fn checked_mul(self, rhs: u64) -> Option<Self> {
		self.msat.checked_mul(rhs).map(Self::from_msat)
	}

	/// Divides an amount by an integer, rounding down to whole millisatoshis.
	///
	/// Returns `None` if `rhs` is zero.
	pub fn checked_div(self, rhs: u64) -> Option<Self> {
		self.msat.checked_div(rhs).map(Self::from_msat)
	}

	/// Divides an amount by an integer, rounding up to whole millisatoshis.
	///
	/// Returns `None` if `rhs` is zero.
	pub fn checked_div_ceil(self, rhs: u64) -> Option<Self> {
		match rhs {
			0 => None,
			_ => Some(Self::from_msat(self.msat.div_ceil(rhs))),
		}
	}

	/// Subtracts two amounts, saturating at [`Self::ZERO`] on underflow.
	pub fn saturating_sub(self, rhs: Self) -> Self {
		Self::from_msat(self.msat.saturating_sub(rhs.msat))
	}

	/// Adds two amounts without checking for overflow.
	///
	/// On overflow, panics if overflow checks are enabled and wraps otherwise.
	pub fn unchecked_add(self, rhs: Self) -> Self {
		Self::from_msat(self.msat + rhs.msat)
	}

	/// Subtracts two amounts without checking for underflow.
	///
	/// On underflow, panics if overflow checks are enabled and wraps otherwise.
	pub fn unchecked_sub(self, rhs: Self) -> Self {
		Self::from_msat(self.msat - rhs.msat)
	}
}

/// An error converting between [`bitcoin::Amount`] and [`LightningAmount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountConversionError {
	/// The number of millisatoshis would exceed [`u64::MAX`].
	Overflow,
	/// The amount contains a fraction of a satoshi, which [`bitcoin::Amount`] cannot represent.
	SubSatoshiPrecision,
}

impl fmt::Display for AmountConversionError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Overflow => f.write_str("amount exceeds the maximum number of millisatoshis"),
			Self::SubSatoshiPrecision => f.write_str("amount contains a fraction of a satoshi"),
		}
	}
}

impl TryFrom<bitcoin::Amount> for LightningAmount {
	type Error = AmountConversionError;

	/// Converts satoshis to millisatoshis, returning [`AmountConversionError::Overflow`] if the
	/// result would exceed [`LightningAmount::MAX`].
	fn try_from(amount: bitcoin::Amount) -> Result<Self, Self::Error> {
		Self::from_sat(amount.to_sat()).ok_or(AmountConversionError::Overflow)
	}
}

impl TryFrom<LightningAmount> for bitcoin::Amount {
	type Error = AmountConversionError;

	/// Converts millisatoshis to satoshis without rounding, returning
	/// [`AmountConversionError::SubSatoshiPrecision`] if the amount is not a whole number of satoshis.
	fn try_from(amount: LightningAmount) -> Result<Self, Self::Error> {
		if amount.msat % 1000 != 0 {
			return Err(AmountConversionError::SubSatoshiPrecision);
		}
		Ok(Self::from_sat(amount.to_sat_floor()))
	}
}

impl fmt::Display for LightningAmount {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{} msat", self.msat)
	}
}

impl Add for LightningAmount {
	type Output = Self;

	fn add(self, rhs: Self) -> Self::Output {
		self.checked_add(rhs).expect("LightningAmount addition overflow")
	}
}

impl Sub for LightningAmount {
	type Output = Self;

	fn sub(self, rhs: Self) -> Self::Output {
		self.checked_sub(rhs).expect("LightningAmount subtraction underflow")
	}
}

impl AddAssign for LightningAmount {
	fn add_assign(&mut self, rhs: Self) {
		*self = *self + rhs;
	}
}

impl SubAssign for LightningAmount {
	fn sub_assign(&mut self, rhs: Self) {
		*self = *self - rhs;
	}
}

impl Sum for LightningAmount {
	fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
		iter.fold(Self::ZERO, Add::add)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn from_msat_basic() {
		assert_eq!(LightningAmount::from_msat(0).to_msat(), 0);
		assert_eq!(LightningAmount::from_msat(1).to_msat(), 1);
		assert_eq!(LightningAmount::from_msat(1_000).to_msat(), 1_000);
		assert_eq!(LightningAmount::from_msat(u64::MAX).to_msat(), u64::MAX);
	}

	#[test]
	fn from_sat_basic() {
		assert_eq!(LightningAmount::from_sat(0), Some(LightningAmount::ZERO));
		assert_eq!(LightningAmount::from_sat(1), Some(LightningAmount::ONE_SAT));
		assert_eq!(LightningAmount::from_sat(100).unwrap().to_msat(), 100_000);
	}

	#[test]
	fn from_sat_overflow() {
		let largest_sat = u64::MAX / 1000;
		assert_eq!(LightningAmount::from_sat(largest_sat).unwrap().to_msat(), largest_sat * 1000);
		assert_eq!(LightningAmount::from_sat(largest_sat + 1), None);
		assert_eq!(LightningAmount::from_sat(u64::MAX), None);
	}

	#[test]
	fn unchecked_arithmetic() {
		assert_eq!(LightningAmount::from_sat_unchecked(42).to_msat(), 42_000);
		assert_eq!(
			LightningAmount::ONE_SAT.unchecked_add(LightningAmount::ONE_MSAT).to_msat(),
			1001
		);
		assert_eq!(
			LightningAmount::ONE_SAT.unchecked_sub(LightningAmount::ONE_MSAT).to_msat(),
			999
		);
	}

	#[test]
	#[cfg(debug_assertions)]
	#[should_panic]
	fn from_sat_unchecked_overflow_panics() {
		let _ = LightningAmount::from_sat_unchecked(u64::MAX);
	}

	#[test]
	#[cfg(debug_assertions)]
	#[should_panic]
	fn unchecked_add_overflow_panics() {
		let _ = LightningAmount::MAX.unchecked_add(LightningAmount::ONE_MSAT);
	}

	#[test]
	#[cfg(debug_assertions)]
	#[should_panic]
	fn unchecked_sub_underflow_panics() {
		let _ = LightningAmount::ZERO.unchecked_sub(LightningAmount::ONE_MSAT);
	}

	#[test]
	#[cfg(not(debug_assertions))]
	fn unchecked_arithmetic_wraps() {
		assert_eq!(
			LightningAmount::from_sat_unchecked(u64::MAX).to_msat(),
			u64::MAX.wrapping_mul(1000)
		);
		assert_eq!(
			LightningAmount::MAX.unchecked_add(LightningAmount::ONE_MSAT),
			LightningAmount::ZERO
		);
		assert_eq!(
			LightningAmount::ZERO.unchecked_sub(LightningAmount::ONE_MSAT),
			LightningAmount::MAX
		);
	}

	#[test]
	fn checked_arithmetic() {
		let three = LightningAmount::from_msat(3);
		let two = LightningAmount::from_msat(2);
		assert_eq!(three.checked_add(two), Some(LightningAmount::from_msat(5)));
		assert_eq!(three.checked_sub(two), Some(LightningAmount::ONE_MSAT));
		assert_eq!(two.checked_sub(three), None);
		assert_eq!(LightningAmount::MAX.checked_add(LightningAmount::ONE_MSAT), None);
		assert_eq!(three.checked_mul(2), Some(LightningAmount::from_msat(6)));
		assert_eq!(LightningAmount::MAX.checked_mul(2), None);
		assert_eq!(LightningAmount::MAX.checked_mul(0), Some(LightningAmount::ZERO));
		assert_eq!(three.checked_div(2), Some(LightningAmount::ONE_MSAT));
		assert_eq!(three.checked_div(0), None);
		assert_eq!(three.saturating_sub(two), LightningAmount::ONE_MSAT);
		assert_eq!(two.saturating_sub(three), LightningAmount::ZERO);
	}

	#[test]
	fn checked_div_ceil() {
		for msat in [0, 1, 999, 1000, 1001, u64::MAX] {
			let amount = LightningAmount::from_msat(msat);
			assert_eq!(amount.checked_div_ceil(0), None);
			for divisor in [1, 2, 1000, u64::MAX] {
				let expected = ((msat as u128 + divisor as u128 - 1) / divisor as u128) as u64;
				assert_eq!(
					amount.checked_div_ceil(divisor),
					Some(LightningAmount::from_msat(expected))
				);
			}
		}
	}

	#[test]
	fn to_sat_rounded() {
		assert_eq!(LightningAmount::from_msat(0).to_sat_rounded(), 0);
		assert_eq!(LightningAmount::from_msat(1).to_sat_rounded(), 0);
		assert_eq!(LightningAmount::from_msat(499).to_sat_rounded(), 0);
		assert_eq!(LightningAmount::from_msat(500).to_sat_rounded(), 1);
		assert_eq!(LightningAmount::from_msat(501).to_sat_rounded(), 1);
		assert_eq!(LightningAmount::from_msat(999).to_sat_rounded(), 1);
		assert_eq!(LightningAmount::from_msat(1000).to_sat_rounded(), 1);
		assert_eq!(LightningAmount::from_msat(1499).to_sat_rounded(), 1);
		assert_eq!(LightningAmount::from_msat(1500).to_sat_rounded(), 2);
	}

	#[test]
	fn to_sat_ceil() {
		assert_eq!(LightningAmount::from_msat(0).to_sat_ceil(), 0);
		assert_eq!(LightningAmount::from_msat(1).to_sat_ceil(), 1);
		assert_eq!(LightningAmount::from_msat(999).to_sat_ceil(), 1);
		assert_eq!(LightningAmount::from_msat(1000).to_sat_ceil(), 1);
		assert_eq!(LightningAmount::from_msat(1001).to_sat_ceil(), 2);
	}

	#[test]
	fn to_sat_floor() {
		assert_eq!(LightningAmount::from_msat(0).to_sat_floor(), 0);
		assert_eq!(LightningAmount::from_msat(999).to_sat_floor(), 0);
		assert_eq!(LightningAmount::from_msat(1000).to_sat_floor(), 1);
		assert_eq!(LightningAmount::from_msat(1001).to_sat_floor(), 1);
		assert_eq!(LightningAmount::from_msat(1999).to_sat_floor(), 1);
	}

	#[test]
	fn to_sat_rounded_near_max() {
		for msat in (u64::MAX - 1000)..=u64::MAX {
			let expected = ((msat as u128 + 500) / 1000) as u64;
			assert_eq!(LightningAmount::from_msat(msat).to_sat_rounded(), expected);
		}
	}

	#[test]
	fn to_sat_ceil_near_max() {
		for msat in (u64::MAX - 1000)..=u64::MAX {
			let expected = ((msat as u128 + 999) / 1000) as u64;
			assert_eq!(LightningAmount::from_msat(msat).to_sat_ceil(), expected);
		}
	}

	#[test]
	fn from_bitcoin_amount() {
		for sat in [0, 1, 42, bitcoin::Amount::MAX_MONEY.to_sat(), u64::MAX / 1000] {
			let amount = bitcoin::Amount::from_sat(sat);
			assert_eq!(LightningAmount::try_from(amount).unwrap().to_msat(), sat * 1000);
		}
		for sat in [u64::MAX / 1000 + 1, u64::MAX] {
			assert_eq!(
				LightningAmount::try_from(bitcoin::Amount::from_sat(sat)),
				Err(AmountConversionError::Overflow)
			);
		}
	}

	#[test]
	fn to_bitcoin_amount() {
		for msat in [0, 1000, LightningAmount::MAX_MONEY.to_msat(), u64::MAX / 1000 * 1000] {
			let amount = LightningAmount::from_msat(msat);
			assert_eq!(bitcoin::Amount::try_from(amount).unwrap().to_sat(), msat / 1000);
		}
		for msat in [1, 999, 1001, u64::MAX] {
			assert_eq!(
				bitcoin::Amount::try_from(LightningAmount::from_msat(msat)),
				Err(AmountConversionError::SubSatoshiPrecision)
			);
		}
	}

	#[test]
	fn zero_value() {
		assert_eq!(LightningAmount::ZERO.to_msat(), 0);
		assert_eq!(LightningAmount::ZERO, LightningAmount::from_msat(0));
		assert_eq!(LightningAmount::ZERO, LightningAmount::default());
	}

	#[test]
	fn constants() {
		assert_eq!(LightningAmount::MIN, LightningAmount::ZERO);
		assert_eq!(LightningAmount::MAX.to_msat(), u64::MAX);
		assert_eq!(LightningAmount::ONE_MSAT.to_msat(), 1);
		assert_eq!(LightningAmount::ONE_SAT.to_msat(), 1000);
		assert_eq!(LightningAmount::ONE_BTC.to_msat(), 100_000_000_000);
		assert_eq!(LightningAmount::MAX_MONEY.to_msat(), 2_100_000_000_000_000_000);
		assert_eq!(
			LightningAmount::try_from(bitcoin::Amount::MAX_MONEY),
			Ok(LightningAmount::MAX_MONEY)
		);
	}

	#[test]
	fn display_formatting() {
		assert_eq!(format!("{}", LightningAmount::from_msat(0)), "0 msat");
		assert_eq!(format!("{}", LightningAmount::from_msat(1000)), "1000 msat");
		assert_eq!(format!("{}", LightningAmount::from_msat(42)), "42 msat");
	}

	#[test]
	fn arithmetic_add() {
		let a = LightningAmount::from_msat(100);
		let b = LightningAmount::from_msat(200);
		assert_eq!((a + b).to_msat(), 300);
	}

	#[test]
	fn arithmetic_sub() {
		let a = LightningAmount::from_msat(300);
		let b = LightningAmount::from_msat(100);
		assert_eq!((a - b).to_msat(), 200);
	}

	#[test]
	fn arithmetic_add_assign() {
		let mut a = LightningAmount::from_msat(100);
		a += LightningAmount::from_msat(50);
		assert_eq!(a.to_msat(), 150);
	}

	#[test]
	fn arithmetic_sub_assign() {
		let mut a = LightningAmount::from_msat(100);
		a -= LightningAmount::from_msat(30);
		assert_eq!(a.to_msat(), 70);
	}

	#[test]
	fn sum_iterator() {
		let amounts = vec![
			LightningAmount::from_msat(100),
			LightningAmount::from_msat(200),
			LightningAmount::from_msat(300),
		];
		let total: LightningAmount = amounts.into_iter().sum();
		assert_eq!(total.to_msat(), 600);
	}

	#[test]
	fn sum_empty_iterator() {
		let amounts: Vec<LightningAmount> = vec![];
		let total: LightningAmount = amounts.into_iter().sum();
		assert_eq!(total, LightningAmount::ZERO);
	}

	#[test]
	fn ordering() {
		let a = LightningAmount::from_msat(100);
		let b = LightningAmount::from_msat(200);
		let c = LightningAmount::from_msat(100);
		assert!(a < b);
		assert!(b > a);
		assert_eq!(a, c);
		assert!(a <= c);
		assert!(a >= c);
	}

	#[test]
	#[should_panic]
	fn sub_underflow_panics() {
		let a = LightningAmount::from_msat(100);
		let b = LightningAmount::from_msat(200);
		let _ = a - b;
	}

	#[test]
	#[should_panic]
	fn add_overflow_panics() {
		let a = LightningAmount::from_msat(u64::MAX);
		let b = LightningAmount::from_msat(1);
		let _ = a + b;
	}

	#[test]
	#[should_panic]
	fn add_assign_overflow_panics() {
		let mut amount = LightningAmount::from_msat(u64::MAX);
		amount += LightningAmount::from_msat(1);
	}

	#[test]
	#[should_panic]
	fn sub_assign_underflow_panics() {
		let mut amount = LightningAmount::ZERO;
		amount -= LightningAmount::from_msat(1);
	}

	#[test]
	#[should_panic]
	fn sum_overflow_panics() {
		let amounts = [LightningAmount::from_msat(u64::MAX), LightningAmount::from_msat(1)];
		let _: LightningAmount = amounts.into_iter().sum();
	}
}
