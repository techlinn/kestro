use std::f64::consts::LN_2;

use iced_x86::{Instruction, Mnemonic};

use super::{BIAS, EXPONENT, Ext80, Rounding, SIGN_BIT};
use crate::analysis::emulator::machine::Machine;

const LOG2_TEN: Ext80 = Ext80 {
    mantissa: 0xD49A_784B_CD1B_8AFE,
    sign_exponent: 0x4000,
};
const LOG2_E: Ext80 = Ext80 {
    mantissa: 0xB8AA_3B29_5C17_F0BC,
    sign_exponent: 0x3FFF,
};
const LOG10_TWO: Ext80 = Ext80 {
    mantissa: 0x9A20_9A84_FBCF_F799,
    sign_exponent: 0x3FFD,
};
const LN_TWO: Ext80 = Ext80 {
    mantissa: 0xB172_17F7_D1CF_79AC,
    sign_exponent: 0x3FFE,
};
// trigonometry leaves operands of 2^63 and up alone and sets C2
const REDUCTION_LIMIT: f64 = 9_223_372_036_854_775_808.0;
const DOUBLE_DIGITS: i32 = 53;
const INTEGER_DIGITS: i32 = 63;

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        mnemonic,
        M::Fsin
            | M::Fcos
            | M::Fsincos
            | M::Fptan
            | M::Fpatan
            | M::F2xm1
            | M::Fyl2x
            | M::Fyl2xp1
            | M::Frndint
            | M::Fscale
            | M::Fprem
            | M::Fxtract
            | M::Fxam
            | M::Fldl2e
            | M::Fldl2t
            | M::Fldlg2
            | M::Fldln2
    )
}

fn approximate(machine: &mut Machine<'_>, value: f64, exact: bool) -> Option<Ext80> {
    let settled = machine.fpu.settle(exact.then_some(value), value)?;
    Ext80::from_f64(settled)
}

fn constant(machine: &mut Machine<'_>, value: Ext80) -> Option<()> {
    (machine.fpu.rounding() == Rounding::Nearest).then_some(())?;
    machine.fpu.push(value)
}

fn trigonometry(machine: &mut Machine<'_>, mnemonic: Mnemonic) -> Option<()> {
    let top = machine.fpu.get(0)?;
    let x = machine.fpu.double(top)?;
    machine.fpu.codes[2] = x.abs() >= REDUCTION_LIMIT;
    if machine.fpu.codes[2] {
        return Some(());
    }
    let (first, pushed) = match mnemonic {
        Mnemonic::Fsin => (x.sin(), None),
        Mnemonic::Fcos => (x.cos(), None),
        Mnemonic::Fsincos => (x.sin(), Some(approximate(machine, x.cos(), top.is_zero())?)),
        _ => (x.tan(), Some(Ext80::ONE)),
    };
    let first = approximate(machine, first, top.is_zero())?;
    machine.fpu.set(0, first);
    match pushed {
        Some(value) => machine.fpu.push(value),
        None => Some(()),
    }
}

fn two_operands(machine: &mut Machine<'_>, mnemonic: Mnemonic) -> Option<()> {
    let (x, y) = (machine.fpu.get(0)?, machine.fpu.get(1)?);
    let (x, y) = (machine.fpu.double(x)?, machine.fpu.double(y)?);
    let value = match mnemonic {
        Mnemonic::Fpatan => y.atan2(x),
        Mnemonic::Fyl2x => y * x.log2(),
        _ => y * x.ln_1p() / LN_2,
    };
    let exact = match mnemonic {
        Mnemonic::Fpatan => super::is_zero_float(y) && x.is_sign_positive(),
        Mnemonic::Fyl2x => x.to_bits() == 1f64.to_bits(),
        _ => super::is_zero_float(x),
    };
    let result = approximate(machine, value, exact)?;
    machine.fpu.set(1, result);
    machine.fpu.pop()
}

fn round_to_integer(machine: &mut Machine<'_>) -> Option<()> {
    let top = machine.fpu.get(0)?;
    if top.is_zero() || top.exponent() - BIAS >= INTEGER_DIGITS {
        return Some(());
    }
    let whole = i64::try_from(top.to_integer(machine.fpu.rounding())?).ok()?;
    let rounded = match whole {
        0 => Ext80 {
            mantissa: 0,
            sign_exponent: top.sign_exponent & SIGN_BIT,
        },
        _ => Ext80::from_integer(whole)?,
    };
    machine.fpu.precision |= !top.is_whole();
    machine.fpu.set(0, rounded);
    Some(())
}

fn scale(machine: &mut Machine<'_>) -> Option<()> {
    let top = machine.fpu.get(0)?;
    let power = machine.fpu.get(1)?.to_integer(Rounding::Zero)?;
    if top.is_zero() {
        return Some(());
    }
    top.is_normal().then_some(())?;
    let exponent = i128::from(top.exponent()) + power;
    (1..i128::from(EXPONENT))
        .contains(&exponent)
        .then_some(())?;
    let sign = top.sign_exponent & SIGN_BIT;
    machine.fpu.set(
        0,
        Ext80 {
            mantissa: top.mantissa,
            sign_exponent: sign | u16::try_from(exponent).ok()?,
        },
    );
    Some(())
}

fn partial_remainder(machine: &mut Machine<'_>) -> Option<()> {
    let (top, divisor) = (machine.fpu.get(0)?, machine.fpu.get(1)?);
    (top.is_normal() && divisor.is_normal()).then_some(())?;
    (top.exponent() - divisor.exponent() < DOUBLE_DIGITS).then_some(())?;
    let (a, b) = (top.to_f64()?, divisor.to_f64()?);
    let remainder = a % b;
    let quotient = Ext80::from_f64((a - remainder) / b)?.to_integer(Rounding::Zero)?;
    let bit = |index: u32| (quotient.unsigned_abs() >> index) & 1 == 1;
    machine.fpu.codes = [bit(2), bit(0), false, bit(1)];
    machine.fpu.set(0, Ext80::from_f64(remainder)?);
    Some(())
}

fn extract(machine: &mut Machine<'_>) -> Option<()> {
    let top = machine.fpu.get(0)?;
    top.is_normal().then_some(())?;
    let significand = Ext80 {
        mantissa: top.mantissa,
        sign_exponent: (top.sign_exponent & SIGN_BIT) | u16::try_from(BIAS).ok()?,
    };
    let exponent = Ext80::from_integer(i64::from(top.exponent() - BIAS))?;
    machine.fpu.set(0, exponent);
    machine.fpu.push(significand)
}

fn examine(machine: &mut Machine<'_>) {
    let slot = machine.fpu.physical(0);
    let value = machine.fpu.st[slot];
    let (c3, c2, c0) = if !machine.fpu.used[slot] {
        (true, false, true)
    } else if value.is_zero() {
        (true, false, false)
    } else if value.is_infinite() {
        (false, true, true)
    } else if value.is_normal() {
        (false, true, false)
    } else if value.exponent() == i32::from(EXPONENT) {
        (false, false, true)
    } else {
        (true, true, false)
    };
    machine.fpu.codes = [c0, value.negative(), c2, c3];
}

pub(super) fn step(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    match mnemonic {
        M::Fsin | M::Fcos | M::Fsincos | M::Fptan => trigonometry(machine, mnemonic),
        M::Fpatan | M::Fyl2x | M::Fyl2xp1 => two_operands(machine, mnemonic),
        M::F2xm1 => {
            let top = machine.fpu.get(0)?;
            let x = machine.fpu.double(top)?;
            let value = approximate(machine, (x * LN_2).exp_m1(), top.is_zero())?;
            machine.fpu.set(0, value);
            Some(())
        }
        M::Frndint => round_to_integer(machine),
        M::Fscale => scale(machine),
        M::Fprem => partial_remainder(machine),
        M::Fxtract => extract(machine),
        M::Fxam => {
            examine(machine);
            Some(())
        }
        M::Fldl2e => constant(machine, LOG2_E),
        M::Fldl2t => constant(machine, LOG2_TEN),
        M::Fldlg2 => constant(machine, LOG10_TWO),
        _ => constant(machine, LN_TWO),
    }
}
