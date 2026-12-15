mod functions;

use std::cmp::Ordering;
use std::num::FpCategory;

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::emulator::machine::{CARRY, Machine, OVERFLOW, PARITY, SIGN, ZERO};

const SIGN_BIT: u16 = 0x8000;
const EXPONENT: u16 = 0x7FFF;
const BIAS: i32 = 16383;
const INTEGER_BIT: u64 = 1 << 63;
// exceptions masked, round to nearest, 64-bit precision
const POWER_ON_CONTROL_WORD: u16 = 0x037F;
// what a new Windows thread starts with: 53-bit precision
const THREAD_CONTROL_WORD: u16 = 0x027F;
const PRECISION_FLAG: u64 = 1 << 5;
const ROUNDING_SHIFT: u16 = 10;
const PRECISION_SHIFT: u16 = 8;
const PRECISION_MASKED: u16 = 1 << 5;
const REGISTERS: usize = 8;
const DOUBLE_BIAS: i32 = 1023;
type Range = std::ops::RangeInclusive<i32>;
const DOUBLE_EXPONENTS: Range = -1022..=1023;
const SINGLE_BIAS: i32 = 127;
const SINGLE_EXPONENTS: Range = -126..=127;
const SINGLE_FRACTION_BITS: u32 = 23;
const DOUBLE_EXPONENT_FIELD: u64 = 0x7FF;
const DOUBLE_ALL_ONES: i32 = 0x7FF;
const DOUBLE_FRACTION_BITS: u32 = 52;
const BITS_A_DOUBLE_DROPS: u64 = (1 << 11) - 1;
const CHECKED_EXPONENT: i32 = 400;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Fpu {
    st: [Ext80; REGISTERS],
    used: [bool; REGISTERS],
    top: usize,
    codes: [bool; 4],
    control: u16,
    precision: bool,
    known: bool,
}

impl Default for Fpu {
    fn default() -> Self {
        Fpu {
            st: [Ext80::default(); REGISTERS],
            used: [false; REGISTERS],
            top: 0,
            codes: [false; 4],
            control: POWER_ON_CONTROL_WORD,
            precision: false,
            known: true,
        }
    }
}

impl Fpu {
    pub(super) fn thread() -> Self {
        Fpu {
            control: THREAD_CONTROL_WORD,
            ..Fpu::default()
        }
    }

    pub(super) fn forget(&mut self) {
        self.known = false;
    }

    fn physical(&self, index: usize) -> usize {
        (self.top + index) % REGISTERS
    }

    fn rounding(&self) -> Rounding {
        match (self.control >> ROUNDING_SHIFT) & 3 {
            0 => Rounding::Nearest,
            1 => Rounding::Down,
            2 => Rounding::Up,
            _ => Rounding::Zero,
        }
    }

    fn settle(&mut self, exact: Option<f64>, rounded: f64) -> Option<f64> {
        if exact.is_some() {
            return exact;
        }
        let single = matches!((self.control >> PRECISION_SHIFT) & 3, 0);
        let finite = rounded.is_normal() || is_zero_float(rounded);
        let fits = finite && !single && self.rounding() == Rounding::Nearest;
        self.precision |= fits;
        fits.then_some(rounded)
    }

    fn double(&mut self, value: Ext80) -> Option<f64> {
        if let Some(exact) = value.to_f64() {
            return Some(exact);
        }
        let nearest = value.to_f64_nearest()?;
        self.settle(None, nearest)
    }

    fn inexact(&mut self) -> Option<()> {
        let masked = self.control & PRECISION_MASKED != 0;
        (masked && self.rounding() == Rounding::Nearest).then_some(())?;
        self.precision = true;
        Some(())
    }

    fn single(&mut self, value: Ext80) -> Option<f32> {
        let (narrow, exact) = value.to_f32_nearest()?;
        if !exact {
            self.inexact()?;
        }
        Some(narrow)
    }

    fn stored_double(&mut self, value: Ext80) -> Option<f64> {
        if let Some(exact) = value.to_f64() {
            return Some(exact);
        }
        let nearest = value.to_f64_nearest()?;
        self.inexact()?;
        Some(nearest)
    }

    fn get(&self, index: usize) -> Option<Ext80> {
        let slot = self.physical(index);
        self.used[slot].then_some(self.st[slot])
    }

    fn set(&mut self, index: usize, value: Ext80) {
        let slot = self.physical(index);
        self.st[slot] = value;
        self.used[slot] = true;
    }

    fn free(&mut self, index: usize) {
        let slot = self.physical(index);
        self.used[slot] = false;
    }

    fn push(&mut self, value: Ext80) -> Option<()> {
        let slot = self.physical(REGISTERS - 1);
        if self.used[slot] {
            return None;
        }
        self.codes[1] = false;
        self.top = slot;
        self.set(0, value);
        Some(())
    }

    fn pop(&mut self) -> Option<()> {
        self.get(0)?;
        self.free(0);
        self.top = self.physical(1);
        Some(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rounding {
    Nearest,
    Down,
    Up,
    Zero,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Ext80 {
    mantissa: u64,
    sign_exponent: u16,
}

fn is_zero_float(value: f64) -> bool {
    value.classify() == FpCategory::Zero
}

impl Ext80 {
    const ONE: Self = Self {
        mantissa: INTEGER_BIT,
        sign_exponent: 0x3FFF,
    };
    const PI: Self = Self {
        mantissa: 0xC90F_DAA2_2168_C235,
        sign_exponent: 0x4000,
    };

    fn negative(self) -> bool {
        self.sign_exponent & SIGN_BIT != 0
    }

    fn exponent(self) -> i32 {
        i32::from(self.sign_exponent & EXPONENT)
    }

    fn is_zero(self) -> bool {
        self.exponent() == 0 && self.mantissa == 0
    }

    fn is_infinite(self) -> bool {
        self.exponent() == i32::from(EXPONENT) && self.mantissa == INTEGER_BIT
    }

    fn is_normal(self) -> bool {
        (1..i32::from(EXPONENT)).contains(&self.exponent()) && self.mantissa & INTEGER_BIT != 0
    }

    fn negated(self) -> Self {
        Self {
            sign_exponent: self.sign_exponent ^ SIGN_BIT,
            ..self
        }
    }

    fn abs(self) -> Self {
        Self {
            sign_exponent: self.sign_exponent & EXPONENT,
            ..self
        }
    }

    fn from_memory(mantissa: u64, sign_exponent: u16) -> Option<Self> {
        let value = Self {
            mantissa,
            sign_exponent,
        };
        (value.is_zero() || value.is_normal() || value.is_infinite()).then_some(value)
    }

    fn from_integer(value: i64) -> Option<Self> {
        if value == 0 {
            return Some(Self::default());
        }
        let sign = if value < 0 { SIGN_BIT } else { 0 };
        let magnitude = value.unsigned_abs();
        let shift = magnitude.leading_zeros();
        let exponent = u16::try_from(BIAS + 63 - i32::try_from(shift).ok()?).ok()?;
        Some(Self {
            mantissa: magnitude << shift,
            sign_exponent: sign | exponent,
        })
    }

    fn to_integer(self, rounding: Rounding) -> Option<i128> {
        if self.exponent() == i32::from(EXPONENT) {
            return None;
        }
        let shift = BIAS + 63 - self.exponent();
        let mantissa = u128::from(self.mantissa);
        let magnitude = match shift {
            ..=0 if -shift >= 64 => return None,
            ..=0 => mantissa << -shift,
            128.. => self.rounded(0, Ordering::Less, mantissa != 0, rounding),
            _ => {
                let whole = mantissa >> shift;
                let rest = mantissa & ((1 << shift) - 1);
                let half = 1 << (shift - 1);
                self.rounded(whole, rest.cmp(&half), rest != 0, rounding)
            }
        };
        let magnitude = i128::try_from(magnitude).ok()?;
        Some(if self.negative() {
            -magnitude
        } else {
            magnitude
        })
    }

    fn is_whole(self) -> bool {
        self.to_integer(Rounding::Down) == self.to_integer(Rounding::Up)
    }

    fn rounded(self, whole: u128, half: Ordering, inexact: bool, rounding: Rounding) -> u128 {
        let away = match rounding {
            Rounding::Zero => false,
            Rounding::Down => self.negative() && inexact,
            Rounding::Up => !self.negative() && inexact,
            Rounding::Nearest => match half {
                Ordering::Greater => true,
                Ordering::Equal => whole & 1 == 1,
                Ordering::Less => false,
            },
        };
        whole + u128::from(away)
    }

    fn from_f64(value: f64) -> Option<Self> {
        let bits = value.to_bits();
        let sign = u16::from(bits >> 63 == 1) << 15;
        let exponent =
            i32::try_from((bits >> DOUBLE_FRACTION_BITS) & DOUBLE_EXPONENT_FIELD).ok()?;
        let fraction = bits & ((1 << DOUBLE_FRACTION_BITS) - 1);
        match (exponent, fraction) {
            (0, 0) => Some(Self {
                mantissa: 0,
                sign_exponent: sign,
            }),
            (0, _) => None,
            (DOUBLE_ALL_ONES, 0) => Some(Self {
                mantissa: INTEGER_BIT,
                sign_exponent: sign | EXPONENT,
            }),
            (DOUBLE_ALL_ONES, _) => None,
            _ => Some(Self {
                mantissa: INTEGER_BIT | (fraction << 11),
                sign_exponent: sign | u16::try_from(exponent - DOUBLE_BIAS + BIAS).ok()?,
            }),
        }
    }

    fn to_f64(self) -> Option<f64> {
        let sign = u64::from(self.negative()) << 63;
        if self.is_zero() {
            return Some(f64::from_bits(sign));
        }
        let exponent = self.exponent() - BIAS;
        let fits = self.is_normal()
            && self.mantissa & BITS_A_DOUBLE_DROPS == 0
            && DOUBLE_EXPONENTS.contains(&exponent);
        let field = u64::try_from(exponent + DOUBLE_BIAS).ok()? << DOUBLE_FRACTION_BITS;
        let fraction = (self.mantissa << 1) >> 12;
        fits.then(|| f64::from_bits(sign | field | fraction))
    }

    fn round_to(self, dropped: u32, exponents: Range) -> Option<(u64, i32, bool)> {
        if !self.is_normal() {
            return None;
        }
        let kept = self.mantissa >> dropped;
        let rest = self.mantissa & ((1 << dropped) - 1);
        let half = 1 << (dropped - 1);
        let up = rest > half || (rest == half && kept & 1 == 1);
        let rounded = kept + u64::from(up);
        let (significand, exponent) = if rounded >> (64 - dropped) == 1 {
            (rounded >> 1, self.exponent() - BIAS + 1)
        } else {
            (rounded, self.exponent() - BIAS)
        };
        exponents
            .contains(&exponent)
            .then_some((significand, exponent, rest == 0))
    }

    fn to_f64_nearest(self) -> Option<f64> {
        let (significand, exponent, _) = self.round_to(11, DOUBLE_EXPONENTS)?;
        let field = u64::try_from(exponent + DOUBLE_BIAS).ok()? << DOUBLE_FRACTION_BITS;
        let sign = u64::from(self.negative()) << 63;
        let fraction = significand & ((1 << DOUBLE_FRACTION_BITS) - 1);
        Some(f64::from_bits(sign | field | fraction))
    }

    fn to_f32_nearest(self) -> Option<(f32, bool)> {
        let sign = u32::from(self.negative()) << 31;
        if self.is_zero() {
            return Some((f32::from_bits(sign), true));
        }
        let (significand, exponent, exact) = self.round_to(40, SINGLE_EXPONENTS)?;
        let field = u32::try_from(exponent + SINGLE_BIAS).ok()? << SINGLE_FRACTION_BITS;
        let fraction = u32::try_from(significand & ((1 << SINGLE_FRACTION_BITS) - 1)).ok()?;
        Some((f32::from_bits(sign | field | fraction), exact))
    }

    fn compare(self, other: Self) -> Ordering {
        if self.is_zero() && other.is_zero() {
            return Ordering::Equal;
        }
        let magnitude = |value: Self| (value.exponent(), value.mantissa);
        match (self.negative(), other.negative()) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => magnitude(self).cmp(&magnitude(other)),
            (true, true) => magnitude(other).cmp(&magnitude(self)),
        }
    }
}

fn checked(value: f64) -> bool {
    let floor = 2f64.powi(-CHECKED_EXPONENT);
    let ceiling = 2f64.powi(CHECKED_EXPONENT);
    (floor..=ceiling).contains(&value.abs())
}

fn exact_sum(a: f64, b: f64, rounding: Rounding) -> Option<f64> {
    let sum = a + b;
    let b_part = sum - a;
    let error = (a - (sum - b_part)) + (b - b_part);
    let signed_zero = is_zero_float(sum) && rounding != Rounding::Nearest;
    (sum.is_finite() && is_zero_float(error) && !signed_zero).then_some(sum)
}

fn exact_product(a: f64, b: f64) -> Option<f64> {
    let product = a * b;
    if is_zero_float(a) || is_zero_float(b) {
        return (a.is_finite() && b.is_finite()).then_some(product);
    }
    let exact =
        checked(a) && checked(b) && checked(product) && is_zero_float(a.mul_add(b, -product));
    exact.then_some(product)
}

fn exact_quotient(a: f64, b: f64) -> Option<f64> {
    if is_zero_float(b) || !b.is_finite() {
        return None;
    }
    let quotient = a / b;
    if is_zero_float(a) {
        return Some(quotient);
    }
    let exact =
        checked(a) && checked(b) && checked(quotient) && is_zero_float(quotient.mul_add(b, -a));
    exact.then_some(quotient)
}

fn exact_root(a: f64) -> Option<f64> {
    if is_zero_float(a) {
        return Some(a);
    }
    let root = a.sqrt();
    (a > 0.0 && checked(a) && is_zero_float(root.mul_add(root, -a))).then_some(root)
}

const STACK: [Register; REGISTERS] = [
    Register::ST0,
    Register::ST1,
    Register::ST2,
    Register::ST3,
    Register::ST4,
    Register::ST5,
    Register::ST6,
    Register::ST7,
];

fn st_index(register: Register) -> Option<usize> {
    STACK.iter().position(|&slot| slot == register)
}

fn memory_address(machine: &Machine<'_>, instruction: &Instruction) -> Option<u64> {
    let operand =
        (0..instruction.op_count()).find(|&index| instruction.op_kind(index) == OpKind::Memory)?;
    machine.address(instruction, operand)
}

fn signed_bits(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    i64::from_ne_bytes((value << shift).to_ne_bytes()) >> shift
}

fn load(machine: &Machine<'_>, instruction: &Instruction, integer: bool) -> Option<Ext80> {
    let at = memory_address(machine, instruction)?;
    let read = |len: usize| machine.memory.read(at, len);
    match (integer, instruction.memory_size().size()) {
        (true, 2) => Ext80::from_integer(signed_bits(read(2)?, 16)),
        (true, 4) => Ext80::from_integer(signed_bits(read(4)?, 32)),
        (true, 8) => Ext80::from_integer(signed_bits(read(8)?, 64)),
        (false, 4) => Ext80::from_f64(f64::from(f32::from_bits(u32::try_from(read(4)?).ok()?))),
        (false, 8) => Ext80::from_f64(f64::from_bits(read(8)?)),
        (false, 10) => {
            let exponent = u16::try_from(machine.memory.read(at.wrapping_add(8), 2)?).ok()?;
            Ext80::from_memory(read(8)?, exponent)
        }
        _ => None,
    }
}

fn store_integer(
    machine: &mut Machine<'_>,
    instruction: &Instruction,
    value: Ext80,
    truncate: bool,
) -> Option<()> {
    let at = memory_address(machine, instruction)?;
    let size = instruction.memory_size().size();
    if !matches!(size, 2 | 4 | 8) {
        return None;
    }
    let rounding = if truncate {
        Rounding::Zero
    } else {
        machine.fpu.rounding()
    };
    let limit = 1i128 << (size * 8 - 1);
    let whole = value
        .to_integer(rounding)
        .filter(|whole| (-limit..limit).contains(whole))?;
    if !value.is_whole() {
        if machine.fpu.control & PRECISION_MASKED == 0 {
            return None;
        }
        machine.fpu.precision = true;
    }
    let bits = u64::from_ne_bytes(i64::try_from(whole).ok()?.to_ne_bytes());
    machine.memory.write(at, size, bits, instruction.ip())
}

fn store_float(machine: &mut Machine<'_>, instruction: &Instruction, value: Ext80) -> Option<()> {
    let at = memory_address(machine, instruction)?;
    let ip = instruction.ip();
    match instruction.memory_size().size() {
        4 => {
            let narrow = machine.fpu.single(value)?;
            machine.memory.write(at, 4, u64::from(narrow.to_bits()), ip)
        }
        8 => {
            let wide = machine.fpu.stored_double(value)?;
            machine.memory.write(at, 8, wide.to_bits(), ip)
        }
        10 => {
            machine.memory.write(at, 8, value.mantissa, ip)?;
            machine
                .memory
                .write(at.wrapping_add(8), 2, u64::from(value.sign_exponent), ip)
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Source {
    Memory(Ext80),
    Stack(usize),
}

fn source(machine: &Machine<'_>, instruction: &Instruction, integer: bool) -> Option<Source> {
    match instruction.op_count() {
        0 => Some(Source::Stack(1)),
        1 if instruction.op_kind(0) == OpKind::Memory => {
            Some(Source::Memory(load(machine, instruction, integer)?))
        }
        1 => Some(Source::Stack(st_index(instruction.op_register(0))?)),
        _ => Some(Source::Stack(st_index(instruction.op_register(1))?)),
    }
}

fn value_of(machine: &Machine<'_>, source: Source) -> Option<Ext80> {
    match source {
        Source::Memory(value) => Some(value),
        Source::Stack(index) => machine.fpu.get(index),
    }
}

fn exact_integer(fpu: &mut Fpu, left: Ext80, right: Ext80, op: Mnemonic) -> Option<Ext80> {
    use Mnemonic as M;
    if !left.is_whole() || !right.is_whole() {
        return None;
    }
    let a = left.to_integer(Rounding::Zero)?;
    let b = right.to_integer(Rounding::Zero)?;
    let n = match op {
        M::Fadd | M::Faddp | M::Fiadd => a.checked_add(b)?,
        M::Fsub | M::Fsubp | M::Fisub => a.checked_sub(b)?,
        M::Fsubr | M::Fsubrp | M::Fisubr => b.checked_sub(a)?,
        M::Fmul | M::Fmulp | M::Fimul => a.checked_mul(b)?,
        _ => return None,
    };
    if n == 0 {
        return None;
    }
    let mut value = Ext80::from_integer(i64::try_from(n).ok()?)?;
    let drop = match (fpu.control >> PRECISION_SHIFT) & 3 {
        0 => 40,
        2 => 11,
        _ => return Some(value),
    };
    let residue = value.mantissa & ((1u64 << drop) - 1);
    if residue != 0 {
        if fpu.control & PRECISION_MASKED == 0 {
            return None;
        }
        fpu.precision = true;
        let high = value.rounded(
            u128::from(value.mantissa >> drop),
            residue.cmp(&(1 << (drop - 1))),
            true,
            fpu.rounding(),
        );
        if let Ok(bits) = u64::try_from(high << drop) {
            value.mantissa = bits;
        } else {
            value.mantissa = INTEGER_BIT;
            value.sign_exponent += 1;
        }
    }
    Some(value)
}

fn arithmetic(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    let integer = matches!(
        mnemonic,
        M::Fiadd | M::Fisub | M::Fisubr | M::Fimul | M::Fidiv | M::Fidivr
    );
    let popping = matches!(
        mnemonic,
        M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp
    );
    let (target, operand) = match source(machine, instruction, integer)? {
        Source::Memory(value) => (0, value),
        Source::Stack(index) if instruction.op_count() == 2 => (
            st_index(instruction.op_register(0))?,
            machine.fpu.get(index)?,
        ),
        Source::Stack(index) if popping => (index, machine.fpu.get(0)?),
        Source::Stack(index) => (0, machine.fpu.get(index)?),
    };
    let left = machine.fpu.get(target)?;
    if let Some(value) = exact_integer(&mut machine.fpu, left, operand, mnemonic) {
        machine.fpu.set(target, value);
        return if popping { machine.fpu.pop() } else { Some(()) };
    }
    let (left, right) = (machine.fpu.double(left)?, machine.fpu.double(operand)?);
    let rounding = machine.fpu.rounding();
    let (exact, rounded) = match mnemonic {
        M::Fadd | M::Faddp | M::Fiadd => (exact_sum(left, right, rounding), left + right),
        M::Fsub | M::Fsubp | M::Fisub => (exact_sum(left, -right, rounding), left - right),
        M::Fsubr | M::Fsubrp | M::Fisubr => (exact_sum(right, -left, rounding), right - left),
        M::Fmul | M::Fmulp | M::Fimul => (exact_product(left, right), left * right),
        M::Fdiv | M::Fdivp | M::Fidiv => (exact_quotient(left, right), left / right),
        _ => (exact_quotient(right, left), right / left),
    };
    let result = machine.fpu.settle(exact, rounded)?;
    machine.fpu.set(target, Ext80::from_f64(result)?);
    if popping {
        machine.fpu.pop()?;
    }
    Some(())
}

fn loads_and_stores(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    match mnemonic {
        M::Fld | M::Fild => {
            let value = value_of(machine, source(machine, instruction, mnemonic == M::Fild)?)?;
            machine.fpu.push(value)?;
        }
        M::Fld1 => machine.fpu.push(Ext80::ONE)?,
        M::Fldz => machine.fpu.push(Ext80::default())?,
        M::Fldpi => {
            let mut pi = Ext80::PI;
            if matches!(machine.fpu.rounding(), Rounding::Down | Rounding::Zero) {
                pi.mantissa -= 1;
            }
            machine.fpu.push(pi)?;
        }
        _ => {
            let value = machine.fpu.get(0)?;
            match (instruction.op_kind(0), mnemonic) {
                (OpKind::Memory, M::Fst | M::Fstp) => store_float(machine, instruction, value)?,
                (OpKind::Memory, _) => {
                    store_integer(machine, instruction, value, mnemonic == M::Fisttp)?;
                }
                _ => machine
                    .fpu
                    .set(st_index(instruction.op_register(0))?, value),
            }
            if matches!(mnemonic, M::Fstp | M::Fistp | M::Fisttp) {
                machine.fpu.pop()?;
            }
        }
    }
    Some(())
}

fn compares(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    if matches!(mnemonic, M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip) {
        let index = st_index(instruction.op_register(1))?;
        let order = machine.fpu.get(0)?.compare(machine.fpu.get(index)?);
        let kept = machine.flags & !(0x10 | ZERO | PARITY | CARRY | OVERFLOW | SIGN);
        machine.flags =
            kept | if order.is_eq() { ZERO } else { 0 } | if order.is_lt() { CARRY } else { 0 };
        if matches!(mnemonic, M::Fcomip | M::Fucomip) {
            machine.fpu.pop()?;
        }
        return Some(());
    }
    let against = if mnemonic == M::Ftst {
        Ext80::default()
    } else {
        value_of(machine, source(machine, instruction, false)?)?
    };
    let order = machine.fpu.get(0)?.compare(against);
    machine.fpu.codes = [order.is_lt(), false, false, order.is_eq()];
    let pops = match mnemonic {
        M::Fcomp | M::Fucomp => 1,
        M::Fcompp | M::Fucompp => 2,
        _ => 0,
    };
    for _ in 0..pops {
        machine.fpu.pop()?;
    }
    Some(())
}

pub(super) fn environment(machine: &mut Machine<'_>) -> Option<(u16, u64, u16)> {
    let control = machine.fpu.control;
    let status = status_word(machine)?;
    let mut tags = 0u16;
    for (slot, value) in machine.fpu.st.iter().enumerate() {
        let tag = if !machine.fpu.used[slot] {
            3
        } else if value.is_zero() {
            1
        } else if value.is_normal() {
            0
        } else {
            2
        };
        tags |= tag << (slot * 2);
    }
    Some((control, status, tags))
}

pub(super) fn mask_exceptions(machine: &mut Machine<'_>) {
    machine.fpu.control |= 0x3f;
}

fn status_word(machine: &Machine<'_>) -> Option<u64> {
    let codes = machine.fpu.codes;
    Some(
        (u64::from(machine.fpu.precision) * PRECISION_FLAG)
            | (u64::from(codes[0]) << 8)
            | (u64::from(codes[1]) << 9)
            | (u64::from(codes[2]) << 10)
            | (u64::try_from(machine.fpu.top).ok()? << 11)
            | (u64::from(codes[3]) << 14),
    )
}

fn control(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let ip = instruction.ip();
    match instruction.mnemonic() {
        M::Fnstsw | M::Fstsw => {
            let word = status_word(machine)?;
            if instruction.op_kind(0) == OpKind::Memory {
                machine
                    .memory
                    .write(memory_address(machine, instruction)?, 2, word, ip)?;
            } else {
                machine.set(Register::AX, word)?;
            }
        }
        M::Fnstcw | M::Fstcw => {
            let at = memory_address(machine, instruction)?;
            machine
                .memory
                .write(at, 2, u64::from(machine.fpu.control), ip)?;
        }
        M::Fldcw => {
            let at = memory_address(machine, instruction)?;
            machine.fpu.control = u16::try_from(machine.memory.read(at, 2)?).ok()?;
        }
        M::Fninit | M::Finit => machine.fpu = Fpu::default(),
        M::Ffree => machine.fpu.free(st_index(instruction.op_register(0))?),
        M::Fnclex | M::Fclex => machine.fpu.precision = false,
        M::Fnop => {}
        M::Ffreep => {
            machine.fpu.free(st_index(instruction.op_register(0))?);
            machine.fpu.pop()?;
        }
        M::Fincstp => machine.fpu.top = machine.fpu.physical(1),
        M::Fdecstp => machine.fpu.top = machine.fpu.physical(REGISTERS - 1),
        _ => return None,
    }
    Some(())
}

fn conditional_move(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let flags = machine.flags;
    let set = |mask: u16| flags & mask != 0;
    let taken = match instruction.mnemonic() {
        M::Fcmovb => set(CARRY),
        M::Fcmovnb => !set(CARRY),
        M::Fcmove => set(ZERO),
        M::Fcmovne => !set(ZERO),
        M::Fcmovbe => set(CARRY | ZERO),
        M::Fcmovnbe => !set(CARRY | ZERO),
        M::Fcmovu => set(PARITY),
        _ => !set(PARITY),
    };
    let value = machine.fpu.get(st_index(instruction.op_register(1))?)?;
    if taken {
        machine.fpu.set(0, value);
    }
    Some(())
}

pub(super) fn is_control(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        mnemonic,
        M::Fnstenv
            | M::Fstenv
            | M::Fnstcw
            | M::Fstcw
            | M::Fnstsw
            | M::Fstsw
            | M::Fldcw
            | M::Fninit
            | M::Finit
            | M::Fnclex
            | M::Fclex
            | M::Fldenv
            | M::Fnsave
            | M::Fsave
            | M::Frstor
    )
}

pub(super) fn reaches_out(instruction: &Instruction) -> bool {
    use Mnemonic as M;
    let stores = matches!(
        instruction.mnemonic(),
        M::Fst | M::Fstp | M::Fist | M::Fistp | M::Fisttp | M::Fbstp | M::Fnsave | M::Fsave
    ) && instruction.op_kind(0) == OpKind::Memory;
    stores
        || matches!(
            instruction.mnemonic(),
            M::Fnstsw | M::Fstsw | M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip
        )
}

fn unary(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    let top = machine.fpu.get(0)?;
    match instruction.mnemonic() {
        Mnemonic::Fchs => machine.fpu.set(0, top.negated()),
        Mnemonic::Fabs => machine.fpu.set(0, top.abs()),
        Mnemonic::Fsqrt => {
            let value = machine.fpu.double(top)?;
            let root = machine.fpu.settle(exact_root(value), value.sqrt())?;
            machine.fpu.set(0, Ext80::from_f64(root)?);
        }
        _ => {
            let count = instruction.op_count();
            let index = if count == 0 {
                1
            } else {
                st_index(instruction.op_register(count - 1))?
            };
            let other = machine.fpu.get(index)?;
            machine.fpu.set(0, other);
            machine.fpu.set(index, top);
        }
    }
    Some(())
}

fn is_compare(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        mnemonic,
        M::Fcomi
            | M::Fcomip
            | M::Fucomi
            | M::Fucomip
            | M::Fcom
            | M::Fcomp
            | M::Fcompp
            | M::Fucom
            | M::Fucomp
            | M::Fucompp
            | M::Ftst
    )
}

fn is_arithmetic(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        mnemonic,
        M::Fadd
            | M::Faddp
            | M::Fiadd
            | M::Fsub
            | M::Fsubp
            | M::Fisub
            | M::Fsubr
            | M::Fsubrp
            | M::Fisubr
            | M::Fmul
            | M::Fmulp
            | M::Fimul
            | M::Fdiv
            | M::Fdivp
            | M::Fidiv
            | M::Fdivr
            | M::Fdivrp
            | M::Fidivr
    )
}

fn is_conditional_move(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        mnemonic,
        M::Fcmovb
            | M::Fcmovnb
            | M::Fcmove
            | M::Fcmovne
            | M::Fcmovbe
            | M::Fcmovnbe
            | M::Fcmovu
            | M::Fcmovnu
    )
}

pub(super) fn step(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    use Mnemonic as M;
    if matches!(
        instruction.mnemonic(),
        M::Fabs | M::Fchs | M::Fincstp | M::Fdecstp
    ) {
        machine.fpu.codes[1] = false;
    }
    let resets = matches!(
        instruction.mnemonic(),
        M::Fninit | M::Finit | M::Fnstcw | M::Fstcw | M::Fldcw
    );
    if !machine.fpu.known && !resets {
        return None;
    }
    match instruction.mnemonic() {
        M::Fld
        | M::Fild
        | M::Fld1
        | M::Fldz
        | M::Fldpi
        | M::Fst
        | M::Fstp
        | M::Fist
        | M::Fistp
        | M::Fisttp => loads_and_stores(machine, instruction),
        M::Fchs | M::Fabs | M::Fsqrt | M::Fxch => unary(machine, instruction),
        mnemonic if is_compare(mnemonic) => compares(machine, instruction),
        mnemonic if is_arithmetic(mnemonic) => arithmetic(machine, instruction),
        mnemonic if is_conditional_move(mnemonic) => conditional_move(machine, instruction),
        mnemonic if functions::handles(mnemonic) => functions::step(machine, instruction),
        _ => control(machine, instruction),
    }
}
