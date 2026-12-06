use crate::pattern::classes::ByteClass;
use crate::pattern::profiles::{Profile, masked};

const FULL: u8 = 0xff;
const OPERAND_SIZE: u8 = 0x66;
const DIRECTION: u8 = 0x02;
const REGISTER_MODE: u8 = 0xc0;
const NEAR_DISPLACEMENT: usize = 4;

pub(crate) fn alternative(
    bytes: &[u8],
    classes: &[ByteClass],
    profile: Profile,
    wide: bool,
) -> Option<Vec<(u8, u8)>> {
    if profile == Profile::Strict {
        return None;
    }
    resized(bytes).or_else(|| swapped(bytes, wide).map(|raw| masked(&raw, classes, profile)))
}

pub(crate) fn merge(own: &[(u8, u8)], other: &[(u8, u8)]) -> Vec<(u8, u8)> {
    own.iter()
        .zip(other)
        .map(|(&(value, mask), &(twin, twin_mask))| {
            let kept = mask & twin_mask & !(value ^ twin);
            (value & kept, kept)
        })
        .collect()
}

fn near(opcode: &[u8]) -> Vec<(u8, u8)> {
    opcode
        .iter()
        .map(|&byte| (byte, FULL))
        .chain(std::iter::repeat_n((0, 0), NEAR_DISPLACEMENT))
        .collect()
}

fn resized(bytes: &[u8]) -> Option<Vec<(u8, u8)>> {
    match *bytes {
        [0xeb, _] => Some(near(&[0xe9])),
        [0xe9, _, _, _, _] => Some(vec![(0xeb, FULL), (0, 0)]),
        [jump @ 0x70..=0x7f, _] => Some(near(&[0x0f, jump + 0x10])),
        [0x0f, jump @ 0x80..=0x8f, _, _, _, _] => Some(vec![(jump - 0x10, FULL), (0, 0)]),
        _ => None,
    }
}

fn swapped(bytes: &[u8], wide: bool) -> Option<Vec<u8>> {
    let prefix = usize::from(bytes.first() == Some(&OPERAND_SIZE));
    let rex = wide && bytes.get(prefix).is_some_and(|&byte| byte & 0xf0 == 0x40);
    let at = prefix + usize::from(rex);
    let &[opcode, modrm] = bytes.get(at..)? else {
        return None;
    };
    let directional = (opcode <= 0x3b && opcode & 0x07 <= 3) || (0x88..=0x8b).contains(&opcode);
    if !directional || modrm & REGISTER_MODE != REGISTER_MODE {
        return None;
    }
    let mut twin = bytes.to_vec();
    if let Some(byte) = twin.get_mut(prefix).filter(|_| rex) {
        *byte = (*byte & 0xfa) | ((*byte >> 2) & 1) | ((*byte & 1) << 2);
    }
    let reg = (modrm >> 3) & 0x07;
    let rm = modrm & 0x07;
    *twin.get_mut(at)? = opcode ^ DIRECTION;
    *twin.get_mut(at + 1)? = REGISTER_MODE | (rm << 3) | reg;
    Some(twin)
}
