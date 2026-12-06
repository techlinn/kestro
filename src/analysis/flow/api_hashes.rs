use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::code_map::Evidence;
use crate::analysis::flow::{Flow, Run};
use crate::analysis::{api_names, hash_of};
use crate::loader::FileFormat;

const MOST_COMPARES: usize = 4096;
const MOST_HASH_FUNCTIONS: usize = 8;
const SMALLEST_HASH: u64 = 0x1_0000;

fn compares_result(instruction: &Instruction) -> Option<u64> {
    let immediate = matches!(
        instruction.op1_kind(),
        OpKind::Immediate32 | OpKind::Immediate32to64
    );
    let result = instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().full_register() == Register::RAX;
    let constant = instruction.immediate(1) & 0xffff_ffff;
    (instruction.mnemonic() == Mnemonic::Cmp && result && immediate && constant >= SMALLEST_HASH)
        .then_some(constant)
}

impl Flow<'_> {
    pub(super) fn note_hash_compare(&mut self, callee: u64, next: u64, run: &Run) {
        if run.evidence != Evidence::Flow || self.hash_compares.len() >= MOST_COMPARES {
            return;
        }
        let Some(compare) = self.decoding.decode(run.mode, next) else {
            return;
        };
        if let Some(constant) = compares_result(&compare) {
            self.hash_compares.push((next, callee, constant));
        }
    }

    fn names_for(&self, callee: u64, wanted: &HashSet<u64>) -> HashMap<u64, &'static str> {
        let windows = self.program.format == FileFormat::Pe;
        let mut found = HashMap::new();
        let first = hash_of(self.image, callee, "LoadLibraryA", windows);
        let second = hash_of(self.image, callee, "GetProcAddress", windows);
        if first.is_none() || first == second {
            return found;
        }
        for name in api_names() {
            let Some(hash) = hash_of(self.image, callee, name, windows) else {
                return found;
            };
            if wanted.contains(&hash) {
                found.insert(hash, name);
            }
        }
        found
    }

    pub(in crate::analysis) fn name_hashes(&mut self) {
        let mut by_callee: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
        for &(site, callee, constant) in &self.hash_compares {
            by_callee.entry(callee).or_default().push((site, constant));
        }
        for (callee, sites) in by_callee.into_iter().take(MOST_HASH_FUNCTIONS) {
            let wanted = sites.iter().map(|site| site.1).collect();
            let found = self.names_for(callee, &wanted);
            let named = sites
                .iter()
                .filter_map(|&(site, constant)| Some((site, (*found.get(&constant)?).to_string())));
            self.hash_names.extend(named);
        }
    }

    pub(in crate::analysis) fn hash_name(&self, address: u64) -> Option<&str> {
        self.hash_names.get(&address).map(String::as_str)
    }
}
