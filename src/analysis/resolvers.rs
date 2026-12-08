use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};

use crate::analysis::Disassembly;
use crate::analysis::code_map::{Evidence, Place};
use crate::analysis::names::Label;
use crate::loader::{bare_import, shown_name};

const RESOLVER_SPAN: u64 = 0x400;
const LONGEST_INSTRUCTION: usize = 15;
const MOST_REPORTED: usize = 16;
const CPU_QUERIES: [&str; 8] = [
    "getauxval",
    "__get_cpu_features",
    "__x86_get_cpu_features",
    "__x86_get_cpuid_feature_leaf",
    "__cpu_indicator_init",
    "__init_cpu_features",
    "__init_cpu_features_resolver",
    "_dl_x86_get_cpu_features",
];

impl Disassembly<'_> {
    pub(crate) fn busy_resolvers(&self) -> Vec<(u64, String)> {
        self.program
            .resolvers
            .iter()
            .filter_map(|&resolver| Some((resolver, self.resolver_action(resolver)?)))
            .take(MOST_REPORTED)
            .collect()
    }

    fn resolver_action(&self, resolver: u64) -> Option<String> {
        let image = &self.program.image;
        let map = self.flow.map();
        let owner = self.flow.function_owner(resolver)?;
        let mut info = InstructionInfoFactory::new();
        let mut address = resolver;
        while address < resolver.saturating_add(RESOLVER_SPAN) {
            let place = Place::at(image, address)?;
            let mine = map.start_evidence(place) == Evidence::Flow && map.owner(place) == owner;
            let length = if mine { map.instruction_len(place) } else { 0 };
            let found = (length > 0)
                .then(|| self.decode(address))
                .flatten()
                .and_then(|instruction| self.action(&instruction, &mut info));
            if found.is_some() {
                return found;
            }
            address += length.max(1) as u64;
        }
        None
    }

    pub(super) fn decode(&self, address: u64) -> Option<Instruction> {
        let image = &self.program.image;
        let bytes = image.bytes_from(address)?;
        let window = &bytes[..bytes.len().min(LONGEST_INSTRUCTION)];
        let mut decoder =
            Decoder::try_with_ip(image.bitness.bits(), window, address, DecoderOptions::NONE)
                .ok()?;
        let instruction = decoder.decode();
        (!instruction.is_invalid()).then_some(instruction)
    }

    fn action(
        &self,
        instruction: &Instruction,
        info: &mut InstructionInfoFactory,
    ) -> Option<String> {
        if matches!(
            instruction.mnemonic(),
            Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int
        ) {
            return Some("makes a system call".to_string());
        }
        let transfer = matches!(
            instruction.flow_control(),
            FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
        );
        if transfer {
            let shown = shown_name(self.called_import(instruction)?);
            let name = bare_import(&shown);
            return (!CPU_QUERIES.contains(&name)).then(|| format!("calls {name}"));
        }
        self.hooking_write(instruction, info).map(str::to_string)
    }

    fn hooking_write(
        &self,
        instruction: &Instruction,
        info: &mut InstructionInfoFactory,
    ) -> Option<&'static str> {
        if !writes_outside_stack(instruction, info) {
            return None;
        }
        let fixed = instruction.memory_base() == Register::None
            && instruction.memory_index() == Register::None;
        let address = if instruction.is_ip_rel_memory_operand() {
            instruction.ip_rel_memory_address()
        } else if fixed {
            instruction.memory_displacement64()
        } else {
            return Some("writes through a computed address");
        };
        if self.program.image.is_executable(address) {
            return Some("writes code");
        }
        let slots = &self.program.pointer_slots;
        slots
            .binary_search(&address)
            .is_ok()
            .then_some("writes a relocated pointer")
    }

    fn called_import(&self, instruction: &Instruction) -> Option<&str> {
        if instruction.op0_kind() == OpKind::Memory {
            let slot = if instruction.is_ip_rel_memory_operand() {
                instruction.ip_rel_memory_address()
            } else {
                instruction.memory_displacement64()
            };
            return self.import(slot);
        }
        let target = instruction.near_branch_target();
        if !self.names.is_import_thunk(target) {
            return None;
        }
        match self.label(target)? {
            Label::Symbol(name) => Some(name),
            Label::Name(_) | Label::Function(_) | Label::Derived(_) => None,
        }
    }
}

fn writes_outside_stack(instruction: &Instruction, info: &mut InstructionInfoFactory) -> bool {
    let stack = [Register::RSP, Register::ESP, Register::RBP, Register::EBP];
    info.info(instruction).used_memory().iter().any(|memory| {
        let writes = matches!(
            memory.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        );
        writes && !stack.contains(&memory.base())
    })
}
