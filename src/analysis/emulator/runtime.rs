#[derive(Clone, Default)]
pub(super) struct RuntimeState {
    pub(super) handles: u64,
    pub(super) errno: u64,
    pub(super) locale: u64,
    pub(super) command_lines: [u64; 2],
    pub(super) modes: u64,
    pub(super) named: Vec<Vec<u16>>,
    pub(super) trace_requests: u32,
}
