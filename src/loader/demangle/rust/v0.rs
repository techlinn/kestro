const MOST_STEPS: usize = 100_000;
const DEEPEST: usize = 256;
const LONGEST: usize = 4096;

pub(super) enum Frame {
    Top(Option<String>, bool),
    Discard(Option<String>),
    Path(bool),
    Nested(u8, Option<String>),
    Generic(bool, Option<String>, Vec<String>),
    Impl(u8, Vec<String>),
    Restore(usize, Option<String>),
    Type,
    Wrapped(String, &'static str, Option<String>),
    Array(Option<String>, Option<String>),
    Tuple(Vec<String>),
    Function(Function),
    Dyn(Dyn),
    Const,
}

pub(super) struct Function {
    pub(super) binder: usize,
    pub(super) head: String,
    pub(super) parameters: Vec<String>,
    pub(super) result: Option<String>,
    pub(super) closed: bool,
}

pub(super) struct Dyn {
    pub(super) binder: usize,
    pub(super) head: String,
    pub(super) traits: Vec<String>,
    pub(super) path: Option<String>,
    pub(super) bindings: Vec<String>,
    pub(super) binding: Option<String>,
}

pub(in crate::loader::demangle) fn demangle(name: &str) -> Option<String> {
    let body = name.strip_prefix("_R")?;
    if body.starts_with(|byte: char| byte.is_ascii_digit()) {
        return None;
    }
    let mut parser = Parser {
        input: body.as_bytes(),
        pos: 0,
        frames: vec![Frame::Top(None, false)],
        result: None,
    };
    parser.run()
}

pub(super) struct Parser<'a> {
    pub(super) input: &'a [u8],
    pub(super) pos: usize,
    pub(super) frames: Vec<Frame>,
    result: Option<String>,
}

impl Parser<'_> {
    fn run(&mut self) -> Option<String> {
        for _ in 0..MOST_STEPS {
            if self.result.is_some() {
                return self.result.take();
            }
            if self.frames.len() > DEEPEST {
                return None;
            }
            let frame = self.frames.pop()?;
            self.advance(frame)?;
        }
        None
    }

    fn advance(&mut self, frame: Frame) -> Option<()> {
        match frame {
            Frame::Top(text, discarded) => self.top(text, discarded),
            Frame::Discard(_) => Some(()),
            Frame::Path(in_value) => self.path_start(in_value),
            Frame::Nested(namespace, prefix) => self.nested(namespace, prefix),
            Frame::Generic(in_value, path, list) => self.generic(in_value, path, list),
            Frame::Impl(kind, parts) => self.implementation(kind, parts),
            Frame::Restore(back, value) => {
                self.pos = back;
                self.deliver(value?)
            }
            frame => self.type_frame(frame),
        }
    }

    fn top(&mut self, text: Option<String>, discarded: bool) -> Option<()> {
        let Some(text) = text else {
            self.push(Frame::Top(None, false));
            self.push(Frame::Path(true));
            return Some(());
        };
        if self.pos >= self.input.len() {
            self.result = Some(text);
            return Some(());
        }
        if self.peek() == Some(b'.') {
            let suffix = String::from_utf8(self.input.get(self.pos..)?.to_vec()).ok()?;
            self.result = Some(format!("{text} ({suffix})"));
            return Some(());
        }
        if discarded {
            return None;
        }
        self.push(Frame::Top(Some(text), true));
        self.push(Frame::Discard(None));
        self.push(Frame::Path(false));
        Some(())
    }

    pub(super) fn push(&mut self, frame: Frame) {
        self.frames.push(frame);
    }

    pub(super) fn deliver(&mut self, text: String) -> Option<()> {
        if text.len() > LONGEST {
            return None;
        }
        match self.frames.last_mut()? {
            Frame::Top(slot, _)
            | Frame::Discard(slot)
            | Frame::Nested(_, slot)
            | Frame::Generic(_, slot @ None, _)
            | Frame::Restore(_, slot)
            | Frame::Wrapped(_, _, slot) => *slot = Some(text),
            Frame::Generic(_, Some(_), list) | Frame::Impl(_, list) | Frame::Tuple(list) => {
                list.push(text);
            }
            Frame::Array(element, length) => {
                let slot = if element.is_none() { element } else { length };
                *slot = Some(text);
            }
            Frame::Function(function) => function.accept(text),
            Frame::Dyn(bounds) => bounds.accept(text),
            _ => return None,
        }
        Some(())
    }

    pub(super) fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    pub(super) fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.pos += usize::from(found);
        found
    }

    pub(super) fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    pub(super) fn base62(&mut self) -> Option<u64> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut value = 0u64;
        loop {
            let byte = self.next()?;
            let digit = match byte {
                b'_' => return value.checked_add(1),
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'z' => byte - b'a' + 10,
                b'A'..=b'Z' => byte - b'A' + 36,
                _ => return None,
            };
            value = value.checked_mul(62)?.checked_add(u64::from(digit))?;
        }
    }

    pub(super) fn optional_base62(&mut self, tag: u8) -> Option<u64> {
        if !self.eat(tag) {
            return Some(0);
        }
        self.base62()?.checked_add(1)
    }

    fn decimal(&mut self) -> Option<usize> {
        if self.eat(b'0') {
            return Some(0);
        }
        let start = self.pos;
        let mut value = 0usize;
        while let Some(digit) = self.peek().filter(u8::is_ascii_digit) {
            value = value
                .checked_mul(10)?
                .checked_add(usize::from(digit - b'0'))?;
            self.pos += 1;
        }
        (self.pos > start).then_some(value)
    }

    pub(super) fn bare_identifier(&mut self) -> Option<String> {
        if self.peek() == Some(b'u') {
            return None;
        }
        let len = self.decimal()?;
        self.eat(b'_');
        let bytes = self.input.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        String::from_utf8(bytes.to_vec()).ok()
    }

    pub(super) fn backref(&mut self, start: Frame) -> Option<()> {
        let at = self.pos - 1;
        let target = usize::try_from(self.base62()?).ok()?;
        if target >= at {
            return None;
        }
        self.push(Frame::Restore(self.pos, None));
        self.push(start);
        self.pos = target;
        Some(())
    }

    fn path_start(&mut self, in_value: bool) -> Option<()> {
        match self.next()? {
            b'C' => {
                self.optional_base62(b's')?;
                let name = self.bare_identifier()?;
                return self.deliver(name);
            }
            b'N' => {
                let namespace = self.next().filter(u8::is_ascii_alphabetic)?;
                self.push(Frame::Nested(namespace, None));
                self.push(Frame::Path(in_value));
            }
            kind @ (b'M' | b'X' | b'Y') => {
                if kind != b'Y' {
                    self.optional_base62(b's')?;
                }
                self.push(Frame::Impl(kind, Vec::new()));
            }
            b'I' => {
                self.push(Frame::Generic(in_value, None, Vec::new()));
                self.push(Frame::Path(in_value));
            }
            b'B' => return self.backref(Frame::Path(in_value)),
            _ => return None,
        }
        Some(())
    }

    fn nested(&mut self, namespace: u8, prefix: Option<String>) -> Option<()> {
        let prefix = prefix?;
        let disambiguator = self.optional_base62(b's')?;
        let name = self.bare_identifier()?;
        if namespace.is_ascii_lowercase() && name.is_empty() {
            return self.deliver(prefix);
        }
        if namespace.is_ascii_lowercase() {
            return self.deliver(format!("{prefix}::{name}"));
        }
        let tag = match namespace {
            b'C' => "closure".to_string(),
            b'S' => "shim".to_string(),
            other => char::from(other).to_string(),
        };
        let name = if name.is_empty() {
            String::new()
        } else {
            format!(":{name}")
        };
        self.deliver(format!("{prefix}::{{{tag}{name}#{disambiguator}}}"))
    }

    fn generic(
        &mut self,
        in_value: bool,
        path: Option<String>,
        mut list: Vec<String>,
    ) -> Option<()> {
        let path = path?;
        if self.eat(b'E') {
            let open = if in_value { "::<" } else { "<" };
            return self.deliver(format!("{path}{open}{}>", list.join(", ")));
        }
        if self.eat(b'L') {
            let lifetime = self.base62()?;
            list.push(self.lifetime(lifetime)?);
            self.push(Frame::Generic(in_value, Some(path), list));
            return Some(());
        }
        let next = if self.eat(b'K') {
            Frame::Const
        } else {
            Frame::Type
        };
        self.push(Frame::Generic(in_value, Some(path), list));
        self.push(next);
        Some(())
    }

    fn implementation(&mut self, kind: u8, parts: Vec<String>) -> Option<()> {
        let plan: &[bool] = match kind {
            b'M' => &[true, false],
            b'X' => &[true, false, true],
            _ => &[false, true],
        };
        let Some(&path) = plan.get(parts.len()) else {
            return self.deliver(match (kind, parts.as_slice()) {
                (b'M', [_, own]) => format!("<{own}>"),
                (b'X', [_, own, trait_path]) | (_, [own, trait_path]) => {
                    format!("<{own} as {trait_path}>")
                }
                _ => return None,
            });
        };
        self.push(Frame::Impl(kind, parts));
        self.push(if path {
            Frame::Path(false)
        } else {
            Frame::Type
        });
        Some(())
    }

    pub(super) fn binder_depth(&self) -> usize {
        self.frames
            .iter()
            .map(|frame| match frame {
                Frame::Function(function) => function.binder,
                Frame::Dyn(bounds) => bounds.binder,
                _ => 0,
            })
            .sum()
    }

    pub(super) fn lifetime(&self, index: u64) -> Option<String> {
        if index == 0 {
            return Some("'_".to_string());
        }
        let depth = u64::try_from(self.binder_depth())
            .ok()?
            .checked_sub(index)?;
        Some(lifetime_name(depth))
    }
}

pub(super) fn lifetime_name(depth: u64) -> String {
    match u8::try_from(depth).ok().filter(|depth| *depth < 26) {
        Some(letter) => format!("'{}", char::from(b'a' + letter)),
        None => format!("'_{depth}"),
    }
}

impl Function {
    fn accept(&mut self, text: String) {
        if self.closed {
            self.result = Some(text);
        } else {
            self.parameters.push(text);
        }
    }
}

impl Dyn {
    fn accept(&mut self, text: String) {
        match self.binding.take() {
            Some(name) => self.bindings.push(format!("{name} = {text}")),
            None => self.path = Some(text),
        }
    }
}
