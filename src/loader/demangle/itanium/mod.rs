mod frames;
mod names;
mod tables;
mod type_frames;
mod types;

use crate::loader::demangle::itanium::frames::{Frame, Value};
use crate::loader::demangle::itanium::types::Node;

const MOST_STEPS: usize = 100_000;
const DEEPEST: usize = 256;
const LONGEST: usize = 4096;
const MOST_SUBSTITUTIONS: usize = 4096;

pub(super) fn demangle(name: &str) -> Option<String> {
    let body = name
        .strip_prefix("_Z")
        .or_else(|| name.strip_prefix("__Z"))?;
    let mut parser = Parser {
        input: body.as_bytes(),
        pos: 0,
        frames: vec![Frame::Top(None)],
        substitutions: Vec::new(),
        parameters: Vec::new(),
        result: None,
    };
    parser.run()
}

enum Entry {
    Node(Node),
    Parameter(usize),
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    frames: Vec<Frame>,
    substitutions: Vec<Entry>,
    parameters: Vec<Node>,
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
            Frame::Top(done) => self.top(done),
            Frame::EncodingStart(stop) => self.encoding_start(stop),
            Frame::Encoding(encoding) => self.encoding(encoding),
            Frame::Prefixed(text, child) => self.deliver(Value::Text(format!("{text}{}", child?))),
            Frame::NameStart(top) => self.name_start(top),
            Frame::Nested(nested) => self.nested(nested),
            Frame::Unscoped(unscoped) => self.unscoped(unscoped),
            Frame::Local(local) => self.local(local),
            Frame::UnqualifiedStart(base) => self.unqualified(&base),
            Frame::Arguments(arguments) => self.arguments(arguments),
            Frame::Lambda(list, declared) => self.lambda(list, declared),
            Frame::LiteralValue(node) => self.literal_value(node),
            Frame::ExpressionStart => self.expression_start(),
            Frame::ExpressionEnd(text) => self.expression_end(text),
            Frame::Scoped(node) => self.scoped(node),
            Frame::Temporary(name) => self.temporary(name),
            Frame::Conversion(node) => self.conversion(node),
            Frame::LiteralCall(text) => self.literal_call(text),
            frame => self.type_frame(frame),
        }
    }

    fn top(&mut self, done: Option<String>) -> Option<()> {
        let Some(text) = done else {
            self.push(Frame::Top(None));
            self.push(Frame::EncodingStart(frames::Stop::End));
            return Some(());
        };
        let suffixes = self.clone_suffixes();
        self.at_end().then_some(())?;
        self.result = Some(text + &suffixes);
        Some(())
    }

    fn push(&mut self, frame: Frame) {
        self.frames.push(frame);
    }

    fn deliver(&mut self, value: Value) -> Option<()> {
        if value.len() > LONGEST {
            return None;
        }
        self.frames.last_mut()?.accept(value)
    }

    fn substitute(&mut self, node: Node) -> Option<()> {
        self.keep(Entry::Node(node))
    }

    fn keep(&mut self, entry: Entry) -> Option<()> {
        if self.substitutions.len() >= MOST_SUBSTITUTIONS {
            return None;
        }
        self.substitutions.push(entry);
        Some(())
    }

    fn entry(&self, index: usize) -> Option<Node> {
        match self.substitutions.get(index)? {
            Entry::Node(node) => Some(node.clone()),
            Entry::Parameter(parameter) => self.parameter(*parameter),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.input.get(self.pos + offset).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.pos += usize::from(found);
        found
    }

    fn at_end(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn number(&mut self) -> Option<usize> {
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

    fn signed_number(&mut self) -> Option<String> {
        let sign = if self.eat(b'n') { "-" } else { "" };
        Some(format!("{sign}{}", self.number()?))
    }

    fn source_name(&mut self) -> Option<String> {
        let len = self.number()?;
        let bytes = self.input.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        let text = String::from_utf8(bytes.to_vec()).ok()?;
        let anonymous = text
            .strip_prefix("_GLOBAL_")
            .is_some_and(|rest| matches!(rest.as_bytes(), [b'.' | b'_' | b'$', b'N', ..]));
        Some(if anonymous {
            "(anonymous namespace)".to_string()
        } else {
            text
        })
    }

    fn sequence(&mut self) -> Option<usize> {
        let mut value = 0usize;
        while let Some(byte) = self.peek().filter(|byte| *byte != b'_') {
            let digit = char::from(byte)
                .to_digit(36)
                .filter(|_| !byte.is_ascii_lowercase())?;
            value = value
                .checked_mul(36)?
                .checked_add(usize::try_from(digit).ok()?)?;
            self.pos += 1;
        }
        self.eat(b'_').then_some(value)
    }

    fn substitution(&mut self) -> Option<Node> {
        if self.eat(b'_') {
            return self.entry(0);
        }
        let byte = self.peek()?;
        if let Some(text) = tables::standard(byte) {
            self.pos += 1;
            return Some(Node::plain(text.to_string()));
        }
        let index = self.sequence()?.checked_add(1)?;
        self.entry(index)
    }

    fn template_index(&mut self) -> Option<usize> {
        if self.eat(b'_') {
            return Some(0);
        }
        let index = self.number()?.checked_add(1)?;
        self.eat(b'_').then_some(index)
    }

    fn parameter(&self, index: usize) -> Option<Node> {
        let lambda = self.frames.iter().rev().find_map(|frame| match frame {
            Frame::Lambda(_, declared) => Some(Some(*declared)),
            Frame::Encoding(_) => Some(None),
            _ => None,
        });
        let lambda = lambda.flatten();
        match lambda {
            Some(0) => return Some(Node::plain(format!("auto:{}", index + 1))),
            Some(_) => return Some(Node::plain(format!("$T{index}"))),
            None => {}
        }
        self.parameters.get(index).cloned()
    }

    fn qualifiers(&mut self) -> String {
        let flags = [self.eat(b'r'), self.eat(b'V'), self.eat(b'K')];
        let words = [
            (flags[2], " const"),
            (flags[1], " volatile"),
            (flags[0], " restrict"),
        ];
        words
            .iter()
            .filter(|word| word.0)
            .map(|word| word.1)
            .collect()
    }

    fn discriminator(&mut self) -> Option<()> {
        if self.peek() != Some(b'_') {
            return Some(());
        }
        if self.peek_at(1).is_some_and(|byte| byte.is_ascii_digit()) {
            self.pos += 2;
            return Some(());
        }
        if self.peek_at(1) == Some(b'_') {
            self.pos += 2;
            self.number()?;
            return self.eat(b'_').then_some(());
        }
        Some(())
    }

    fn clone_suffixes(&mut self) -> String {
        let mut text = String::new();
        while let Some(suffix) = self.clone_suffix() {
            text.push_str(" [clone ");
            text.push_str(&suffix);
            text.push(']');
        }
        text
    }

    fn clone_suffix(&mut self) -> Option<String> {
        let clone_char =
            |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_';
        if self.peek() != Some(b'.') || !self.peek_at(1).is_some_and(|byte| clone_char(&byte)) {
            return None;
        }
        let start = self.pos;
        self.pos += 2;
        self.skip_while(clone_char);
        while self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|byte| byte.is_ascii_digit())
        {
            self.pos += 2;
            self.skip_while(u8::is_ascii_digit);
        }
        let suffix = self.input.get(start..self.pos)?;
        String::from_utf8(suffix.to_vec()).ok()
    }

    fn skip_while(&mut self, keep: impl Fn(&u8) -> bool) {
        while self.peek().is_some_and(|byte| keep(&byte)) {
            self.pos += 1;
        }
    }
}
