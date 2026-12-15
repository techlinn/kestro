mod frames;
mod tables;
mod types;

use crate::loader::demangle::msvc::frames::{Frame, Name, Special, Value};
use crate::loader::demangle::msvc::types::Node;

const MOST_STEPS: usize = 100_000;
const DEEPEST: usize = 256;
const LONGEST: usize = 4096;
const MOST_BACKREFS: usize = 10;

pub(super) fn demangle(name: &str) -> Option<String> {
    let body = name.strip_prefix('?')?;
    let mut parser = Parser {
        input: body.as_bytes(),
        pos: 0,
        frames: vec![Frame::Top(None)],
        context: Context::default(),
        result: None,
    };
    parser.run()
}

#[derive(Default)]
struct Context {
    names: Vec<String>,
    parameters: Vec<Node>,
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    frames: Vec<Frame>,
    context: Context,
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
            Frame::Top(name) => self.top(name),
            Frame::Name(name) => self.name(name),
            Frame::Template(template) => self.template(template),
            Frame::Function(function) => self.function(function),
            Frame::Variable(variable) => self.variable(variable),
            Frame::Parameters(parameters) => self.parameters(parameters),
            frame => self.type_frame(frame),
        }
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

    fn eat_text(&mut self, text: &[u8]) -> bool {
        let found = self
            .input
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(text));
        if found {
            self.pos += text.len();
        }
        found
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn simple_name(&mut self) -> Option<String> {
        let rest = self.input.get(self.pos..)?;
        let len = rest.iter().position(|&byte| byte == b'@')?;
        let text = String::from_utf8(rest.get(..len)?.to_vec()).ok()?;
        self.pos += len + 1;
        (!text.is_empty()).then_some(text)
    }

    fn number(&mut self) -> Option<i128> {
        let negative = self.eat(b'?');
        let first = self.next()?;
        let value = if first.is_ascii_digit() {
            i128::from(first - b'0') + 1
        } else {
            self.pos -= 1;
            self.hex_number()?
        };
        Some(if negative { -value } else { value })
    }

    fn hex_number(&mut self) -> Option<i128> {
        let mut value = 0i128;
        loop {
            let byte = self.next()?;
            if byte == b'@' {
                return Some(value);
            }
            let digit = byte.checked_sub(b'A').filter(|digit| *digit < 16)?;
            value = value.checked_mul(16)?.checked_add(i128::from(digit))?;
        }
    }

    fn memorize(&mut self, text: &str) {
        let names = &mut self.context.names;
        if names.len() < MOST_BACKREFS && !names.iter().any(|known| known == text) {
            names.push(text.to_string());
        }
    }

    fn top(&mut self, name: Option<Name>) -> Option<()> {
        let Some(name) = name else {
            self.push(Frame::Top(None));
            self.push(Frame::Name(Name::symbol()));
            return Some(());
        };
        let code = self.next()?;
        match code {
            b'0'..=b'4' => {
                self.variable_start(code, name);
                Some(())
            }
            b'6' | b'7' => {
                self.next().and_then(tables::qualifiers)?;
                if self.eat(b'@') {
                    return self.finish(format!("const {}", name.render("")));
                }
                self.push(Frame::Table(name, None));
                self.push(Frame::Name(Name::of_type()));
                Some(())
            }
            _ => self.function_start(code, name),
        }
    }

    fn finish(&mut self, text: String) -> Option<()> {
        (self.pos >= self.input.len() && text.len() <= LONGEST).then_some(())?;
        self.result = Some(text);
        Some(())
    }

    fn name(&mut self, mut name: Name) -> Option<()> {
        if name.parts.is_empty()
            && name.symbol
            && self.peek() == Some(b'?')
            && self.peek_at(1) != Some(b'$')
        {
            self.pos += 1;
            let (text, special) = self.operator_name()?;
            name.special = special;
            name.parts.push(text);
            self.push(Frame::Name(name));
            return Some(());
        }
        let first = name.parts.is_empty();
        match self.peek()? {
            b'@' if !first => {
                self.pos += 1;
                return self.deliver(Value::Name(name));
            }
            digit @ b'0'..=b'9' => {
                self.pos += 1;
                let index = usize::from(digit - b'0');
                name.parts.push(self.context.names.get(index)?.clone());
            }
            b'?' if self.peek_at(1) == Some(b'$') => {
                self.pos += 2;
                let memorize = !(first && name.symbol);
                self.push(Frame::Name(name));
                let outer = std::mem::take(&mut self.context);
                self.push(Frame::Template(frames::Template::new(memorize, outer)));
                return Some(());
            }
            b'?' if !first && self.peek_at(1) == Some(b'A') => {
                let start = self.pos;
                self.simple_name()?;
                let raw = String::from_utf8(self.input.get(start..self.pos - 1)?.to_vec()).ok()?;
                self.memorize(&raw);
                name.parts.push("`anonymous namespace'".to_string());
            }
            b'?' => return None,
            _ => {
                let text = self.simple_name()?;
                self.memorize(&text);
                name.parts.push(text);
            }
        }
        self.push(Frame::Name(name));
        Some(())
    }

    fn operator_name(&mut self) -> Option<(String, Special)> {
        let code = self.next()?;
        let special = match code {
            b'0' => Special::Constructor,
            b'1' => Special::Destructor,
            b'B' => Special::Conversion,
            _ => Special::Plain,
        };
        if special != Special::Plain {
            return Some((String::new(), special));
        }
        let text = if code == b'_' {
            if self.peek() == Some(b'_') {
                return None;
            }
            tables::underscore_operator(self.next()?)?
        } else {
            tables::operator(code)?
        };
        Some((text.to_string(), Special::Plain))
    }

    fn template(&mut self, mut template: frames::Template) -> Option<()> {
        if template.name.is_none() {
            let text = if self.eat(b'?') {
                self.operator_name()
                    .filter(|(_, special)| *special == Special::Plain)?
                    .0
            } else {
                let text = self.simple_name()?;
                self.memorize(&text);
                text
            };
            template.name = Some(text);
            self.push(Frame::Template(template));
            return Some(());
        }
        if let Some(node) = template.pending.take() {
            template.arguments.push(node.text());
        }
        match self.peek()? {
            b'@' => {
                self.pos += 1;
                return self.close_template(template);
            }
            b'$' if self.peek_at(1) == Some(b'0') => {
                self.pos += 2;
                template.arguments.push(self.number()?.to_string());
            }
            b'$' if matches!(
                (self.peek_at(1), self.peek_at(2)),
                (Some(b'$'), Some(b'V' | b'Z'))
            ) =>
            {
                self.pos += 3;
            }
            _ => {
                self.push(Frame::Template(template));
                self.push(Frame::Type(false));
                return Some(());
            }
        }
        self.push(Frame::Template(template));
        Some(())
    }

    fn close_template(&mut self, template: frames::Template) -> Option<()> {
        self.context = template.outer;
        let text = format!("{}<{}>", template.name?, template.arguments.join(", "));
        if template.memorize {
            self.memorize(&text);
        }
        self.deliver(Value::Text(text))
    }
}
