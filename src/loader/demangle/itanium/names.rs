use crate::loader::demangle::itanium::Parser;
use crate::loader::demangle::itanium::frames::{
    Arguments, Encoding, Frame, Local, Name, Nested, Stop, Unscoped, Value,
};
use crate::loader::demangle::itanium::tables;
use crate::loader::demangle::itanium::types::{Node, base_name, parameter_list};

impl Parser<'_> {
    pub(super) fn encoding_start(&mut self, stop: Stop) -> Option<()> {
        let pair = [self.peek()?, self.peek_at(1).unwrap_or(0)];
        let (text, next) = match &pair {
            b"TV" => ("vtable for ", Frame::TypeStart),
            b"TT" => ("VTT for ", Frame::TypeStart),
            b"TI" => ("typeinfo for ", Frame::TypeStart),
            b"TS" => ("typeinfo name for ", Frame::TypeStart),
            b"TH" => ("TLS init function for ", Frame::NameStart(false)),
            b"TW" => ("TLS wrapper function for ", Frame::NameStart(false)),
            b"GV" => ("guard variable for ", Frame::NameStart(false)),
            b"GR" => {
                self.pos += 2;
                self.push(Frame::Temporary(None));
                self.push(Frame::NameStart(false));
                return Some(());
            }
            b"GT" => return self.transaction_clone(stop),
            b"Th" | b"Tv" | b"Tc" => return self.thunk(stop),
            [b'T' | b'G', _] => return None,
            _ => {
                self.push(Frame::Encoding(Encoding {
                    stop,
                    name: None,
                    result: None,
                    wants_result: false,
                    parameters: Vec::new(),
                    outer: self.parameters.clone(),
                }));
                self.push(Frame::NameStart(true));
                return Some(());
            }
        };
        self.pos += 2;
        self.push(Frame::Prefixed(text, None));
        self.push(next);
        Some(())
    }

    fn thunk(&mut self, stop: Stop) -> Option<()> {
        self.pos += 1;
        let text = match self.peek()? {
            b'c' => {
                self.pos += 1;
                self.call_offset()?;
                "covariant return thunk to "
            }
            b'v' => "virtual thunk to ",
            _ => "non-virtual thunk to ",
        };
        self.call_offset()?;
        self.push(Frame::Prefixed(text, None));
        self.push(Frame::EncodingStart(stop));
        Some(())
    }

    fn transaction_clone(&mut self, stop: Stop) -> Option<()> {
        self.pos += 2;
        let text = match self.peek()? {
            b't' => "transaction clone for ",
            b'n' => "non-transaction clone for ",
            _ => return None,
        };
        self.pos += 1;
        self.push(Frame::Prefixed(text, None));
        self.push(Frame::EncodingStart(stop));
        Some(())
    }

    pub(super) fn temporary(&mut self, name: Option<String>) -> Option<()> {
        let name = name?;
        let number = if self.peek() == Some(b'_') {
            self.pos += 1;
            0
        } else {
            self.sequence()?.checked_add(1)?
        };
        self.deliver(Value::Text(format!(
            "reference temporary #{number} for {name}"
        )))
    }

    fn call_offset(&mut self) -> Option<()> {
        let virtual_offset = match self.peek()? {
            b'h' => false,
            b'v' => true,
            _ => return None,
        };
        self.pos += 1;
        self.signed_number()?;
        self.eat(b'_').then_some(())?;
        if virtual_offset {
            self.signed_number()?;
            self.eat(b'_').then_some(())?;
        }
        Some(())
    }

    fn at_stop(&self, stop: Stop) -> bool {
        match stop {
            Stop::End => self.at_end() || self.peek() == Some(b'.'),
            Stop::Close => self.peek() == Some(b'E'),
        }
    }

    pub(super) fn encoding(&mut self, mut encoding: Encoding) -> Option<()> {
        let bare = encoding.result.is_none() && encoding.parameters.is_empty();
        let name = encoding.name.as_ref()?;
        let wants_result = bare && name.template && !name.no_return;
        if self.at_stop(encoding.stop) && encoding.stop == Stop::Close {
            self.parameters.clone_from(&encoding.outer);
        }
        let literal = matches!(self.frames.last(), Some(Frame::LiteralCall(_)));
        let plain_function = name.qualified
            && !name.template
            && name.qualifiers.is_empty()
            && encoding.result.is_none();
        if (bare || literal && plain_function) && self.at_stop(encoding.stop) {
            let text = name.text.clone();
            return self.deliver(Value::Text(text));
        }
        if self.at_stop(encoding.stop) {
            let result = encoding
                .result
                .filter(|_| encoding.stop == Stop::End || literal);
            let result = result.map(|node| format!("{} ", node.text()));
            let text = format!(
                "{}{}({}){}",
                result.unwrap_or_default(),
                name.text,
                parameter_list(&encoding.parameters),
                name.qualifiers
            );
            let text = if literal { format!("({text})") } else { text };
            return self.deliver(Value::Text(text));
        }
        encoding.wants_result = wants_result;
        self.push(Frame::Encoding(encoding));
        self.push(Frame::TypeStart);
        Some(())
    }

    pub(super) fn name_start(&mut self, top: bool) -> Option<()> {
        match self.peek()? {
            b'N' => {
                self.pos += 1;
                let qualifiers = self.nested_qualifiers();
                let name = Name {
                    qualifiers,
                    ..Name::default()
                };
                self.push(Frame::Nested(Nested {
                    name,
                    pending: false,
                    top,
                }));
            }
            b'Z' => {
                self.pos += 1;
                self.push(Frame::Local(Local {
                    encoding: None,
                    entity: None,
                }));
                self.push(Frame::EncodingStart(Stop::Close));
            }
            b'S' if self.peek_at(1) != Some(b't') => return self.substituted_name(top),
            _ => self.unscoped_start(top),
        }
        Some(())
    }

    fn substituted_name(&mut self, top: bool) -> Option<()> {
        self.pos += 1;
        let node = self.substitution()?;
        self.eat(b'I').then_some(())?;
        self.push(Frame::Templated(node, true, None));
        self.push(Frame::Arguments(Arguments {
            list: Vec::new(),
            top,
            pack: false,
        }));
        Some(())
    }

    fn unscoped_start(&mut self, top: bool) {
        let prefix = if self.peek() == Some(b'S') {
            self.pos += 2;
            "std::"
        } else {
            self.eat(b'L');
            ""
        };
        self.push(Frame::Unscoped(Unscoped {
            prefix,
            name: None,
            arguments_read: false,
            top,
        }));
        self.push(Frame::UnqualifiedStart(String::new()));
    }

    fn nested_qualifiers(&mut self) -> String {
        let mut text = String::new();
        text.push_str(&self.qualifiers());
        if self.eat(b'R') {
            text.push_str(" &");
        } else if self.eat(b'O') {
            text.push_str(" &&");
        }
        text
    }

    pub(super) fn nested(&mut self, mut nested: Nested) -> Option<()> {
        match self.peek()? {
            b'E' => {
                self.pos += 1;
                nested.name.qualified = true;
                return self.deliver(Value::Name(nested.name));
            }
            b'I' => {
                self.pos += 1;
                self.keep_prefix(&mut nested)?;
                let top = nested.top;
                self.push(Frame::Nested(nested));
                self.push(Frame::Arguments(Arguments {
                    list: Vec::new(),
                    top,
                    pack: false,
                }));
                return Some(());
            }
            b'S' | b'T' => return self.nested_reference(nested),
            b'L' => self.pos += 1,
            b'M' => return None,
            _ => {
                self.keep_prefix(&mut nested)?;
                let base = base_name(&nested.name.text);
                self.push(Frame::Nested(nested));
                self.push(Frame::UnqualifiedStart(base));
                return Some(());
            }
        }
        self.push(Frame::Nested(nested));
        Some(())
    }

    fn keep_prefix(&mut self, nested: &mut Nested) -> Option<()> {
        if nested.pending {
            self.substitute(Node::plain(nested.name.text.clone()))?;
            nested.pending = false;
        }
        Some(())
    }

    fn nested_reference(&mut self, mut nested: Nested) -> Option<()> {
        if !nested.name.text.is_empty() {
            return None;
        }
        let byte = self.peek()?;
        self.pos += 1;
        if byte == b'T' {
            let index = self.template_index()?;
            nested.name.text = self.parameter(index)?.text();
            nested.pending = true;
        } else if self.eat(b't') {
            nested.name.text = "std".to_string();
        } else {
            nested.name.text = self.substitution()?.text();
        }
        self.push(Frame::Nested(nested));
        Some(())
    }

    pub(super) fn unscoped(&mut self, mut unscoped: Unscoped) -> Option<()> {
        let name = unscoped.name.as_ref()?;
        if unscoped.arguments_read || !self.eat(b'I') {
            let name = unscoped.name?;
            return self.deliver(Value::Name(name));
        }
        self.substitute(Node::plain(name.text.clone()))?;
        unscoped.arguments_read = true;
        let top = unscoped.top;
        self.push(Frame::Unscoped(unscoped));
        self.push(Frame::Arguments(Arguments {
            list: Vec::new(),
            top,
            pack: false,
        }));
        Some(())
    }

    pub(super) fn local(&mut self, local: Local) -> Option<()> {
        let encoding = local.encoding.as_ref()?;
        if let Some(entity) = local.entity {
            self.discriminator()?;
            let text = format!("{encoding}::{}", entity.text);
            return self.deliver(Value::Name(Name { text, ..entity }));
        }
        self.eat(b'E').then_some(())?;
        if self.eat(b's') {
            self.discriminator()?;
            let text = format!("{encoding}::string literal");
            return self.deliver(Value::Name(Name {
                text,
                ..Name::default()
            }));
        }
        self.push(Frame::Local(local));
        self.push(Frame::NameStart(true));
        Some(())
    }

    pub(super) fn unqualified(&mut self, base: &str) -> Option<()> {
        let (text, no_return) = match self.peek()? {
            b'0'..=b'9' => (self.source_name()?, false),
            b'C' => {
                self.pos += 1;
                if self.eat(b'I') {
                    return None;
                }
                self.peek().filter(|byte| (b'1'..=b'5').contains(byte))?;
                self.pos += 1;
                (base.to_string(), true)
            }
            b'D' if self
                .peek_at(1)
                .is_some_and(|byte| (b'0'..=b'5').contains(&byte)) =>
            {
                self.pos += 2;
                (format!("~{base}"), true)
            }
            b'U' => return self.unnamed(),
            _ => return self.operator_name(),
        };
        let text = self.abi_tags(text)?;
        self.deliver(Value::Unqualified(text, no_return))
    }

    fn abi_tags(&mut self, mut text: String) -> Option<String> {
        while self.eat(b'B') {
            let tag = self.source_name()?;
            text = format!("{text}[abi:{tag}]");
        }
        Some(text)
    }

    fn unnamed(&mut self) -> Option<()> {
        self.pos += 1;
        if self.eat(b'l') {
            let mut declared = 0;
            while self.peek() == Some(b'T') && self.peek_at(1) == Some(b'y') {
                self.pos += 2;
                declared += 1;
            }
            self.push(Frame::Lambda(Vec::new(), declared));
            self.push(Frame::TypeStart);
            return Some(());
        }
        self.eat(b't').then_some(())?;
        let count = if self.eat(b'_') {
            1
        } else {
            let count = self.number()?.checked_add(2)?;
            self.eat(b'_').then_some(count)?
        };
        self.deliver(Value::Unqualified(
            format!("{{unnamed type#{count}}}"),
            false,
        ))
    }

    pub(super) fn lambda(&mut self, list: Vec<Node>, declared: usize) -> Option<()> {
        if !self.eat(b'E') {
            self.push(Frame::Lambda(list, declared));
            self.push(Frame::TypeStart);
            return Some(());
        }
        let count = if self.eat(b'_') {
            1
        } else {
            let count = self.number()?.checked_add(2)?;
            self.eat(b'_').then_some(count)?
        };
        let names: Vec<String> = (0..declared)
            .map(|index| format!("typename $T{index}"))
            .collect();
        let declarations = if names.is_empty() {
            String::new()
        } else {
            format!("<{}>", names.join(", "))
        };
        let text = format!(
            "{{lambda{declarations}({})#{count}}}",
            parameter_list(&list)
        );
        self.deliver(Value::Unqualified(text, false))
    }

    fn operator_name(&mut self) -> Option<()> {
        let code = [self.peek()?, self.peek_at(1)?];
        self.pos += 2;
        let text = match &code {
            b"cv" => {
                self.push(Frame::Conversion(None));
                self.push(Frame::TypeStart);
                return Some(());
            }
            b"li" => format!("operator\"\" {}", self.source_name()?),
            [b'v', b'0'..=b'9'] => format!("operator {}", self.source_name()?),
            _ => {
                let symbol = tables::operator(code)?;
                let space = if symbol.starts_with(char::is_alphabetic) {
                    " "
                } else {
                    ""
                };
                format!("operator{space}{symbol}")
            }
        };
        let text = self.abi_tags(text)?;
        self.deliver(Value::Unqualified(text, false))
    }

    pub(super) fn conversion(&mut self, node: Option<Node>) -> Option<()> {
        let text = format!("operator {}", node?.text());
        self.deliver(Value::Unqualified(text, true))
    }

    pub(super) fn arguments(&mut self, arguments: Arguments) -> Option<()> {
        match self.peek()? {
            b'E' => {
                self.pos += 1;
                return self.close_arguments(arguments);
            }
            b'L' => {
                self.pos += 1;
                if self.peek() == Some(b'_') {
                    self.pos += 1;
                    self.eat(b'Z').then_some(())?;
                    self.push(Frame::Arguments(arguments));
                    self.push(Frame::LiteralCall(None));
                    self.push(Frame::EncodingStart(Stop::Close));
                    return Some(());
                }
                self.push(Frame::Arguments(arguments));
                return self.literal_start();
            }
            b'J' => {
                self.pos += 1;
                self.push(Frame::Arguments(arguments));
                self.push(Frame::Arguments(Arguments {
                    list: Vec::new(),
                    top: false,
                    pack: true,
                }));
            }
            b'X' => {
                self.pos += 1;
                self.push(Frame::Arguments(arguments));
                self.push(Frame::ExpressionEnd(None));
                self.push(Frame::ExpressionStart);
            }
            _ => {
                self.push(Frame::Arguments(arguments));
                self.push(Frame::TypeStart);
            }
        }
        Some(())
    }

    fn close_arguments(&mut self, arguments: Arguments) -> Option<()> {
        if arguments.pack {
            return self.deliver(Value::Type(Node::pack(arguments.list)));
        }
        if arguments.top {
            self.parameters.clone_from(&arguments.list);
        }
        self.deliver(Value::Arguments(arguments.list))
    }

    fn literal_start(&mut self) -> Option<()> {
        let code = self.peek()?;
        if tables::builtin(code).is_none() {
            self.push(Frame::LiteralValue(None));
            self.push(Frame::TypeStart);
            return Some(());
        }
        self.pos += 1;
        let value = self.signed_number()?;
        self.eat(b'E').then_some(())?;
        let text = match (code, value.as_str()) {
            (b'b', "0") => "false".to_string(),
            (b'b', "1") => "true".to_string(),
            _ => match tables::literal_suffix(code) {
                Some(suffix) => format!("{value}{suffix}"),
                None => format!("({}){value}", tables::builtin(code)?),
            },
        };
        self.deliver(Value::Type(Node::plain(text)))
    }

    pub(super) fn literal_value(&mut self, node: Option<Node>) -> Option<()> {
        let node = node?;
        let value = if self.peek() == Some(b'E') {
            "0".to_string()
        } else {
            self.signed_number()?
        };
        self.eat(b'E').then_some(())?;
        self.deliver(Value::Type(Node::plain(format!(
            "({}){value}",
            node.text()
        ))))
    }

    pub(super) fn expression_start(&mut self) -> Option<()> {
        let pair = [self.peek()?, self.peek_at(1).unwrap_or(0)];
        match &pair {
            [b'T', _] => {
                self.pos += 1;
                let index = self.template_index()?;
                let text = self.parameter(index)?.text();
                return self.deliver(Value::Text(text));
            }
            [b'L', _] => {
                self.pos += 1;
                if self.peek() != Some(b'_') {
                    return self.literal_start();
                }
                self.pos += 1;
                self.eat(b'Z').then_some(())?;
                self.push(Frame::LiteralCall(None));
                self.push(Frame::EncodingStart(Stop::Close));
                return Some(());
            }
            b"sr" => self.push(Frame::Scoped(None)),
            b"nt" => self.push(Frame::Prefixed("!", None)),
            b"ad" => self.push(Frame::Prefixed("&", None)),
            _ => return None,
        }
        self.pos += 2;
        self.push(if pair == *b"sr" {
            Frame::TypeStart
        } else {
            Frame::ExpressionStart
        });
        Some(())
    }

    pub(super) fn expression_end(&mut self, text: Option<String>) -> Option<()> {
        let text = text?;
        self.eat(b'E').then_some(())?;
        self.deliver(Value::Type(Node::plain(text)))
    }

    pub(super) fn scoped(&mut self, node: Option<Node>) -> Option<()> {
        let node = node?;
        let name = self.source_name()?;
        self.deliver(Value::Text(format!("{}::{name}", node.text())))
    }

    pub(super) fn literal_call(&mut self, text: Option<String>) -> Option<()> {
        let text = text?;
        self.eat(b'E').then_some(())?;
        self.deliver(Value::Type(Node::plain(text)))
    }
}
