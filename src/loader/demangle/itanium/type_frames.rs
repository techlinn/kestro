use crate::loader::demangle::itanium::frames::{Arguments, Frame, Function, Name, Value};
use crate::loader::demangle::itanium::tables;
use crate::loader::demangle::itanium::types::{
    Node, Unary, array, function, member, unary, with_arguments,
};
use crate::loader::demangle::itanium::{Entry, Parser};

impl Parser<'_> {
    pub(super) fn type_frame(&mut self, frame: Frame) -> Option<()> {
        match frame {
            Frame::TypeStart => self.type_start(),
            Frame::TypeName(name) => self.finish_type(Node::plain(name?.text)),
            Frame::Unary(op, Some(child)) => self.finish_type(unary(op, child)),
            Frame::Qualified(qualifiers, Some(child)) => {
                self.finish_type(child.qualified(&qualifiers))
            }
            Frame::Array(size, Some(child)) => self.finish_type(array(&size, child)),
            Frame::Member(Some(class), Some(node)) => self.finish_type(member(&class, &node)),
            Frame::Function(function) => self.function(function),
            Frame::Templated(base, as_name, Some(list)) => self.templated(&base, as_name, &list),
            frame @ (Frame::Unary(..)
            | Frame::Qualified(..)
            | Frame::Array(..)
            | Frame::Member(..)) => {
                self.push(frame);
                self.push(Frame::TypeStart);
                Some(())
            }
            _ => None,
        }
    }

    fn finish_type(&mut self, node: Node) -> Option<()> {
        self.substitute(node.clone())?;
        self.deliver(Value::Type(node))
    }

    fn templated(&mut self, base: &Node, as_name: bool, list: &[Node]) -> Option<()> {
        let text = with_arguments(&base.text(), list);
        if as_name {
            return self.deliver(Value::Name(Name {
                text,
                template: true,
                ..Name::default()
            }));
        }
        self.finish_type(Node::plain(text))
    }

    fn function(&mut self, mut function: Function) -> Option<()> {
        if function.result.is_some() {
            let reference = match (self.peek()?, self.peek_at(1)) {
                (b'E', _) => "",
                (b'R', Some(b'E')) => " &",
                (b'O', Some(b'E')) => " &&",
                _ => {
                    self.push(Frame::Function(function));
                    self.push(Frame::TypeStart);
                    return Some(());
                }
            };
            self.pos += reference.len().min(1) + 1;
            let result = function.result.take()?;
            let node = function_node(&result, &function.parameters, reference);
            if function.substitutable {
                return self.finish_type(node);
            }
            return self.deliver(Value::Type(node));
        }
        self.push(Frame::Function(function));
        self.push(Frame::TypeStart);
        Some(())
    }

    fn type_start(&mut self) -> Option<()> {
        let byte = self.peek()?;
        if let Some(text) = tables::builtin(byte) {
            self.pos += 1;
            return self.deliver(Value::Type(Node::plain(text.to_string())));
        }
        let unary_op = match byte {
            b'P' => Some(Unary::Pointer),
            b'R' => Some(Unary::Reference),
            b'O' => Some(Unary::RvalueReference),
            b'C' => Some(Unary::Complex),
            b'G' => Some(Unary::Imaginary),
            _ => None,
        };
        if let Some(op) = unary_op {
            self.pos += 1;
            self.push(Frame::Unary(op, None));
            return Some(());
        }
        self.compound_type(byte)
    }

    fn compound_type(&mut self, byte: u8) -> Option<()> {
        match byte {
            b'r' | b'V' | b'K' => self.qualified_type(),
            b'F' => self.function_start(true),
            b'A' => return self.array_type(),
            b'M' => {
                self.pos += 1;
                self.push(Frame::Member(None, None));
            }
            b'T' => return self.parameter_type(),
            b'S' => return self.substituted_type(),
            b'D' => return self.extended_type(),
            b'u' => {
                self.pos += 1;
                let node = Node::plain(self.source_name()?);
                return self.finish_type(node);
            }
            b'N' | b'Z' | b'0'..=b'9' => {
                self.push(Frame::TypeName(None));
                self.push(Frame::NameStart(false));
            }
            _ => return None,
        }
        Some(())
    }

    fn qualified_type(&mut self) {
        let mut qualifiers = String::new();
        qualifiers.push_str(&self.qualifiers());
        self.push(Frame::Qualified(qualifiers, None));
        if self.peek() == Some(b'F') {
            self.function_start(false);
        }
    }

    fn function_start(&mut self, substitutable: bool) {
        self.pos += 1;
        self.eat(b'Y');
        self.push(Frame::Function(Function {
            result: None,
            parameters: Vec::new(),
            substitutable,
        }));
    }

    fn array_type(&mut self) -> Option<()> {
        self.pos += 1;
        let size = match self.peek()? {
            b'_' => String::new(),
            b'T' => {
                self.pos += 1;
                let index = self.template_index()?;
                self.parameter(index)?.text()
            }
            _ => self.number()?.to_string(),
        };
        self.eat(b'_').then_some(())?;
        self.push(Frame::Array(size, None));
        Some(())
    }

    fn parameter_type(&mut self) -> Option<()> {
        self.pos += 1;
        if matches!(self.peek()?, b's' | b'u' | b'e') {
            self.pos += 1;
            self.push(Frame::TypeName(None));
            self.push(Frame::NameStart(false));
            return Some(());
        }
        let index = self.template_index()?;
        let node = self.parameter(index)?;
        self.keep(Entry::Parameter(index))?;
        if !self.eat(b'I') {
            return self.deliver(Value::Type(node));
        }
        self.push(Frame::Templated(node, false, None));
        self.push(Frame::Arguments(Arguments {
            list: Vec::new(),
            top: false,
            pack: false,
        }));
        Some(())
    }

    fn substituted_type(&mut self) -> Option<()> {
        self.pos += 1;
        if self.peek() == Some(b't') {
            self.pos -= 1;
            self.push(Frame::TypeName(None));
            self.push(Frame::NameStart(false));
            return Some(());
        }
        let node = self.substitution()?;
        if !self.eat(b'I') {
            return self.deliver(Value::Type(node));
        }
        self.push(Frame::Templated(node, false, None));
        self.push(Frame::Arguments(Arguments {
            list: Vec::new(),
            top: false,
            pack: false,
        }));
        Some(())
    }

    fn extended_type(&mut self) -> Option<()> {
        let code = self.peek_at(1)?;
        self.pos += 2;
        if code == b'p' {
            self.push(Frame::Unary(Unary::Pack, None));
            return Some(());
        }
        let text = if code == b'F' {
            let bits = self.number()?;
            self.eat(b'_').then_some(())?;
            format!("_Float{bits}")
        } else {
            tables::extended_builtin(code)?.to_string()
        };
        self.deliver(Value::Type(Node::plain(text)))
    }
}

fn function_node(result: &Node, parameters: &[Node], reference: &str) -> Node {
    function(result, parameters, reference)
}
