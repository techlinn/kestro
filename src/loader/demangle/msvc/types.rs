use crate::loader::demangle::msvc::frames::{
    Frame, Function, Name, Parameters, Pointer, Signature, Special, Value, Variable,
};
use crate::loader::demangle::msvc::{MOST_BACKREFS, Parser, tables};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    Plain,
    Pointer,
    Function(&'static str),
    Wrapped,
    Array,
}

#[derive(Clone)]
pub(super) struct Node {
    pub(super) left: String,
    pub(super) right: String,
    pub(super) shape: Shape,
}

impl Node {
    fn plain(text: String) -> Node {
        Node {
            left: text,
            right: String::new(),
            shape: Shape::Plain,
        }
    }

    pub(super) fn text(&self) -> String {
        format!("{}{}", self.left, self.right)
    }

    fn qualified(self, qualifiers: &str) -> Node {
        let word = qualifiers.trim_start();
        if self.shape == Shape::Pointer {
            if word.is_empty() || self.left.ends_with(word) {
                return self;
            }
            let glue = if self.left.ends_with(['*', '&']) {
                ""
            } else {
                " "
            };
            return Node {
                left: format!("{}{glue}{word}", self.left),
                ..self
            };
        }
        if let Shape::Function(_) = self.shape {
            return Node {
                right: self.right + qualifiers,
                ..self
            };
        }
        Node {
            left: self.left + qualifiers,
            ..self
        }
    }
}

fn spaced(text: &str) -> String {
    let needs = text
        .chars()
        .last()
        .is_some_and(|last| last.is_ascii_alphanumeric() || last == '>');
    if needs {
        format!("{text} ")
    } else {
        text.to_string()
    }
}

fn pointer_node(pointee: Node, mark: &str, own: &str) -> Node {
    match pointee.shape {
        Shape::Function(convention) => Node {
            left: format!("{}({convention} {mark}{own}", pointee.left),
            right: format!("){}", pointee.right),
            shape: Shape::Wrapped,
        },
        Shape::Array => Node {
            left: format!("{}({mark}{own}", spaced(&pointee.left)),
            right: format!("){}", pointee.right),
            shape: Shape::Wrapped,
        },
        Shape::Plain | Shape::Pointer | Shape::Wrapped => Node {
            left: format!("{}{mark}{own}", spaced(&pointee.left)),
            right: pointee.right,
            shape: if pointee.shape == Shape::Wrapped {
                Shape::Wrapped
            } else {
                Shape::Pointer
            },
        },
    }
}

fn parameter_text(list: &[Node], variadic: bool) -> String {
    let mut parts: Vec<String> = list.iter().map(Node::text).collect();
    if variadic {
        parts.push("...".to_string());
    }
    if parts.is_empty() {
        return "void".to_string();
    }
    parts.join(", ")
}

impl Parser<'_> {
    pub(super) fn type_frame(&mut self, frame: Frame) -> Option<()> {
        match frame {
            Frame::Type(result) => self.type_start(result),
            Frame::Table(name, Some(target)) => {
                self.eat(b'@').then_some(())?;
                let text = format!("const {}{{for `{}'}}", name.render(""), target.render(""));
                self.finish(text)
            }
            Frame::Tag(kind, Some(name)) => self.deliver(Value::Node(Node::plain(format!(
                "{kind}{}",
                name.render("")
            )))),
            Frame::Pointer(state) => self.pointer(state),
            Frame::Signature(signature) => self.signature(signature),
            Frame::Qualified(qualifiers, Some(node)) => {
                self.deliver(Value::Node(node.qualified(qualifiers)))
            }
            Frame::Array(dimensions, Some(node)) => self.deliver(Value::Node(Node {
                left: node.text(),
                right: dimensions,
                shape: Shape::Array,
            })),
            frame @ (Frame::Qualified(_, None) | Frame::Array(_, None)) => {
                self.push(frame);
                self.push(Frame::Type(false));
                Some(())
            }
            _ => None,
        }
    }

    fn type_start(&mut self, result: bool) -> Option<()> {
        let code = self.next()?;
        if let Some(text) = tables::primitive(code) {
            return self.deliver(Value::Node(Node::plain(text.to_string())));
        }
        let kind = match code {
            b'_' => {
                let text = tables::extended(self.next()?)?;
                return self.deliver(Value::Node(Node::plain(text.to_string())));
            }
            b'?' => {
                let qualifiers = tables::qualifiers(self.next()?)?;
                let qualifiers = if result { qualifiers } else { "" };
                self.push(Frame::Qualified(qualifiers, None));
                return Some(());
            }
            b'$' => return self.dollar_type(),
            b'T' => "union ",
            b'U' => "struct ",
            b'V' => "class ",
            b'W' => {
                self.next().filter(u8::is_ascii_digit)?;
                "enum "
            }
            b'P' | b'Q' | b'R' | b'S' | b'A' | b'B' => return self.pointer_start(code),
            b'Y' => return self.array_start(),
            _ => return None,
        };
        self.push(Frame::Tag(kind, None));
        self.push(Frame::Name(Name::of_type()));
        Some(())
    }

    fn dollar_type(&mut self) -> Option<()> {
        if !self.eat(b'$') {
            return None;
        }
        match self.next()? {
            b'T' => self.deliver(Value::Node(Node::plain("std::nullptr_t".to_string()))),
            b'C' => {
                let qualifiers = tables::qualifiers(self.next()?)?;
                self.push(Frame::Qualified(qualifiers, None));
                Some(())
            }
            code @ (b'Q' | b'R') => self.pointer_start(code + 0x20),
            _ => None,
        }
    }

    fn pointer_start(&mut self, code: u8) -> Option<()> {
        let (mark, own) = match code {
            b'P' => ("*", ""),
            b'Q' => ("*", "const"),
            b'R' => ("*", "volatile"),
            b'S' => ("*", "const volatile"),
            b'A' => ("&", ""),
            b'B' => ("&", "volatile"),
            b'q' => ("&&", ""),
            _ => ("&&", "volatile"),
        };
        let own = self.pointer_modifiers(own)?;
        let function = self.eat(b'6');
        let pointee = if function {
            ""
        } else {
            tables::qualifiers(self.next()?)?
        };
        self.push(Frame::Pointer(Pointer {
            mark,
            own,
            pointee,
            function,
            node: None,
        }));
        Some(())
    }

    fn pointer_modifiers(&mut self, own: &str) -> Option<String> {
        let mut restrict = false;
        loop {
            match self.peek()? {
                b'E' => self.pos += 1,
                b'I' => {
                    self.pos += 1;
                    restrict = true;
                }
                _ => break,
            }
        }
        Some(match (own.is_empty(), restrict) {
            (_, false) => own.to_string(),
            (true, true) => "__restrict".to_string(),
            (false, true) => format!("{own} __restrict"),
        })
    }

    fn pointer(&mut self, mut state: Pointer) -> Option<()> {
        let Some(node) = state.node.take() else {
            let next = if state.function {
                let convention = tables::calling_convention(self.next()?)?;
                Frame::Signature(Signature {
                    convention,
                    result: None,
                    parameters: None,
                })
            } else {
                Frame::Type(false)
            };
            self.push(Frame::Pointer(state));
            self.push(next);
            return Some(());
        };
        let node = node.qualified(state.pointee);
        self.deliver(Value::Node(pointer_node(node, state.mark, &state.own)))
    }

    fn signature(&mut self, signature: Signature) -> Option<()> {
        let Some(result) = &signature.result else {
            self.push(Frame::Signature(signature));
            self.push(Frame::Type(true));
            return Some(());
        };
        let Some((list, variadic)) = &signature.parameters else {
            let start = self.pos;
            self.push(Frame::Signature(signature));
            self.push(Frame::Parameters(Parameters {
                list: Vec::new(),
                start,
                pending: None,
            }));
            return Some(());
        };
        self.eat(b'Z').then_some(())?;
        let node = Node {
            left: format!("{} ", result.left),
            right: format!("({}){}", parameter_text(list, *variadic), result.right),
            shape: Shape::Function(signature.convention),
        };
        self.deliver(Value::Node(node))
    }

    fn array_start(&mut self) -> Option<()> {
        let count = usize::try_from(self.number()?).ok()?;
        if count > 8 {
            return None;
        }
        let mut dimensions = String::new();
        for _ in 0..count {
            dimensions = format!("{dimensions}[{}]", self.number()?);
        }
        self.push(Frame::Array(dimensions, None));
        Some(())
    }

    pub(super) fn parameters(&mut self, mut parameters: Parameters) -> Option<()> {
        if let Some(node) = parameters.pending.take() {
            let consumed = self.pos - parameters.start;
            if consumed > 1 && self.context.parameters.len() < MOST_BACKREFS {
                self.context.parameters.push(node.clone());
            }
            parameters.list.push(node);
        }
        match self.peek()? {
            b'X' if parameters.list.is_empty() => {
                self.pos += 1;
                return self.deliver(Value::Parameters(Vec::new(), false));
            }
            b'@' => {
                self.pos += 1;
                return self.deliver(Value::Parameters(parameters.list, false));
            }
            b'Z' => {
                self.pos += 1;
                return self.deliver(Value::Parameters(parameters.list, true));
            }
            digit @ b'0'..=b'9' => {
                self.pos += 1;
                let node = self
                    .context
                    .parameters
                    .get(usize::from(digit - b'0'))?
                    .clone();
                parameters.list.push(node);
                self.push(Frame::Parameters(parameters));
            }
            _ => {
                parameters.start = self.pos;
                self.push(Frame::Parameters(parameters));
                self.push(Frame::Type(false));
            }
        }
        Some(())
    }

    pub(super) fn variable_start(&mut self, code: u8, name: Name) {
        let access = match code {
            b'0' => "private: static ",
            b'1' => "protected: static ",
            b'2' => "public: static ",
            _ => "",
        };
        self.push(Frame::Variable(Variable {
            name,
            access,
            node: None,
        }));
        self.push(Frame::Type(false));
    }

    pub(super) fn variable(&mut self, variable: Variable) -> Option<()> {
        let node = variable.node?;
        while matches!(self.peek()?, b'E' | b'I') {
            self.pos += 1;
        }
        let qualifiers = tables::qualifiers(self.next()?)?;
        let node = if node.shape == Shape::Pointer {
            node
        } else {
            node.qualified(qualifiers)
        };
        let text = format!(
            "{}{}{}{}",
            variable.access,
            spaced(&node.left),
            variable.name.render(""),
            node.right
        );
        self.finish(text)
    }

    pub(super) fn function_start(&mut self, code: u8, name: Name) -> Option<()> {
        let (access, member) = tables::access(code)?;
        let qualifiers = if member {
            while matches!(self.peek()?, b'E' | b'I') {
                self.pos += 1;
            }
            tables::qualifiers(self.next()?)?
        } else {
            ""
        };
        let convention = tables::calling_convention(self.next()?)?;
        let wants_result = !self.eat(b'@');
        self.push(Frame::Function(Function {
            name,
            access,
            qualifiers,
            convention,
            result: None,
            wants_result,
            parameters: None,
        }));
        Some(())
    }

    pub(super) fn function(&mut self, function: Function) -> Option<()> {
        if function.wants_result && function.result.is_none() {
            self.push(Frame::Function(function));
            self.push(Frame::Type(true));
            return Some(());
        }
        let Some((list, variadic)) = &function.parameters else {
            let start = self.pos;
            self.push(Frame::Function(function));
            self.push(Frame::Parameters(Parameters {
                list: Vec::new(),
                start,
                pending: None,
            }));
            return Some(());
        };
        let noexcept = if self.eat_text(b"_E") {
            " noexcept"
        } else {
            ""
        };
        self.eat(b'Z').then_some(())?;
        let (left, right) = function
            .result
            .as_ref()
            .map_or((String::new(), String::new()), |node| {
                (format!("{} ", node.left), node.right.clone())
            });
        let conversion = function.result.as_ref().map(Node::text).unwrap_or_default();
        if function.name.special == Special::Conversion && conversion.is_empty() {
            return None;
        }
        let text = format!(
            "{}{left}{} {}({}){}{noexcept}{right}",
            function.access,
            function.convention,
            function.name.render(&conversion),
            parameter_text(list, *variadic),
            function.qualifiers,
        );
        self.finish(text)
    }
}
