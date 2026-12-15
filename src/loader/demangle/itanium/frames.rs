use crate::loader::demangle::itanium::types::{Node, Unary};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    End,
    Close,
}

#[derive(Clone, Default)]
pub(super) struct Name {
    pub(super) text: String,
    pub(super) template: bool,
    pub(super) no_return: bool,
    pub(super) qualifiers: String,
    pub(super) qualified: bool,
}

pub(super) enum Value {
    Type(Node),
    Name(Name),
    Arguments(Vec<Node>),
    Text(String),
    Unqualified(String, bool),
}

impl Value {
    pub(super) fn len(&self) -> usize {
        match self {
            Value::Type(node) => node.len(),
            Value::Name(name) => name.text.len(),
            Value::Arguments(nodes) => nodes.iter().map(Node::len).sum(),
            Value::Text(text) | Value::Unqualified(text, _) => text.len(),
        }
    }

    fn into_text(self) -> String {
        match self {
            Value::Type(node) => node.text(),
            Value::Name(name) => name.text,
            Value::Arguments(_) => String::new(),
            Value::Text(text) | Value::Unqualified(text, _) => text,
        }
    }
}

pub(super) struct Encoding {
    pub(super) stop: Stop,
    pub(super) name: Option<Name>,
    pub(super) result: Option<Node>,
    pub(super) wants_result: bool,
    pub(super) parameters: Vec<Node>,
    pub(super) outer: Vec<Node>,
}

pub(super) struct Nested {
    pub(super) name: Name,
    pub(super) pending: bool,
    pub(super) top: bool,
}

pub(super) struct Unscoped {
    pub(super) prefix: &'static str,
    pub(super) name: Option<Name>,
    pub(super) arguments_read: bool,
    pub(super) top: bool,
}

pub(super) struct Local {
    pub(super) encoding: Option<String>,
    pub(super) entity: Option<Name>,
}

pub(super) struct Arguments {
    pub(super) list: Vec<Node>,
    pub(super) top: bool,
    pub(super) pack: bool,
}

pub(super) struct Function {
    pub(super) result: Option<Node>,
    pub(super) parameters: Vec<Node>,
    pub(super) substitutable: bool,
}

pub(super) enum Frame {
    Top(Option<String>),
    EncodingStart(Stop),
    Encoding(Encoding),
    Prefixed(&'static str, Option<String>),
    NameStart(bool),
    Nested(Nested),
    Unscoped(Unscoped),
    Local(Local),
    UnqualifiedStart(String),
    Arguments(Arguments),
    Lambda(Vec<Node>, usize),
    LiteralValue(Option<Node>),
    ExpressionStart,
    ExpressionEnd(Option<String>),
    Scoped(Option<Node>),
    Temporary(Option<String>),
    Conversion(Option<Node>),
    TypeStart,
    TypeName(Option<Name>),
    Unary(Unary, Option<Node>),
    Qualified(String, Option<Node>),
    Function(Function),
    Array(String, Option<Node>),
    Member(Option<Node>, Option<Node>),
    Templated(Node, bool, Option<Vec<Node>>),
    LiteralCall(Option<String>),
}

impl Frame {
    pub(super) fn accept(&mut self, value: Value) -> Option<()> {
        match (self, value) {
            (Frame::Top(done) | Frame::LiteralCall(done), Value::Text(text)) => *done = Some(text),
            (Frame::Encoding(encoding), value) => encoding.accept(value)?,
            (Frame::Prefixed(_, child), value) => *child = Some(value.into_text()),
            (Frame::Nested(nested), value) => nested.accept(value)?,
            (Frame::Unscoped(unscoped), value) => unscoped.accept(value)?,
            (Frame::Local(local), value) => local.accept(value)?,
            (Frame::Arguments(arguments), Value::Type(node)) => arguments.list.push(node),
            (Frame::Lambda(list, _), Value::Type(node)) => list.push(node),
            (Frame::ExpressionEnd(slot) | Frame::Temporary(slot), value) => {
                *slot = Some(value.into_text());
            }
            (
                Frame::Conversion(slot)
                | Frame::Unary(_, slot)
                | Frame::Qualified(_, slot)
                | Frame::Array(_, slot)
                | Frame::LiteralValue(slot)
                | Frame::Scoped(slot),
                Value::Type(node),
            ) => *slot = Some(node),
            (Frame::TypeName(slot), Value::Name(name)) => *slot = Some(name),
            (Frame::Function(function), Value::Type(node)) => function.accept(node),
            (Frame::Member(class, member), Value::Type(node)) => {
                let slot = if class.is_none() { class } else { member };
                *slot = Some(node);
            }
            (Frame::Templated(_, _, slot), Value::Arguments(list)) => *slot = Some(list),
            _ => return None,
        }
        Some(())
    }
}

impl Encoding {
    fn accept(&mut self, value: Value) -> Option<()> {
        match value {
            Value::Name(name) => self.name = Some(name),
            Value::Type(node) if self.wants_result && self.result.is_none() => {
                self.result = Some(node);
            }
            Value::Type(node) => self.parameters.push(node),
            _ => return None,
        }
        Some(())
    }
}

impl Nested {
    fn accept(&mut self, value: Value) -> Option<()> {
        match value {
            Value::Arguments(list) => {
                self.name.text = super::types::with_arguments(&self.name.text, &list);
                self.name.template = true;
            }
            Value::Unqualified(text, no_return) => {
                self.name.text = if self.name.text.is_empty() {
                    text
                } else {
                    format!("{}::{text}", self.name.text)
                };
                self.name.template = false;
                self.name.no_return = no_return;
            }
            _ => return None,
        }
        self.pending = true;
        Some(())
    }
}

impl Unscoped {
    fn accept(&mut self, value: Value) -> Option<()> {
        match value {
            Value::Unqualified(text, no_return) => {
                self.name = Some(Name {
                    text: format!("{}{text}", self.prefix),
                    no_return,
                    ..Name::default()
                });
            }
            Value::Arguments(list) => {
                let name = self.name.as_mut()?;
                name.text = super::types::with_arguments(&name.text, &list);
                name.template = true;
                self.arguments_read = true;
            }
            _ => return None,
        }
        Some(())
    }
}

impl Local {
    fn accept(&mut self, value: Value) -> Option<()> {
        match value {
            Value::Text(text) => self.encoding = Some(text),
            Value::Name(name) => self.entity = Some(name),
            _ => return None,
        }
        Some(())
    }
}

impl Function {
    fn accept(&mut self, node: Node) {
        if self.result.is_none() {
            self.result = Some(node);
        } else {
            self.parameters.push(node);
        }
    }
}
