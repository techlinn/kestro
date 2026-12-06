use crate::loader::demangle::msvc::Context;
use crate::loader::demangle::msvc::types::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Special {
    Plain,
    Constructor,
    Destructor,
    Conversion,
}

pub(super) struct Name {
    pub(super) parts: Vec<String>,
    pub(super) symbol: bool,
    pub(super) special: Special,
}

impl Name {
    pub(super) fn symbol() -> Name {
        Name {
            parts: Vec::new(),
            symbol: true,
            special: Special::Plain,
        }
    }

    pub(super) fn of_type() -> Name {
        Name {
            symbol: false,
            ..Name::symbol()
        }
    }

    pub(super) fn render(&self, conversion: &str) -> String {
        let owner = self.parts.get(1).map_or("", String::as_str);
        let first = match self.special {
            Special::Plain => self.parts.first().cloned().unwrap_or_default(),
            Special::Constructor => owner.to_string(),
            Special::Destructor => format!("~{owner}"),
            Special::Conversion => format!("operator {conversion}"),
        };
        let mut parts: Vec<&str> = self
            .parts
            .iter()
            .skip(1)
            .rev()
            .map(String::as_str)
            .collect();
        parts.push(&first);
        parts.join("::")
    }
}

pub(super) enum Value {
    Node(Node),
    Name(Name),
    Text(String),
    Parameters(Vec<Node>, bool),
}

impl Value {
    pub(super) fn len(&self) -> usize {
        match self {
            Value::Node(node) => node.left.len() + node.right.len(),
            Value::Name(name) => name.parts.iter().map(String::len).sum(),
            Value::Text(text) => text.len(),
            Value::Parameters(list, _) => list
                .iter()
                .map(|node| node.left.len() + node.right.len())
                .sum(),
        }
    }
}

pub(super) struct Template {
    pub(super) name: Option<String>,
    pub(super) arguments: Vec<String>,
    pub(super) pending: Option<Node>,
    pub(super) memorize: bool,
    pub(super) outer: Context,
}

impl Template {
    pub(super) fn new(memorize: bool, outer: Context) -> Template {
        Template {
            name: None,
            arguments: Vec::new(),
            pending: None,
            memorize,
            outer,
        }
    }
}

pub(super) struct Function {
    pub(super) name: Name,
    pub(super) access: &'static str,
    pub(super) qualifiers: &'static str,
    pub(super) convention: &'static str,
    pub(super) result: Option<Node>,
    pub(super) wants_result: bool,
    pub(super) parameters: Option<(Vec<Node>, bool)>,
}

pub(super) struct Variable {
    pub(super) name: Name,
    pub(super) access: &'static str,
    pub(super) node: Option<Node>,
}

pub(super) struct Parameters {
    pub(super) list: Vec<Node>,
    pub(super) start: usize,
    pub(super) pending: Option<Node>,
}

pub(super) struct Pointer {
    pub(super) mark: &'static str,
    pub(super) own: String,
    pub(super) pointee: &'static str,
    pub(super) function: bool,
    pub(super) node: Option<Node>,
}

pub(super) struct Signature {
    pub(super) convention: &'static str,
    pub(super) result: Option<Node>,
    pub(super) parameters: Option<(Vec<Node>, bool)>,
}

pub(super) enum Frame {
    Top(Option<Name>),
    Name(Name),
    Template(Template),
    Function(Function),
    Variable(Variable),
    Parameters(Parameters),
    Type(bool),
    Tag(&'static str, Option<Name>),
    Table(Name, Option<Name>),
    Pointer(Pointer),
    Signature(Signature),
    Qualified(&'static str, Option<Node>),
    Array(String, Option<Node>),
}

impl Frame {
    pub(super) fn accept(&mut self, value: Value) -> Option<()> {
        match (self, value) {
            (Frame::Top(slot) | Frame::Tag(_, slot) | Frame::Table(_, slot), Value::Name(name)) => {
                *slot = Some(name);
            }
            (Frame::Name(name), Value::Text(text)) => name.parts.push(text),
            (Frame::Template(template), Value::Node(node)) => template.pending = Some(node),
            (Frame::Function(function), Value::Node(node)) => function.result = Some(node),
            (Frame::Function(function), Value::Parameters(list, variadic)) => {
                function.parameters = Some((list, variadic));
            }
            (Frame::Signature(signature), Value::Node(node)) => signature.result = Some(node),
            (Frame::Signature(signature), Value::Parameters(list, variadic)) => {
                signature.parameters = Some((list, variadic));
            }
            (
                Frame::Variable(Variable { node: slot, .. })
                | Frame::Parameters(Parameters { pending: slot, .. })
                | Frame::Pointer(Pointer { node: slot, .. })
                | Frame::Qualified(_, slot)
                | Frame::Array(_, slot),
                Value::Node(node),
            ) => {
                *slot = Some(node);
            }
            _ => return None,
        }
        Some(())
    }
}
