#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    Plain,
    Function,
    Array,
    Wrapped,
    Pack,
}

#[derive(Clone)]
pub(super) struct Node {
    pub(super) left: String,
    pub(super) right: String,
    pub(super) shape: Shape,
    pub(super) items: Vec<Node>,
}

#[derive(Clone, Copy)]
pub(super) enum Unary {
    Pointer,
    Reference,
    RvalueReference,
    Complex,
    Imaginary,
    Pack,
}

impl Node {
    pub(super) fn plain(text: String) -> Node {
        Node {
            left: text,
            right: String::new(),
            shape: Shape::Plain,
            items: Vec::new(),
        }
    }

    pub(super) fn pack(items: Vec<Node>) -> Node {
        Node {
            left: String::new(),
            right: String::new(),
            shape: Shape::Pack,
            items,
        }
    }

    fn shaped(left: String, right: String, shape: Shape) -> Node {
        Node {
            left,
            right,
            shape,
            items: Vec::new(),
        }
    }

    pub(super) fn text(&self) -> String {
        if self.shape == Shape::Pack {
            return joined(&self.items);
        }
        format!("{}{}", self.left, self.right)
    }

    pub(super) fn len(&self) -> usize {
        self.left.len()
            + self.right.len()
            + self
                .items
                .iter()
                .map(|item| item.left.len() + item.right.len())
                .sum::<usize>()
    }

    fn is_empty_pack(&self) -> bool {
        self.shape == Shape::Pack && self.items.is_empty()
    }

    fn wrapped(self, mark: &str) -> Node {
        if mark.starts_with('&') && self.left.ends_with('&') {
            return self.collapsed(mark);
        }
        match self.shape {
            Shape::Plain | Shape::Wrapped | Shape::Pack => Node {
                left: self.left + mark,
                ..self
            },
            Shape::Function => Node::shaped(
                format!("{}({mark}", self.left),
                format!("){}", self.right),
                Shape::Wrapped,
            ),
            Shape::Array => Node::shaped(
                format!("{} ({mark}", self.left),
                format!("){}", self.right),
                Shape::Wrapped,
            ),
        }
    }

    fn collapsed(self, mark: &str) -> Node {
        if mark == "&" && self.left.ends_with("&&") {
            let mut left = self.left;
            left.pop();
            return Node { left, ..self };
        }
        self
    }

    fn qualified_one(self, qualifiers: &str) -> Node {
        match self.shape {
            Shape::Function => Node {
                right: self.right + qualifiers,
                ..self
            },
            _ => Node {
                left: self.left + qualifiers,
                ..self
            },
        }
    }

    pub(super) fn qualified(self, qualifiers: &str) -> Node {
        if self.shape == Shape::Pack {
            let items = self
                .items
                .into_iter()
                .map(|item| item.qualified_one(qualifiers));
            return Node::pack(items.collect());
        }
        self.qualified_one(qualifiers)
    }
}

fn unary_one(op: Unary, child: Node) -> Node {
    match op {
        Unary::Pointer => child.wrapped("*"),
        Unary::Reference => child.wrapped("&"),
        Unary::RvalueReference => child.wrapped("&&"),
        Unary::Complex => child.qualified_one(" _Complex"),
        Unary::Imaginary => child.qualified_one(" _Imaginary"),
        Unary::Pack => child,
    }
}

pub(super) fn unary(op: Unary, child: Node) -> Node {
    if child.shape != Shape::Pack {
        return unary_one(op, child);
    }
    if let Unary::Pack = op {
        return child;
    }
    Node::pack(
        child
            .items
            .into_iter()
            .map(|item| unary_one(op, item))
            .collect(),
    )
}

pub(super) fn array(size: &str, child: Node) -> Node {
    if child.shape == Shape::Array {
        return Node {
            right: format!(" [{size}]{}", child.right.trim_start()),
            ..child
        };
    }
    Node::shaped(child.text(), format!(" [{size}]"), Shape::Array)
}

pub(super) fn function(result: &Node, parameters: &[Node], reference: &str) -> Node {
    Node::shaped(
        format!("{} ", result.text()),
        format!("({}){reference}", parameter_list(parameters)),
        Shape::Function,
    )
}

pub(super) fn member(class: &Node, member: &Node) -> Node {
    let class = class.text();
    if member.shape == Shape::Function {
        return Node::shaped(
            format!("{}({class}::*", member.left),
            format!("){}", member.right),
            Shape::Wrapped,
        );
    }
    Node::plain(format!("{} {class}::*", member.text()))
}

pub(super) fn parameter_list(parameters: &[Node]) -> String {
    if let [only] = parameters
        && only.text() == "void"
    {
        return String::new();
    }
    joined(parameters)
}

pub(super) fn joined(nodes: &[Node]) -> String {
    let kept = nodes.len()
        - nodes
            .iter()
            .rev()
            .take_while(|node| node.is_empty_pack())
            .count();
    let shown = nodes.iter().take(kept);
    shown.map(Node::text).collect::<Vec<_>>().join(", ")
}

pub(super) fn with_arguments(name: &str, arguments: &[Node]) -> String {
    let inner = joined(arguments);
    let open = if name.ends_with('<') { " <" } else { "<" };
    let empty_last = arguments.last().is_some_and(|last| {
        last.is_empty_pack()
            || last.shape == Shape::Pack && last.items.last().is_some_and(Node::is_empty_pack)
    });
    let close = if inner.ends_with('>') && !empty_last {
        " >"
    } else {
        ">"
    };
    format!("{name}{open}{inner}{close}")
}

pub(super) fn base_name(text: &str) -> String {
    let mut text = text;
    while text.ends_with(']')
        && let Some(start) = text.rfind("[abi:")
    {
        text = text.get(..start).unwrap_or_default();
    }
    let end = if text.ends_with('>') {
        template_start(text)
    } else {
        text.len()
    };
    let head = text.get(..end).unwrap_or(text);
    head.rsplit("::").next().unwrap_or(head).to_string()
}

fn template_start(text: &str) -> usize {
    let mut depth = 0usize;
    for (index, byte) in text.bytes().enumerate().rev() {
        depth = match byte {
            b'>' => depth + 1,
            b'<' => depth.saturating_sub(1),
            _ => depth,
        };
        if depth == 0 {
            return index;
        }
    }
    text.len()
}
