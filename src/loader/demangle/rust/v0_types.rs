use crate::loader::demangle::rust::v0::{Dyn, Frame, Function, Parser, lifetime_name};

const MOST_BOUND: usize = 64;

fn basic(code: u8) -> Option<&'static str> {
    Some(match code {
        b'a' => "i8",
        b'b' => "bool",
        b'c' => "char",
        b'd' => "f64",
        b'e' => "str",
        b'f' => "f32",
        b'h' => "u8",
        b'i' => "isize",
        b'j' => "usize",
        b'l' => "i32",
        b'm' => "u32",
        b'n' => "i128",
        b'o' => "u128",
        b's' => "i16",
        b't' => "u16",
        b'u' => "()",
        b'v' => "...",
        b'x' => "i64",
        b'y' => "u64",
        b'z' => "!",
        b'p' => "_",
        _ => return None,
    })
}

impl Parser<'_> {
    pub(super) fn type_frame(&mut self, frame: Frame) -> Option<()> {
        match frame {
            Frame::Type => self.type_start(),
            Frame::Const => self.const_start(),
            Frame::Wrapped(prefix, suffix, Some(inner)) => {
                self.deliver(format!("{prefix}{inner}{suffix}"))
            }
            Frame::Array(Some(element), Some(length)) => {
                self.deliver(format!("[{element}; {length}]"))
            }
            frame @ Frame::Array(Some(_), None) => {
                self.push(frame);
                self.push(Frame::Const);
                Some(())
            }
            Frame::Tuple(list) => self.tuple(list),
            Frame::Function(function) => self.function(function),
            Frame::Dyn(bounds) => self.dyn_bounds(bounds),
            frame @ (Frame::Wrapped(..) | Frame::Array(..)) => {
                self.push(frame);
                self.push(Frame::Type);
                Some(())
            }
            _ => None,
        }
    }

    fn type_start(&mut self) -> Option<()> {
        let code = self.peek()?;
        if let Some(text) = basic(code) {
            self.pos += 1;
            return self.deliver(text.to_string());
        }
        let wrapped = match code {
            b'R' | b'Q' => {
                self.pos += 1;
                let lifetime = if self.eat(b'L') { self.base62()? } else { 0 };
                let mut prefix = "&".to_string();
                if lifetime != 0 {
                    prefix = format!("&{} ", self.lifetime(lifetime)?);
                }
                if code == b'Q' {
                    prefix.push_str("mut ");
                }
                Frame::Wrapped(prefix, "", None)
            }
            b'P' => Frame::Wrapped("*const ".to_string(), "", None),
            b'O' => Frame::Wrapped("*mut ".to_string(), "", None),
            b'S' => Frame::Wrapped("[".to_string(), "]", None),
            b'A' => Frame::Array(None, None),
            b'T' => Frame::Tuple(Vec::new()),
            b'F' => return self.function_start(),
            b'D' => return self.dyn_start(),
            b'B' => {
                self.pos += 1;
                return self.backref(Frame::Type);
            }
            _ => Frame::Path(false),
        };
        if !matches!(wrapped, Frame::Path(_)) && !matches!(code, b'R' | b'Q') {
            self.pos += 1;
        }
        self.push(wrapped);
        Some(())
    }

    fn tuple(&mut self, list: Vec<String>) -> Option<()> {
        if !self.eat(b'E') {
            self.push(Frame::Tuple(list));
            self.push(Frame::Type);
            return Some(());
        }
        let text = match list.as_slice() {
            [only] => format!("({only},)"),
            _ => format!("({})", list.join(", ")),
        };
        self.deliver(text)
    }

    fn binder(&mut self) -> Option<(usize, String)> {
        let bound = usize::try_from(self.optional_base62(b'G')?).ok()?;
        if bound > MOST_BOUND {
            return None;
        }
        if bound == 0 {
            return Some((0, String::new()));
        }
        let outer = u64::try_from(self.binder_depth()).ok()?;
        let names: Vec<String> = (0..u64::try_from(bound).ok()?)
            .map(|index| lifetime_name(outer + index))
            .collect();
        Some((bound, format!("for<{}> ", names.join(", "))))
    }

    fn function_start(&mut self) -> Option<()> {
        self.pos += 1;
        let (binder, mut head) = self.binder()?;
        if self.eat(b'U') {
            head.push_str("unsafe ");
        }
        if self.eat(b'K') {
            let abi = if self.eat(b'C') {
                "C".to_string()
            } else {
                self.bare_identifier()?.replace('_', "-")
            };
            head = format!("{head}extern \"{abi}\" ");
        }
        head.push_str("fn");
        self.push(Frame::Function(Function {
            binder,
            head,
            parameters: Vec::new(),
            result: None,
            closed: false,
        }));
        Some(())
    }

    fn function(&mut self, mut function: Function) -> Option<()> {
        if let Some(result) = function.result.take() {
            let arrow = if result == "()" {
                String::new()
            } else {
                format!(" -> {result}")
            };
            let text = format!(
                "{}({}){arrow}",
                function.head,
                function.parameters.join(", ")
            );
            return self.deliver(text);
        }
        if function.closed {
            return None;
        }
        function.closed = self.eat(b'E');
        self.push(Frame::Function(function));
        self.push(Frame::Type);
        Some(())
    }

    fn dyn_start(&mut self) -> Option<()> {
        self.pos += 1;
        let (binder, head) = self.binder()?;
        self.push(Frame::Dyn(Dyn {
            binder,
            head,
            traits: Vec::new(),
            path: None,
            bindings: Vec::new(),
            binding: None,
        }));
        self.push(Frame::Path(false));
        Some(())
    }

    fn dyn_bounds(&mut self, mut bounds: Dyn) -> Option<()> {
        if self.eat(b'p') {
            bounds.binding = Some(self.bare_identifier()?);
            self.push(Frame::Dyn(bounds));
            self.push(Frame::Type);
            return Some(());
        }
        let path = bounds.path.take()?;
        let joined = bounds.bindings.join(", ");
        let shown = match (bounds.bindings.is_empty(), path.strip_suffix('>')) {
            (true, _) => path,
            (false, Some(open)) => format!("{open}, {joined}>"),
            (false, None) => format!("{path}<{joined}>"),
        };
        bounds.traits.push(shown);
        bounds.bindings.clear();
        if !self.eat(b'E') {
            self.push(Frame::Dyn(bounds));
            self.push(Frame::Path(false));
            return Some(());
        }
        self.eat(b'L').then_some(())?;
        let lifetime = self.base62()?;
        let mut text = format!("dyn {}{}", bounds.head, bounds.traits.join(" + "));
        if lifetime != 0 {
            let depth = self.binder_depth() + bounds.binder;
            let index = u64::try_from(depth).ok()?.checked_sub(lifetime)?;
            text = format!("{text} + {}", lifetime_name(index));
        }
        self.deliver(text)
    }

    fn const_start(&mut self) -> Option<()> {
        let code = self.next()?;
        match code {
            b'p' => return self.deliver("_".to_string()),
            b'B' => return self.backref(Frame::Const),
            _ => {}
        }
        let negative = self.eat(b'n');
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            self.pos += 1;
        }
        let digits = String::from_utf8(self.input.get(start..self.pos)?.to_vec()).ok()?;
        self.eat(b'_').then_some(())?;
        let sign = if negative { "-" } else { "" };
        if digits.len() > 16 && code != b'b' && code != b'c' {
            return self.deliver(format!("{sign}0x{digits}"));
        }
        let value = if digits.is_empty() {
            0
        } else {
            u128::from_str_radix(&digits, 16).ok()?
        };
        let text = match code {
            b'b' => match value {
                0 => "false".to_string(),
                1 => "true".to_string(),
                _ => return None,
            },
            b'c' => format!("{:?}", char::from_u32(u32::try_from(value).ok()?)?),
            b'a' | b's' | b'l' | b'x' | b'n' | b'i' if negative => format!("-{value}"),
            b'h' | b't' | b'm' | b'y' | b'o' | b'j' | b'a' | b's' | b'l' | b'x' | b'n' | b'i' => {
                value.to_string()
            }
            _ => return None,
        };
        self.deliver(text)
    }
}
