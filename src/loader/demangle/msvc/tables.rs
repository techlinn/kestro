pub(super) fn primitive(code: u8) -> Option<&'static str> {
    Some(match code {
        b'C' => "signed char",
        b'D' => "char",
        b'E' => "unsigned char",
        b'F' => "short",
        b'G' => "unsigned short",
        b'H' => "int",
        b'I' => "unsigned int",
        b'J' => "long",
        b'K' => "unsigned long",
        b'M' => "float",
        b'N' => "double",
        b'O' => "long double",
        b'X' => "void",
        _ => return None,
    })
}

pub(super) fn extended(code: u8) -> Option<&'static str> {
    Some(match code {
        b'D' => "__int8",
        b'E' => "unsigned __int8",
        b'F' => "short",
        b'G' => "unsigned short",
        b'H' => "int",
        b'I' => "unsigned int",
        b'J' => "__int64",
        b'K' => "unsigned __int64",
        b'L' => "__int128",
        b'M' => "unsigned __int128",
        b'N' => "bool",
        b'Q' => "char8_t",
        b'S' => "char16_t",
        b'U' => "char32_t",
        b'W' => "wchar_t",
        _ => return None,
    })
}

pub(super) fn operator(code: u8) -> Option<&'static str> {
    Some(match code {
        b'2' => "operator new",
        b'3' => "operator delete",
        b'4' => "operator=",
        b'5' => "operator>>",
        b'6' => "operator<<",
        b'7' => "operator!",
        b'8' => "operator==",
        b'9' => "operator!=",
        b'A' => "operator[]",
        b'C' => "operator->",
        b'D' => "operator*",
        b'E' => "operator++",
        b'F' => "operator--",
        b'G' => "operator-",
        b'H' => "operator+",
        b'I' => "operator&",
        b'J' => "operator->*",
        b'K' => "operator/",
        b'L' => "operator%",
        b'M' => "operator<",
        b'N' => "operator<=",
        b'O' => "operator>",
        b'P' => "operator>=",
        b'Q' => "operator,",
        b'R' => "operator()",
        b'S' => "operator~",
        b'T' => "operator^",
        b'U' => "operator|",
        b'V' => "operator&&",
        b'W' => "operator||",
        b'X' => "operator*=",
        b'Y' => "operator+=",
        b'Z' => "operator-=",
        _ => return None,
    })
}

pub(super) fn underscore_operator(code: u8) -> Option<&'static str> {
    Some(match code {
        b'0' => "operator/=",
        b'1' => "operator%=",
        b'2' => "operator>>=",
        b'3' => "operator<<=",
        b'4' => "operator&=",
        b'5' => "operator|=",
        b'6' => "operator^=",
        b'7' => "`vftable'",
        b'8' => "`vbtable'",
        b'9' => "`vcall'",
        b'A' => "`typeof'",
        b'B' => "`local static guard'",
        b'D' => "`vbase dtor'",
        b'E' => "`vector deleting dtor'",
        b'F' => "`default ctor closure'",
        b'G' => "`scalar deleting dtor'",
        b'H' => "`vector ctor iterator'",
        b'I' => "`vector dtor iterator'",
        b'J' => "`vector vbase ctor iterator'",
        b'K' => "`virtual displacement map'",
        b'L' => "`eh vector ctor iterator'",
        b'M' => "`eh vector dtor iterator'",
        b'N' => "`eh vector vbase ctor iterator'",
        b'O' => "`copy ctor closure'",
        b'S' => "`local vftable'",
        b'T' => "`local vftable ctor closure'",
        b'U' => "operator new[]",
        b'V' => "operator delete[]",
        _ => return None,
    })
}

pub(super) fn access(code: u8) -> Option<(&'static str, bool)> {
    Some(match code {
        b'A' | b'B' => ("private: ", true),
        b'C' | b'D' => ("private: static ", false),
        b'E' | b'F' => ("private: virtual ", true),
        b'I' | b'J' => ("protected: ", true),
        b'K' | b'L' => ("protected: static ", false),
        b'M' | b'N' => ("protected: virtual ", true),
        b'Q' | b'R' => ("public: ", true),
        b'S' | b'T' => ("public: static ", false),
        b'U' | b'V' => ("public: virtual ", true),
        b'Y' | b'Z' => ("", false),
        _ => return None,
    })
}

pub(super) fn calling_convention(code: u8) -> Option<&'static str> {
    Some(match code {
        b'A' | b'B' => "__cdecl",
        b'C' | b'D' => "__pascal",
        b'E' | b'F' => "__thiscall",
        b'G' | b'H' => "__stdcall",
        b'I' | b'J' => "__fastcall",
        b'M' | b'N' => "__clrcall",
        b'Q' => "__vectorcall",
        _ => return None,
    })
}

pub(super) fn qualifiers(code: u8) -> Option<&'static str> {
    Some(match code {
        b'A' | b'Q' => "",
        b'B' | b'R' => " const",
        b'C' | b'S' => " volatile",
        b'D' | b'T' => " const volatile",
        _ => return None,
    })
}
