# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
"""A small, dependency-free reader of Java declarations.

It reads types, fields, methods, parameters and annotations from a token stream.
It does not type-check and does not evaluate expressions. Anything it cannot read
is left out, and the callers report it as "not verified" instead of guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_TOKEN = re.compile(
    r'(?P<ws>\s+)|(?P<line>//[^\n]*)|(?P<block>/\*.*?\*/)'
    r'|(?P<text>"""(?:\\.|.)*?""")|(?P<str>"(?:\\.|[^"\\\n])*")|(?P<char>\'(?:\\.|[^\'\\\n])+\')'
    r'|(?P<id>[A-Za-z_$][\w$]*)|(?P<num>\d[\w.]*)|(?P<op>\.\.\.|::|->|.)',
    re.S,
)
MODIFIERS = {
    "public", "protected", "private", "static", "final", "abstract", "synchronized", "native",
    "transient", "volatile", "strictfp", "default", "sealed", "non-sealed",
}
TYPE_KEYWORDS = {"class", "interface", "enum", "record"}


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    line: int


@dataclass
class Annotation:
    name: str
    args: dict[str, list[Token]]
    line: int

    def strings(self, *keys: str) -> list[str]:
        """String literals of the first of the given attributes that is present."""
        for key in keys:
            if key in self.args:
                return [unquote(t.text) for t in self.args[key] if t.kind == "str"]
        return []

    def raw(self, key: str) -> str:
        return "".join(t.text for t in self.args.get(key, []))


@dataclass
class TypeRef:
    name: str
    args: list["TypeRef"] = field(default_factory=list)
    array: bool = False
    annotations: list[Annotation] = field(default_factory=list)

    def __str__(self) -> str:
        inner = f"<{', '.join(map(str, self.args))}>" if self.args else ""
        return f"{self.name}{inner}{'[]' if self.array else ''}"


@dataclass
class Variable:
    name: str
    type: TypeRef
    annotations: list[Annotation]
    line: int
    modifiers: set[str] = field(default_factory=set)
    init: list[Token] = field(default_factory=list)


@dataclass
class Method:
    name: str
    returns: TypeRef | None
    params: list[Variable]
    annotations: list[Annotation]
    modifiers: set[str]
    body: list[Token]
    line: int


@dataclass
class JavaType:
    name: str
    kind: str
    annotations: list[Annotation]
    fields: list[Variable] = field(default_factory=list)
    methods: list[Method] = field(default_factory=list)
    constructors: list[Method] = field(default_factory=list)
    extends: list[TypeRef] = field(default_factory=list)
    implements: list[TypeRef] = field(default_factory=list)
    package: str = ""
    imports: list[str] = field(default_factory=list)
    path: str = ""
    line: int = 0

    @property
    def qualified(self) -> str:
        return f"{self.package}.{self.name}" if self.package else self.name


def unquote(literal: str) -> str:
    body = literal[3:-3] if literal.startswith('"""') else literal[1:-1]
    return re.sub(r"\\(.)", r"\1", body)


def tokenize(source: str) -> list[Token]:
    tokens, line = [], 1
    for match in _TOKEN.finditer(source):
        kind, text = match.lastgroup, match.group()
        if kind not in ("ws", "line", "block"):
            tokens.append(Token("str" if kind == "text" else kind, text, line))
        line += text.count("\n")
    return tokens


class _Parser:
    def __init__(self, tokens: list[Token]):
        self.t = tokens
        self.i = 0

    def peek(self, offset: int = 0) -> str:
        j = self.i + offset
        return self.t[j].text if j < len(self.t) else ""

    def next(self) -> Token:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def eof(self) -> bool:
        return self.i >= len(self.t)

    def balanced(self, opening: str, closing: str) -> list[Token]:
        """Consumes a bracketed group starting at the current token; returns what is inside."""
        depth, start = 0, self.i
        while not self.eof():
            text = self.next().text
            if text == opening:
                depth += 1
            elif text == closing:
                depth -= 1
                if depth == 0:
                    return self.t[start + 1 : self.i - 1]
        return self.t[start + 1 :]

    def qualified_name(self) -> str:
        parts = [self.next().text]
        while self.peek() == "." and self.peek(1) not in ("", "."):
            self.next()
            parts.append(self.next().text)
        return ".".join(parts)

    def annotation(self) -> Annotation:
        line = self.next().line  # '@'
        name = self.qualified_name().rsplit(".", 1)[-1]
        args: dict[str, list[Token]] = {}
        if self.peek() == "(":
            for part in split_commas(self.balanced("(", ")")):
                if len(part) > 2 and part[0].kind == "id" and part[1].text == "=" and part[2].text != "=":
                    args[part[0].text] = part[2:]
                elif part:
                    args["value"] = part
        return Annotation(name, args, line)

    def modifiers(self) -> tuple[list[Annotation], set[str]]:
        annotations, mods = [], set()
        while not self.eof():
            if self.peek() == "@" and self.peek(1) != "interface":
                annotations.append(self.annotation())
            elif self.peek() in MODIFIERS:
                mods.add(self.next().text)
            elif self.peek() == "non" and self.peek(1) == "-":
                self.i += 3
            else:
                break
        return annotations, mods

    def type_ref(self) -> TypeRef | None:
        annotations, _ = self.modifiers()
        if self.eof() or (self.t[self.i].kind != "id" and self.peek() != "?"):
            return None
        if self.peek() == "?":
            self.next()
            if self.peek() in ("extends", "super"):
                self.next()
                return self.type_ref()
            return TypeRef("Object")
        name = self.next().text
        while self.peek() == "." and self.peek(1) != ".":
            self.next()
            annotations += self.modifiers()[0]
            name = self.next().text
        ref = TypeRef(name, annotations=annotations)
        if self.peek() == "<":
            self.next()
            while not self.eof() and self.peek() != ">":
                arg = self.type_ref()
                if arg is None:
                    self.next()
                    continue
                ref.args.append(arg)
                if self.peek() == ",":
                    self.next()
            if not self.eof():
                self.next()
        while True:
            self.modifiers()
            if self.peek() == "[":
                self.balanced("[", "]")
                ref.array = True
            elif self.peek() == "...":
                self.next()
                ref.array = True
            else:
                return ref

    def params(self, tokens: list[Token]) -> list[Variable]:
        out = []
        for part in split_commas(tokens, angles=True):
            sub = _Parser(part)
            annotations, mods = sub.modifiers()
            ref = sub.type_ref()
            if ref is None or sub.eof():
                continue
            name = sub.next()
            out.append(Variable(name.text, ref, annotations + ref.annotations, name.line, mods))
        return out

    def type_declaration(self, annotations: list[Annotation], found: list[JavaType]) -> None:
        if self.peek() == "@":
            self.next()
        keyword = self.next()
        name = self.next().text
        decl = JavaType(name, keyword.text, annotations, line=keyword.line)
        found.append(decl)
        if self.peek() == "<":
            self.balanced("<", ">")
        if keyword.text == "record" and self.peek() == "(":
            decl.fields = self.params(self.balanced("(", ")"))
        while not self.eof() and self.peek() != "{":
            word = self.next().text
            if word in ("extends", "implements"):
                while True:
                    ref = self.type_ref()
                    if ref:
                        (decl.extends if word == "extends" else decl.implements).append(ref)
                    if self.peek() != ",":
                        break
                    self.next()
        body = _Parser(self.balanced("{", "}"))
        if keyword.text == "enum":
            while not body.eof() and body.peek() != ";":
                if body.peek() == "(":
                    body.balanced("(", ")")
                elif body.peek() == "{":
                    body.balanced("{", "}")
                else:
                    body.next()
        body.members(decl, found)

    def members(self, owner: JavaType, found: list[JavaType]) -> None:
        while not self.eof():
            annotations, mods = self.modifiers()
            if self.eof():
                return
            word = self.peek()
            if word == ";":
                self.next()
            elif word == "{":
                self.balanced("{", "}")
            elif word == "@" or (word in TYPE_KEYWORDS and self.i + 1 < len(self.t) and self.t[self.i + 1].kind == "id"):
                self.type_declaration(annotations, found)
            else:
                start = self.i
                if word == "<":
                    self.balanced("<", ">")
                first = self.type_ref()
                if first is None:
                    self.i = start + 1
                    continue
                if self.peek() == "(" or self.peek() == "{":  # constructor or compact constructor
                    arguments = self.params(self.balanced("(", ")")) if self.peek() == "(" else []
                    while not self.eof() and self.peek() not in ("{", ";"):
                        self.next()
                    if self.peek() == "{":
                        owner.constructors.append(Method(owner.name, None, arguments, annotations, mods,
                                                         self.balanced("{", "}"), owner.line))
                    continue
                if self.eof():
                    return
                name = self.next()
                if self.peek() == "(":
                    params = self.params(self.balanced("(", ")"))
                    while not self.eof() and self.peek() not in ("{", ";"):
                        self.next()
                    body: list[Token] = []
                    if self.peek() == "{":
                        body = self.balanced("{", "}")
                    elif not self.eof():
                        self.next()
                    owner.methods.append(Method(name.text, first, params, annotations, mods, body, name.line))
                else:
                    owner.fields.append(Variable(name.text, first, annotations + first.annotations, name.line, mods))
                    depth, start = 0, self.i
                    while not self.eof():
                        text = self.next().text
                        depth += text in ("(", "{", "[")
                        depth -= text in (")", "}", "]")
                        if text == ";" and depth <= 0:
                            break
                    rest = self.t[start : self.i - 1]
                    if rest and rest[0].text == "=":
                        owner.fields[-1].init = rest[1:]


def split_commas(tokens: list[Token], angles: bool = False) -> list[list[Token]]:
    opening = {"(", "{", "["} | ({"<"} if angles else set())
    closing = {")", "}", "]"} | ({">"} if angles else set())
    parts: list[list[Token]] = [[]]
    depth = generic = 0
    for tok in tokens:
        depth += tok.text in opening
        depth -= tok.text in closing
        # In expressions `<` opens a type list only after `new Type`; elsewhere it compares.
        if not angles and tok.text == "<" and (generic or (len(parts[-1]) > 1 and parts[-1][-2].text == "new")):
            generic += 1
        elif generic and tok.text == ">":
            generic -= 1
        if tok.text == "," and depth == 0 and not generic:
            parts.append([])
        else:
            parts[-1].append(tok)
    return [p for p in parts if p]


def parse(source: str, path: str = "") -> list[JavaType]:
    parser = _Parser(tokenize(source))
    found: list[JavaType] = []
    package, imports = "", []
    try:
        while not parser.eof():
            annotations, _ = parser.modifiers()
            word = parser.peek()
            if word == "package":
                parser.next()
                package = parser.qualified_name()
            elif word == "import":
                parser.next()
                if parser.peek() == "static":
                    parser.next()
                imports.append(parser.qualified_name())
            elif word == "@" or word in TYPE_KEYWORDS:
                parser.type_declaration(annotations, found)
            elif word:
                parser.next()
    except IndexError:
        pass  # truncated or unsupported source: keep what was read
    for decl in found:
        decl.package, decl.imports, decl.path = package, imports, path
    return found
