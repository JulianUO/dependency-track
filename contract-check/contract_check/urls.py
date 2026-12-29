# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
"""What a URL expression says, without running it.

Follows literals, constants, `+`, `concat`, `String.format`, local variables, URI builders and
helpers that are a single `return`. Everything else is `\\0`: a value known only at run time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .javasrc import JavaType, Method, Token, TypeRef, split_commas, unquote

UNKNOWN = "\0"
MAX_DEPTH = 4
START = {"fromUriString", "fromHttpUrl", "fromUri", "fromPath", "create"}
KEEP = {"toString", "toUriString", "toUri", "toASCIIString", "build", "encode", "expand", "buildAndExpand", "normalize",
        "fragment", "replaceQuery", "newInstance"}
LOCAL_TYPES = {"String", "var", "URI", "UriComponentsBuilder", "UriBuilder", "UriComponents"}


@dataclass(frozen=True)
class Target:
    path: str = ""  # literals, with \0 where a value is only known at run time
    host: str | None = None
    base_known: bool = False  # False: a path prefix may be hidden in the configured base URL
    hint: frozenset = frozenset()  # words that name the base URL, to tell which service it is
    query: frozenset = frozenset()
    headers: frozenset | None = frozenset()
    requested: bool = False


@dataclass
class _Scope:
    decl: JavaType
    method: Method
    env: dict[str, str] = field(default_factory=dict)
    depth: int = 0


class Urls:
    def __init__(self, decl: JavaType, constant, resolve, close):
        self.decl, self.constant, self.resolve, self.close = decl, constant, resolve, close
        self.words: set[str] = set()
        self.query: set[str] = set()

    def text(self, tokens: list[Token], method: Method) -> str:
        return self._value(tokens, _Scope(self.decl, method), "")

    def target(self, tokens: list[Token], method: Method) -> Target:
        self.words, self.query = set(), set()
        url = self.text(tokens, method)
        hint, query = frozenset(self.words), frozenset(self.query)
        absolute = re.match(r"https?://([\w.-]+)(?::(?:\d+|\0))?", url)
        if absolute:
            host = absolute.group(1).split(".")[0]
            host = None if host == "localhost" or host.isdigit() else host
            return Target(url[absolute.end() :], host, True, hint, query)
        if built := re.match(r"https?://[^/]*", url):  # the host is only known at run time
            url = url[built.end() :]
        literal = url.lstrip(UNKNOWN)
        return Target(literal if literal.startswith("/") else "", None, False, hint, query)

    # --- evaluation ------------------------------------------------------------

    def _value(self, tokens: list[Token], scope: _Scope, before: str) -> str:
        terms: list[list[Token]] = [[]]
        depth = 0
        for tok in tokens:
            depth += tok.text in ("(", "{")
            depth -= tok.text in (")", "}")
            if tok.text == "+" and depth == 0:
                terms.append([])
            else:
                terms[-1].append(tok)
        out = ""
        for term in terms:
            piece = self._term(term, scope, before + out)
            # Unknown text in front of the first slash is the base URL: its names say which service.
            if piece.startswith(UNKNOWN) and "/" not in before + out:
                self._remember(term, scope)
            out += piece
        return out

    def _remember(self, term: list[Token], scope: _Scope) -> None:
        for tok in term:
            if tok.text in ("path", "pathSegment", "concat"):
                break  # what follows names the route, not the server
            if tok.kind != "id":
                continue
            self.words.add(tok.text)
            for v in [*scope.method.params, *scope.decl.fields]:
                if v.name == tok.text:
                    self.words |= {unquote(t.text) for a in v.annotations for part in a.args.values() for t in part if t.kind == "str"}
                    self.words |= {unquote(t.text) for t in v.init if t.kind == "str"}

    def _term(self, term: list[Token], scope: _Scope, before: str) -> str:
        if not term:
            return ""
        if term[0].text == "(" and self.close(term, 0) == len(term) - 1:
            return self._value(term[1:-1], scope, before)
        if len(term) == 1 and term[0].kind == "str":
            return unquote(term[0].text)
        if len(term) > 2 and term[1].text == "->":  # uriBuilder -> uriBuilder.path(..).build()
            body = term[2:]
            if body[0].text == "{":
                words = [t.text for t in body]
                if words.count("return") != 1:
                    return UNKNOWN
                body = body[words.index("return") + 1 : -2]
            scope = _Scope(scope.decl, scope.method, {**scope.env, term[0].text: UNKNOWN}, scope.depth)
            return self._value(body, scope, before)
        if (term[0].text not in scope.env) and (value := self.constant(scope.decl, term)) is not None:
            return value

        links: list[tuple[str, list[list[Token]]]] = []
        if term[0].text == "new":
            if len(term) > 3 and term[1].text == "URI":
                arguments = split_commas(term[3 : self.close(term, 2)])
                return self._value(arguments[0], scope, before) if len(arguments) == 1 else UNKNOWN
            return UNKNOWN
        head, i, call = term[0], 1, None
        if i < len(term) and term[i].text == "(":
            end = self.close(term, i)
            call, i = split_commas(term[i + 1 : end]), end + 1
        while i + 1 < len(term) and term[i].text == ".":
            name = term[i + 1].text
            if i + 2 < len(term) and term[i + 2].text == "(":
                end = self.close(term, i + 2)
                links.append((name, split_commas(term[i + 3 : end])))
                i = end + 1
            else:
                links.append((name, None))
                i += 2
        if i < len(term):
            return UNKNOWN

        if head.kind == "str":
            current = unquote(head.text)
        elif call is not None:
            current = self._inline(scope.decl, head.text, call, scope)
        elif head.text in scope.env:
            current = scope.env[head.text]
        elif head.text == "this" and links and links[0][1] is not None:
            name, arguments = links.pop(0)
            current = self._inline(scope.decl, name, arguments, scope)
        elif head.text == "String" and links and links[0][0] == "format":
            _, arguments = links.pop(0)
            values = iter(self._value(a, scope, before) for a in arguments[1:])
            current = re.sub(r"%[sd]", lambda _: next(values, UNKNOWN), self._value(arguments[0], scope, before)) if arguments else UNKNOWN
        elif head.text in ("UriComponentsBuilder", "UriBuilder", "URI") and links:
            current = ""
        elif links and links[0][1] is not None and (other := self.resolve(TypeRef(head.text), scope.decl)):
            name, arguments = links.pop(0)
            current = self._inline(other, name, arguments, scope)
        else:
            current = self._local(head.text, scope, before)

        for name, arguments in links:
            values = [] if arguments is None else arguments
            if name == "concat" and len(values) == 1:
                current += self._value(values[0], scope, before + current)
            elif name == "path" and len(values) == 1:
                current += "/" + self._value(values[0], scope, before + current)
            elif name == "pathSegment":
                for value in values:
                    current += "/" + self._value(value, scope, before + current)
            elif name in START and len(values) == 1:
                current = self._value(values[0], scope, before)
            elif name in ("queryParam", "queryParamIfPresent") and values:
                self.query.add(self._value(values[0], scope, before + current))
            elif name == "replace" and len(values) == 2 and len(values[0]) == 1 and values[0][0].text.startswith('"{'):
                continue  # filling a {template} keeps the shape of the path
            elif name not in KEEP and name != "queryParams":
                current = UNKNOWN
        return current

    def _local(self, name: str, scope: _Scope, before: str) -> str:
        body = scope.method.body
        words = [t.text for t in body]
        assigned = [k for k, w in enumerate(words[:-2]) if w == name and words[k + 1] == "=" != words[k + 2]]
        appended = any(w == name and words[k + 1 : k + 3] == ["+", "="] for k, w in enumerate(words[:-2]))
        # `builder.path(x);` changes a builder outside its declaration.
        mutated = any(w == name and words[k + 1 : k + 2] == ["."] and words[k + 2] in ("path", "pathSegment")
                      and (k == 0 or words[k - 1] in (";", "{", "}")) for k, w in enumerate(words[:-2]))
        if len(assigned) != 1 or appended or mutated or assigned[0] == 0 or words[assigned[0] - 1] not in LOCAL_TYPES:
            return UNKNOWN
        start = end = assigned[0] + 2
        depth = 0
        while end < len(body) and not (body[end].text == ";" and depth == 0):
            depth += body[end].text in ("(", "{")
            depth -= body[end].text in (")", "}")
            end += 1
        if scope.depth >= MAX_DEPTH:
            return UNKNOWN
        inner = _Scope(scope.decl, scope.method, scope.env, scope.depth + 1)
        return self._value(body[start:end], inner, before)

    def _inline(self, owner: JavaType, name: str, arguments: list[list[Token]], scope: _Scope) -> str:
        """A helper that only returns an expression, with its parameters bound to the arguments."""
        found = [m for m in owner.methods if m.name == name and len(m.params) == len(arguments)]
        if len(found) != 1 or scope.depth >= MAX_DEPTH or any(p.type.array for p in found[0].params):
            return UNKNOWN
        words = [t.text for t in found[0].body]
        if words.count("return") != 1 or {"if", "for", "while", "switch", "try", "?"} & set(words):
            return UNKNOWN
        env = {p.name: self._value(a, scope, "") for p, a in zip(found[0].params, arguments)}
        expression = found[0].body[words.index("return") + 1 : -1]
        return self._value(expression, _Scope(owner, found[0], env, scope.depth + 1), "")
