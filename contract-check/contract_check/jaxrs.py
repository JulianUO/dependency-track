# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
"""Outbound calls made with the JAX-RS client API: `client.target(...).path(...).request().get()`.

Follows targets and builders held in locals, fields and same-class helper methods, in source order.
Branches are not evaluated, so a parameter added inside an `if` counts as sent.
"""

from __future__ import annotations

import re
from dataclasses import replace

from .javasrc import JavaType, Method, Token, TypeRef, Variable, _Parser, split_commas
from .urls import Target, Urls

VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "head": "HEAD", "options": "OPTIONS"}
BUILD = {"buildGet": "GET", "buildPost": "POST", "buildPut": "PUT", "buildDelete": "DELETE"}
HOLDERS = {"WebTarget", "Builder", "Invocation.Builder"}


def uses_jaxrs_client(decl: JavaType) -> bool:
    return any(".ws.rs" in i for i in decl.imports)


class Evaluator:
    def __init__(self, decl: JavaType, urls: Urls):
        self.decl, self.urls, self.close = decl, urls, urls.close
        self.found: list[dict] = []
        self.unread = 0
        self.helpers: dict[str, Target | None] = {}
        self.fields: dict[str, Target | None] = {f.name: None for f in decl.fields if f.type.name in HOLDERS}
        for f in decl.fields:
            if f.init:
                self.scan(Method("<field>", None, [], [], set(), [*_name_equals(f), *f.init], f.line), dict(self.fields), quiet=True)
        for method in [*decl.constructors, *(m for m in decl.methods if any(a.name == "PostConstruct" for a in m.annotations))]:
            self.scan(method, dict(self.fields), quiet=True)

    # --- chains --------------------------------------------------------------

    def helper(self, name: str) -> Target | None:
        if name not in self.helpers:
            self.helpers[name] = None  # recursion guard
            method = next((m for m in self.decl.methods if m.name == name), None)
            if method and method.returns and method.returns.name in HOLDERS:
                self.helpers[name] = self.scan(method, dict(self.fields), quiet=True)
        return self.helpers[name]

    def links(self, body: list[Token], i: int):
        """The `.name(args)` links that follow position i."""
        while i + 2 < len(body) and body[i].text == "." and body[i + 1].kind == "id":
            j = i + 2
            if body[j].text == "<":
                while j < len(body) and body[j].text != "(":
                    j += 1
            if j >= len(body) or body[j].text != "(":
                return
            end = self.close(body, j)
            yield body[i + 1].text, split_commas(body[j + 1 : end]), body[i + 1].line, end + 1
            i = end + 1

    def scan(self, method: Method, env: dict[str, Target | None], quiet: bool = False) -> Target | None:
        """Walks a body in order; returns what its `return` statement yields."""
        body, returned, responses, i = method.body, None, {}, 0
        for p in method.params:
            if p.type.name in HOLDERS:
                env[p.name] = None
        while i < len(body):
            word = body[i].text
            previous = body[i - 1].text if i else ""
            own = previous != "." or (i >= 2 and body[i - 2].text == "this")
            state, start, position, matched = None, i, i + 1, False
            if word == "target" and previous == "." and i + 1 < len(body) and body[i + 1].text == "(":
                end = self.close(body, i + 1)
                state, position, matched = self.urls.target(body[i + 2 : end], method), end + 1, True
                start = self.receiver_start(body, i - 1)
            elif body[i].kind == "id" and own and word in env and i + 1 < len(body) and body[i + 1].text == ".":
                state, matched = env[word], True
                start = i - 2 if previous == "." else i
            elif body[i].kind == "id" and previous != "." and i + 1 < len(body) and body[i + 1].text == "(" and self.helper(word):
                state, position, matched = self.helper(word), self.close(body, i + 1) + 1, True
            elif word == "readEntity" and previous == "." and i >= 2 and body[i - 2].text in responses:
                _set_response(responses[body[i - 2].text], _type(body[i + 2 : self.close(body, i + 1)]))
            if not matched:
                i += 1
                continue
            call = None
            for name, args, line, after in self.links(body, position):
                position = after
                if call:
                    if name == "readEntity" and args:
                        _set_response(call, _type(args[0]))
                    continue
                if state is None:
                    if name in VERBS or name == "method":
                        self.unread += not quiet
                        break
                    continue
                if name == "path" and args:
                    state = replace(state, path=f"{state.path}/{self.urls.text(args[0], method)}")
                elif name == "queryParam" and args:
                    key = self.urls.text(args[0], method)
                    state = replace(state, query=state.query | {key})
                elif name == "request":
                    state = replace(state, requested=True)
                elif name == "header" and args and state.headers is not None:
                    state = replace(state, headers=state.headers | {self.urls.text(args[0], method)})
                elif name in ("headers", "register"):
                    state = replace(state, headers=None)
                elif state.requested and (name in VERBS or name in BUILD or name == "method"):
                    verb = VERBS.get(name) or BUILD.get(name) or (self.urls.text(args[0], method) if args else "")
                    rest = args[1:] if name == "method" else args
                    call = {"method": verb.upper(), "state": state, "line": line, "body": None, "response": None, "owner": method.name}
                    if rest and verb in ("POST", "PUT", "PATCH", "DELETE") and [t.text for t in rest[0][:2]] == ["Entity", "."]:
                        entity = split_commas(rest[0][4:-1])
                        call["body"] = _serialized(entity[0]) if entity else None
                        rest = rest[1:]
                    if rest:
                        call["response"] = _type(rest[0])
                    if not quiet:
                        self.found.append(call | {"method_ref": method})
            # Where did the value go?
            before = body[start - 1].text if start else ""
            if before == "=" and start >= 2 and body[start - 2].kind == "id":
                name = body[start - 2].text
                if call:
                    responses[name] = call
                else:
                    env[name] = state
                    if name in self.fields:
                        self.fields[name] = state
            elif before == "return" and not call:
                returned = state
            elif not call and state is not None and word in env and position > i + 1:
                env[word] = state if state.requested else env[word]  # builder.header(...) mutates the builder
            i = max(position, i + 1)
        return returned

    @staticmethod
    def receiver_start(body: list[Token], dot: int) -> int:
        """First token of the expression in front of `.target`."""
        i = dot - 1
        while i > 0:
            if body[i].text == ")":
                depth = 0
                while i >= 0:
                    depth += body[i].text == ")"
                    depth -= body[i].text == "("
                    if depth == 0:
                        break
                    i -= 1
                i -= 1
            if i >= 1 and body[i - 1].text == ".":
                i -= 2
            else:
                break
        return max(i, 0)


def trim_query(path: str) -> str:
    """`"/search" + filters`: a value stuck to a segment is a query string, not part of the route."""
    return re.sub(r"(?<=[^/=\0])\0+$", "", path)


def _set_response(call: dict, ref: TypeRef | None) -> None:
    """The first type read that is not an error payload."""
    if ref and not call["response"] and not re.search(r"Error|Fault|Problem|Exception", ref.name):
        call["response"] = ref


def _serialized(tokens: list[Token]) -> list[Token]:
    """`mapper.writeValueAsString(x)` sends x."""
    words = [t.text for t in tokens]
    if "writeValueAsString" in words and words[-1] == ")":
        return tokens[words.index("writeValueAsString") + 2 : -1]
    return tokens


def _name_equals(field: Variable) -> list[Token]:
    return [Token("id", field.name, field.line), Token("op", "=", field.line)]


def _type(tokens: list[Token]) -> TypeRef | None:
    words = [t.text for t in tokens]
    if len(words) == 3 and words[1:] == [".", "class"]:
        return TypeRef(words[0])
    if words[:2] == ["new", "GenericType"]:
        ref = _Parser(tokens[1:]).type_ref()
        return ref.args[0] if ref and ref.args else None
    return None
