# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
"""What one repository exposes (endpoints) and what it calls (outbound calls)."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from .jaxrs import HOLDERS, Evaluator, trim_query, uses_jaxrs_client
from .javasrc import _Parser, Annotation, JavaType, Method, Token, TypeRef, Variable, parse, split_commas, unquote

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".idea"}
# Build output only next to a build file: `adapter/out` is a normal Java package.
BUILD_DIRS = {"target", "build", "dist", "out", "vendor", "coverage"}
BUILD_FILES = {"pom.xml", "build.gradle", "build.gradle.kts", "package.json"}
TEST_PATH = re.compile(r"(^|/)(src/(test|it|integrationTest|testFixtures)|__tests__)/|^(tests?|e2e)/.*\.[jt]sx?$|\.(test|spec)\.[jt]sx?$")
MAX_BYTES = 1_500_000

SPRING_VERBS = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH", "DeleteMapping": "DELETE", "RequestMapping": None}
JAXRS_VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
JAXRS_PARAMS = {"PathParam", "QueryParam", "HeaderParam", "CookieParam", "FormParam", "BeanParam", "MatrixParam", "FormDataParam", "Context", "Auth", "Suspended"}
AUTHZ = re.compile(r"(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermissionRequired|Permissions?|RequiresPermissions?|PermitAll|DenyAll|Public|AllowAccess|\w*NotRequired|Authorized?\w*)$")


@dataclass
class Endpoint:
    method: str
    path: str
    service: str
    owner: JavaType
    handler: Method
    body: Variable | None
    required_query: list[str] = field(default_factory=list)
    required_headers: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def authorization(self) -> list[str]:
        return [a.name for a in self.handler.annotations + self.owner.annotations if AUTHZ.match(a.name)]


@dataclass
class Call:
    method: str
    path: str
    service: str
    target: str | None
    file: str
    line: int
    owner: str
    body: TypeRef | None = None
    response: TypeRef | None = None
    query: set[str] | None = None  # None: the call does not say which parameters it sends
    headers: set[str] | None = None
    context: JavaType | None = None
    partial: bool = False  # only the end of the path is known
    hint: frozenset = frozenset()


@dataclass
class Service:
    name: str
    root: Path
    types: dict[str, list[JavaType]] = field(default_factory=dict)
    endpoints: list[Endpoint] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    ignores: dict[str, dict[int, set[str]]] = field(default_factory=dict)
    names: set[str] = field(default_factory=set)
    unreadable: list[str] = field(default_factory=list)
    open_routes: bool = False  # some routes could not be read, so a missing one proves nothing
    unread_calls: int = 0
    sources: dict[str, list[str]] = field(default_factory=dict)
    base_urls: set[str] = field(default_factory=set)

    def resolve(self, ref: TypeRef | None, context: JavaType | None) -> JavaType | None:
        """The declaration of a type name, only when it is unambiguous."""
        if ref is None:
            return None
        candidates = self.types.get(ref.name, [])
        if len(candidates) <= 1 or context is None:
            return candidates[0] if len(candidates) == 1 else None
        imported = [c for c in candidates if any(i == c.qualified or i.endswith(f".{context.name}.{c.name}") for i in context.imports)]
        if len(imported) == 1:
            return imported[0]
        local = [c for c in candidates if c.path == context.path] or [c for c in candidates if c.package == context.package]
        return local[0] if len(local) == 1 else None


def constant(service: Service, context: JavaType, tokens: list[Token], seen: frozenset = frozenset()) -> str | None:
    """A String expression made of literals and `static final` constants, or None."""
    terms: list[list[Token]] = [[]]
    for tok in tokens:
        if tok.text == "+":
            terms.append([])
        else:
            terms[-1].append(tok)
    out = ""
    for term in terms:
        if len(term) == 1 and term[0].kind == "str":
            out += unquote(term[0].text)
            continue
        words = [t.text for t in term]
        if not words or words[1::2] != ["."] * (len(words) // 2) or len(words) % 2 == 0:
            return None
        owner = context if len(words) == 1 else service.resolve(TypeRef(words[-3]), context)
        found = next((f for f in owner.fields if f.name == words[-1] and f.init), None) if owner else None
        if found is None and len(words) == 1:
            owners = _supertypes(service, context, {context.qualified})[0]
            owners += [t for i in context.imports if i.endswith(f".{words[0]}")
                       for t in [service.resolve(TypeRef(i.split(".")[-2]), context)] if t]
            for candidate in owners:
                if found := next((f for f in candidate.fields if f.name == words[0] and f.init), None):
                    owner = candidate
                    break
        if found is None or (owner.kind != "interface" and "final" not in found.modifiers) or (owner.qualified, found.name) in seen:
            return None
        value = constant(service, owner, found.init, seen | {(owner.qualified, found.name)})
        if value is None:
            return None
        out += value
    return out


def mapped_paths(service: Service, context: JavaType, found: Annotation | None) -> list[str]:
    """The paths of a mapping annotation. An unreadable one opens the service's routes."""
    tokens = next((found.args[k] for k in ("value", "path", "url") if k in found.args), []) if found else []
    if not tokens:
        return [""]
    if tokens[0].text == "{" and tokens[-1].text == "}":
        parts = split_commas(tokens[1:-1])
    else:
        parts = [tokens]
    out = []
    for part in parts:
        value = constant(service, context, part)
        if value is None:
            service.open_routes = True
        else:
            out.append(value)
    return out


def normalize_path(path: str) -> str:
    path = re.sub(r"\{\*\w+\}", "**", path)
    path = re.sub(r"\$\{[^}]*\}|\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}|:[A-Za-z_]\w*|%[sd]", "{}", path.split("?")[0].split("#")[0])
    path = re.sub(r"[^/]*\{\}[^/]*", "{}", path)
    return "/" + "/".join(p for p in path.split("/") if p)


def join_path(*parts: str) -> str:
    return normalize_path("/".join(p.strip("/") for p in parts if p and p.strip("/")))


def files(root: Path):
    for base, dirs, names in os.walk(root):
        build = bool(BUILD_FILES & set(names))
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (build and d in BUILD_DIRS)
                         and not os.path.islink(os.path.join(base, d)))
        for name in sorted(names):
            path = Path(base) / name
            if not path.is_symlink() and path.stat().st_size <= MAX_BYTES:
                yield path.relative_to(root).as_posix(), path


def annotation(items: list[Annotation], *names: str) -> Annotation | None:
    return next((a for a in items if a.name in names), None)


def _context_path(rel: str, text: str) -> str:
    if rel.endswith(".properties"):
        match = re.search(r"^\s*(?:server\.servlet\.context-path|quarkus\.http\.root-path)\s*=\s*(\S+)", text, re.M)
    else:
        match = re.search(r"^server:\s*\n(?:[ \t]+.*\n)*?[ \t]+servlet:\s*\n(?:[ \t]+.*\n)*?[ \t]+context-path:\s*['\"]?([^\s'\"]+)", text, re.M)
    return match.group(1) if match and not match.group(1).startswith("$") else ""


def load(name: str, root: Path, prefix: str | None = None, aliases: list[str] | None = None) -> Service:
    service = Service(name, root, names={name, *(aliases or [])})
    java: list[JavaType] = []
    scripts: list[tuple[str, str]] = []
    context = ""
    for rel, path in files(root):
        if TEST_PATH.search(rel):
            continue
        suffix = path.suffix
        is_config = re.fullmatch(r"(application|bootstrap)(-prod)?\.(properties|ya?ml)", path.name)
        if suffix not in (".java", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue") and not is_config:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if is_config:
            context = context or _context_path(rel, text)
            declared = re.search(r"^\s*(?:spring|quarkus)\.application\.name\s*=\s*([\w-]+)\s*$", text, re.M) or re.search(
                r"^(?:spring|quarkus):[ \t]*\n(?:(?:[ \t]+.*)?\n)*?[ \t]+application:[ \t]*\n[ \t]+name:[ \t]*([\w-]+)", text, re.M)
            if declared:
                service.names.add(declared.group(1))
            continue
        service.sources[rel] = text.split("\n")
        for number, line in enumerate(service.sources[rel], 1):
            marker = re.search(r"contract-check:ignore\s+([A-Z]{2}\d{3}(?:\s*,\s*[A-Z]{2}\d{3})*)", line)
            if marker:
                service.ignores.setdefault(rel, {})[number] = {r.strip() for r in marker.group(1).split(",")}
        if suffix == ".java":
            try:
                java += parse(text, rel)
            except RecursionError:
                service.unreadable.append(rel)
        else:
            text = strip_comments(text)
            service.base_urls.update(re.findall(r"\bbaseURL\s*:\s*([^,}\n]+)", text))
            scripts.append((rel, text))
    for decl in java:
        service.types.setdefault(decl.name, []).append(decl)
    base = prefix if prefix is not None else context
    applications: dict[str, str] = {}
    for t in java:
        if found := annotation(t.annotations, "ApplicationPath"):
            applications[_module(root, t.path)] = next(iter(mapped_paths(service, t, found)), "")
    for decl in java:
        if annotation(decl.annotations, "FeignClient", "RegisterRestClient") or (decl.kind == "interface" and annotation(decl.annotations, "HttpExchange")):
            _feign(service, decl)
        else:
            _endpoints(service, _inherit(service, decl), base, applications.get(_module(root, decl.path), next(iter(applications.values()))
                       if len(applications) == 1 else "") if prefix is None else "")
        for method in decl.methods:
            _rest_calls(service, decl, method)
        if uses_jaxrs_client(decl):
            _jaxrs_calls(service, decl)
        _base_class_calls(service, decl)
    for rel, text in scripts:
        _script_calls(service, rel, text)
    return service


def _supertypes(service: Service, decl: JavaType, seen: set) -> tuple[list[JavaType], bool]:
    out, unknown = [], False
    for ref in decl.extends + decl.implements:
        parent = service.resolve(ref, decl)
        if parent is None:
            unknown = True
        elif parent.qualified not in seen:
            seen.add(parent.qualified)
            more, missing = _supertypes(service, parent, seen)
            out += [parent, *more]
            unknown = unknown or missing
    return out, unknown


def _inherit(service: Service, decl: JavaType) -> JavaType:
    """The class with the mapping annotations declared on its interfaces and superclasses."""
    if decl.kind != "class" or "abstract" in (getattr(decl, "modifiers", None) or set()):
        return decl
    parents, unknown = _supertypes(service, decl, {decl.qualified})
    signature = lambda m: (m.name, tuple(p.type.name for p in m.params))
    methods = {signature(m): m for m in decl.methods}  # by parameter types: overloads map different routes
    for parent in parents:
        for inherited in parent.methods:
            key = signature(inherited)
            if key not in methods:  # a generic parameter is named differently on each side
                alike = [k for k, m in methods.items() if m.name == inherited.name and len(m.params) == len(inherited.params)
                         and any(a.name == "Override" for a in m.annotations)
                         and any(len(p.type.name) <= 2 for p in inherited.params)]
                key = alike[0] if len(alike) == 1 else key
            own = methods.get(key)
            if own is None:
                methods[key] = inherited
                continue
            have = {a.name for a in own.annotations}
            params = [replace(p, annotations=p.annotations + [a for a in q.annotations if a.name not in {x.name for x in p.annotations}])
                      for p, q in zip(own.params, inherited.params)]
            methods[key] = replace(own, params=params, annotations=own.annotations + [a for a in inherited.annotations if a.name not in have])
    annotations = list(decl.annotations)
    for parent in parents:
        annotations += [a for a in parent.annotations if a.name not in {x.name for x in annotations}]
    if unknown and (annotation(annotations, "RestController", "Controller", "Path") or decl.name.endswith(("Resource", "Controller"))):
        if any(annotation(m.annotations, "Override") and not annotation(m.annotations, "Path", *SPRING_VERBS, *JAXRS_VERBS) for m in methods.values()):
            service.open_routes = True
    return replace(decl, annotations=annotations, methods=list(methods.values()))


def _module(root: Path, rel: str) -> str:
    """The closest directory with a build file."""
    for parent in Path(rel).parents:
        if any((root / parent / name).is_file() for name in BUILD_FILES):
            return parent.as_posix()
    return "."


def _spring_mapping(annotations: list[Annotation]) -> tuple[list[str], Annotation] | None:
    mapping = annotation(annotations, *SPRING_VERBS)
    if mapping is None:
        return None
    verb = SPRING_VERBS[mapping.name]
    verbs = [verb] if verb else re.findall(r"RequestMethod\.(\w+)|\b(GET|POST|PUT|PATCH|DELETE)\b", mapping.raw("method"))
    verbs = [v if isinstance(v, str) else v[0] or v[1] for v in verbs] or ["ANY"]
    return verbs, mapping


def _param_name(param: Variable, found: Annotation) -> str:
    return next(iter(found.strings("value", "name")), param.name)


def _spring_required(method: Method, kind: str) -> list[str]:
    out = []
    for param in method.params:
        found = annotation(param.annotations, kind)
        if found is None or found.raw("required") == "false" or "defaultValue" in found.args:
            continue
        if param.type.name in ("Optional", "Map", "MultiValueMap", "HttpHeaders") or annotation(param.annotations, "Nullable"):
            continue
        if kind == "RequestParam" and param.type.name in ("boolean",):
            continue
        out.append(_param_name(param, found))
    return out


def _endpoints(service: Service, decl: JavaType, base: str, application: str) -> None:
    class_spring = annotation(decl.annotations, "RequestMapping")
    spring_bases = mapped_paths(service, decl, class_spring)
    class_path = annotation(decl.annotations, "Path")
    is_controller = annotation(decl.annotations, "RestController", "Controller")
    for method in decl.methods:
        mapping = _spring_mapping(method.annotations)
        if mapping and is_controller:
            body = next((p for p in method.params if annotation(p.annotations, "RequestBody")), None)
            for prefix in spring_bases:
                for verb in mapping[0]:
                    for path in mapped_paths(service, decl, mapping[1]):
                        service.endpoints.append(Endpoint(
                            verb, join_path(base, prefix, path), service.name, decl, method, body,
                            _spring_required(method, "RequestParam"), _spring_required(method, "RequestHeader")))
        verb = next((a.name for a in method.annotations if a.name in JAXRS_VERBS), None)
        if class_path and not verb and annotation(method.annotations, "Path"):
            service.open_routes = True  # a sub-resource locator serves routes declared elsewhere
        if verb and class_path and decl.kind != "interface":
            sub = annotation(method.annotations, "Path")
            body = next((p for p in method.params if not any(a.name in JAXRS_PARAMS for a in p.annotations)), None)
            for outer in mapped_paths(service, decl, class_path):
                for inner in mapped_paths(service, decl, sub):
                    service.endpoints.append(Endpoint(verb, join_path(base, application, outer, inner), service.name, decl, method, body))


def _feign(service: Service, decl: JavaType) -> None:
    client = annotation(decl.annotations, "FeignClient", "RegisterRestClient", "HttpExchange")
    url = next(iter(client.strings("url", "baseUri")), "")
    target = next(iter(client.strings("name", "value", "configKey", "serviceId")), None) if client.name != "HttpExchange" else None
    host = re.match(r"https?://([\w-]+)", url)
    if host and (host.group(1) == "localhost" or host.group(1).isdigit()):
        host = None
    base = next(iter(mapped_paths(service, decl, client) if "path" in client.args and "value" not in client.args else client.strings("path")), "") or (re.sub(r"^https?://[^/]+|^\$\{[^}]*\}", "", url))
    class_mapping = annotation(decl.annotations, "RequestMapping", "Path")
    if class_mapping:
        base = join_path(base, next(iter(mapped_paths(service, decl, class_mapping)), ""))
    for method in decl.methods:
        mapping = _spring_mapping(method.annotations)
        jax = next((a.name for a in method.annotations if a.name in JAXRS_VERBS), None)
        exchange = next((a for a in method.annotations if a.name.endswith("Exchange")), None)
        if mapping:
            verbs, paths = mapping[0], mapped_paths(service, decl, mapping[1])
        elif exchange:
            verbs, paths = [exchange.name[:-8].upper() or "ANY"], mapped_paths(service, decl, exchange)
        elif jax:
            sub = annotation(method.annotations, "Path")
            verbs, paths = [jax], mapped_paths(service, decl, sub)
        else:
            continue
        body = next((p for p in method.params if annotation(p.annotations, "RequestBody")), None)
        if jax and body is None:
            body = next((p for p in method.params if not any(a.name in JAXRS_PARAMS for a in p.annotations)), None)
        query: set[str] | None = set()
        headers: set[str] | None = set()
        for param in method.params:
            if found := annotation(param.annotations, "RequestParam", "QueryParam"):
                if param.type.name in ("Map", "MultiValueMap"):
                    query = None
                elif query is not None:
                    query.add(_param_name(param, found))
            if found := annotation(param.annotations, "RequestHeader", "HeaderParam"):
                if param.type.name in ("Map", "MultiValueMap", "HttpHeaders"):
                    headers = None
                elif headers is not None:
                    headers.add(_param_name(param, found))
            if annotation(param.annotations, "SpringQueryMap", "QueryMap", "BeanParam", "ModelAttribute"):
                query = None
        # Interceptors add headers that the interface never shows.
        if "configuration" in client.args or not headers or any(
                "feign.RequestInterceptor" in t.imports or any(r.name == "RequestInterceptor" for r in t.implements)
                for found in service.types.values() for t in found):
            headers = None
        for path in paths:
            if query is not None:
                query |= set(re.findall(r"[?&]([\w.-]+)", path))
            for verb in verbs:
                service.calls.append(Call(
                    verb, join_path(base, path), service.name, host.group(1) if host else target, decl.path, method.line,
                    f"{decl.name}.{method.name}", body.type if body else None, method.returns, query, headers, decl))


# --- imperative clients ------------------------------------------------------

REST_TEMPLATE = {
    "getForObject": "GET", "getForEntity": "GET", "postForObject": "POST", "postForEntity": "POST",
    "postForLocation": "POST", "patchForObject": "PATCH", "put": "PUT", "delete": "DELETE", "exchange": None,
}


def _close(tokens: list[Token], start: int) -> int:
    depth = 0
    for j in range(start, len(tokens)):
        depth += tokens[j].text in ("(", "[", "{")
        depth -= tokens[j].text in (")", "]", "}")
        if depth == 0:
            return j
    return len(tokens) - 1


def _url(expression: list[Token], constants: dict[str, str]) -> tuple[str, str | None] | None:
    """(path, target host) of a URL expression made of literals, constants and variables."""
    pieces = []
    terms: list[list[Token]] = [[]]
    depth = 0
    for tok in expression:
        depth += tok.text == "("
        depth -= tok.text == ")"
        if tok.text == "+" and depth == 0:
            terms.append([])
        else:
            terms[-1].append(tok)
    for term in terms:
        if len(term) == 1 and term[0].kind == "str":
            pieces.append(unquote(term[0].text))
        elif len(term) == 1 and term[0].text in constants:
            pieces.append(constants[term[0].text])
        else:
            pieces.append("\0")
    text = "".join(pieces)
    host = re.match(r"https?://([\w-]+)(?::\d+)?", text)
    path = text[host.end() :] if host else re.sub(r"^\0", "", text)
    if not path.startswith("/") or not any(seg and "\0" not in seg and "{" not in seg for seg in path.split("?")[0].split("/")):
        return None
    return normalize_path(path.replace("\0", "{}")), host.group(1) if host else None


def _local_type(method: Method, expression: list[Token], decl: JavaType) -> TypeRef | None:
    words = [t.text for t in expression]
    if len(words) >= 2 and words[0] == "new":
        return TypeRef(words[1])
    if len(words) != 1:
        return None
    for variable in method.params + decl.fields:
        if variable.name == words[0]:
            return variable.type
    body = method.body
    for j in range(1, len(body) - 1):
        if body[j].text == words[0] and body[j + 1].text in ("=", ";", ":") and body[j - 1].kind == "id":
            if body[j - 1].text == "var":
                return TypeRef(body[j + 3].text) if body[j + 2].text == "new" else None
            return TypeRef(body[j - 1].text)
    return None


def _names(decl: JavaType, expression: list[Token]) -> frozenset:
    """Words that name the base of a URL expression, to tell which service it is."""
    words = {t.text for t in expression if t.kind == "id"}
    for f in decl.fields:
        if f.name in words:
            words |= {unquote(t.text) for t in f.init if t.kind == "str"}
            words |= {unquote(t.text) for a in f.annotations for part in a.args.values() for t in part if t.kind == "str"}
    return frozenset(w for w in words if re.search(r"(?i)url|uri|host|endpoint|service", w))


def _class_literal(args: list[list[Token]]) -> TypeRef | None:
    for arg in args:
        words = [t.text for t in arg]
        if len(words) == 3 and words[1:] == [".", "class"]:
            return TypeRef(words[0])
    return None


def _rest_calls(service: Service, decl: JavaType, method: Method) -> None:
    body = method.body
    constants = {
        f.name: c for f in decl.fields
        if "final" in f.modifiers and f.init and (c := constant(service, decl, f.init)) is not None
    }
    literal_base = None
    for k in range(1, len(body) - 2):
        if body[k].text == "baseUrl" and body[k - 1].text == "." and body[k + 2].kind == "str":
            literal_base = unquote(body[k + 2].text)
    for f in decl.fields:
        for k, tok in enumerate(f.init[:-2]):
            if tok.text == "baseUrl" and f.init[k + 2].kind == "str":
                literal_base = unquote(f.init[k + 2].text)
    uses_web_client = any("WebClient" in i or "RestClient" in i for i in decl.imports)
    uses_rest_template = any(i.endswith(("RestTemplate", "RestOperations", "TestRestTemplate")) for i in decl.imports)
    for j in range(len(body) - 2):
        name = body[j].text
        if body[j - 1].text != "." or body[j + 1].text != "(" if j else True:
            continue
        end = _close(body, j + 1)
        args = split_commas(body[j + 2 : end])
        call = None
        receiver = body[j - 2].text if j >= 2 else ""
        declared = _local_type(method, [body[j - 2]], decl) if j >= 2 and body[j - 2].kind == "id" else None
        is_template = declared.name.endswith(("RestTemplate", "RestOperations")) if declared else bool(re.search(r"(?i)rest|template", receiver))
        if uses_rest_template and name in REST_TEMPLATE and args and is_template:
            verb = REST_TEMPLATE[name]
            if verb is None:
                found = re.search(r"HttpMethod\.(\w+)", " ".join("".join(t.text for t in a) for a in args[1:2]))
                verb = found.group(1) if found else None
            url = _url(args[0], constants)
            if verb and url:
                sent = None
                if name in ("postForObject", "postForEntity", "patchForObject", "put") and len(args) > 1:
                    sent = _local_type(method, args[1], decl)
                    if sent is not None and sent.name == "HttpEntity":
                        sent = None
                if name == "exchange" and len(args) > 2:
                    entity = [t.text for t in args[2]]
                    if entity[:2] == ["new", "HttpEntity"] and "(" in entity:
                        inner = split_commas(args[2][entity.index("(") + 1 : -1])
                        sent = _local_type(method, inner[0], decl) if inner else None
                call = Call(verb, url[0], service.name, url[1], decl.path, body[j].line, f"{decl.name}.{method.name}",
                            sent, _class_literal(args[1:]), context=decl, partial=not url[1], hint=_names(decl, args[0]))
            else:
                service.unread_calls += 1
        elif uses_web_client and name == "uri" and args:
            url = _url(args[0], constants)
            if url and literal_base and not url[1]:
                host = re.match(r"https?://([\w-]+)(?::\d+)?", literal_base)
                url = (join_path(literal_base[host.end() :] if host else literal_base, url[0]), host.group(1) if host else None)
            elif url is None:
                service.unread_calls += 1
            verb = None
            for back in range(j - 2, max(j - 30, -1), -1):
                if body[back].text in ("get", "post", "put", "patch", "delete") and body[back + 1].text == "(":
                    verb = body[back].text.upper()
                    break
                if body[back].text == ";":
                    break
            if verb and url:
                call = Call(verb, url[0], service.name, url[1], decl.path, body[j].line, f"{decl.name}.{method.name}", context=decl,
                            partial=not url[1] and literal_base is None, hint=_names(decl, args[0]))
                k = end + 1
                while k < len(body) - 1 and body[k].text != ";":
                    if body[k].text in ("bodyValue", "body") and body[k + 1].text == "(":
                        call.body = _local_type(method, body[k + 2 : _close(body, k + 1)], decl)
                    if body[k].text in ("bodyToMono", "bodyToFlux", "toEntity", "body") and body[k + 1].text == "(":
                        call.response = _class_literal([body[k + 2 : _close(body, k + 1)]]) or call.response
                    k += 1
        if call:
            service.calls.append(call)


def _jaxrs_calls(service: Service, decl: JavaType) -> None:
    constants = {f.name: c for f in decl.fields
                 if "final" in f.modifiers and f.init and (c := constant(service, decl, f.init)) is not None}
    evaluator = Evaluator(decl, constants, _close, lambda term: constant(service, decl, term))
    for method in decl.methods:
        if method.returns and method.returns.name in HOLDERS:
            continue
        evaluator.scan(method, dict(evaluator.fields))
    # A filter adds headers that the calling code never shows.
    filtered = any("ClientRequestFilter" in r.name for found in service.types.values() for t in found for r in t.implements)
    service.unread_calls += evaluator.unread
    for found in evaluator.found:
        state, method = found["state"], found["method_ref"]
        path = normalize_path(trim_query(state.path).replace("\0", "{}"))
        if not any(part != "{}" for part in path.split("/") if part):
            service.unread_calls += 1
            continue
        body = _local_type(method, found["body"], decl) if found["body"] else None
        service.calls.append(Call(
            found["method"], path, service.name, state.host, decl.path, found["line"], f"{decl.name}.{method.name}",
            body, found["response"], set(state.query),
            set(state.headers) if state.headers and not filtered else None, decl, not state.base_known, state.hint))


EXECUTE = re.compile(r"execute(Get|Post|Put|Patch|Delete)Method$|executeMethodWithoutPath$")


def _is_timeout(expression: list[Token]) -> bool:
    return expression[0].kind == "num" or any("timeout" in t.text.lower() for t in expression if t.kind == "id")


def _base_class_calls(service: Service, decl: JavaType) -> None:
    """Repositories that extend an HTTP base class: the subclass gives `getBaseUrl()` and calls
    `execute<Verb>Method(source, type[, entity], path, ...)`."""
    calls = [(m, j, t) for m in decl.methods for j, t in enumerate(m.body[:-1]) if EXECUTE.match(t.text) and m.body[j + 1].text == "("]
    if not calls:
        return
    chain = [decl, *_supertypes(service, decl, {decl.qualified})[0]]
    owner, getter = next(((t, m) for t in chain for m in t.methods if m.name == "getBaseUrl" and not m.params and m.body), (None, None))
    if getter is None:
        if decl.extends:
            service.unread_calls += len(calls)
        return
    constants = {f.name: c for t in reversed(chain) for f in t.fields
                 if "final" in f.modifiers and f.init and (c := constant(service, t, f.init)) is not None}
    resolve = lambda term: constant(service, decl, term)
    words = [t.text for t in getter.body]
    returned = getter.body[words.index("return") + 1 : -1] if "return" in words else []
    base = Evaluator(owner, constants, _close, resolve).base(returned, getter)
    evaluator = Evaluator(decl, constants, _close, resolve)
    for method, j, tok in calls:
            body = method.body
            args = split_commas(body[j + 2 : _close(body, j + 1)])
            verb, sent, url = EXECUTE.match(tok.text).group(1), None, None
            if verb is None:  # (source, "VERB", type, entity[, id])
                if len(args) < 3 or args[1][0].kind != "str":
                    service.unread_calls += 1
                    continue
                verb, type_at, sent = unquote(args[1][0].text), 2, args[3] if len(args) > 3 else None
                url = "/\0" if len(args) > 4 and not _is_timeout(args[4]) else ""
            else:
                type_at = 1
                with_entity = verb in ("Post", "Put", "Patch")
                sent = args[2] if with_entity and len(args) > 2 else None
                path_arg = next((a for a in args[3 if with_entity else 2 :] if not _is_timeout(a)), None)
                if path_arg:
                    url = evaluator.text(evaluator.expand(path_arg, method))
            path = normalize_path(trim_query(base.path + (url or "")).replace("\0", "{}"))
            if url is None or url.startswith("\0") or not any(p != "{}" for p in path.split("/") if p):
                service.unread_calls += 1
                continue
            response = None
            if len(args) > type_at:
                response = _class_literal([args[type_at]])
                if response is None and [t.text for t in args[type_at][:2]] == ["new", "TypeReference"]:
                    ref = _Parser(args[type_at][1:]).type_ref()
                    response = ref.args[0] if ref and ref.args else None
            payload = None
            if sent is not None:
                if len(sent) > 3 and sent[1].text == "(" and sent[-1].text == ")":  # toEntity(x)
                    inner = split_commas(sent[2:-1])
                    sent = inner[0] if len(inner) == 1 else sent
                payload = _local_type(method, sent, decl)
            service.calls.append(Call(
                verb.upper(), path, service.name, base.host, decl.path, tok.line, f"{decl.name}.{method.name}",
                payload, response, None, None, decl, not base.base_known, base.hint))


def strip_comments(text: str) -> str:
    """Removes JavaScript comments, keeping strings and line numbers."""
    pattern = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*.*?\*/""", re.S)
    return pattern.sub(lambda m: m.group(1) or "\n" * m.group().count("\n"), text)


SCRIPT_CALL = re.compile(
    r"""(?:(?<![\w$.])(?P<fetch>fetch)|\b(?P<client>axios|http|api|client|\$http)\.(?P<verb>get|post|put|patch|delete))\s*(?:<[^()]*>)?\(\s*(?P<quote>['"`])(?P<url>(?:(?!(?P=quote)).)*)(?P=quote)""")


def _script_calls(service: Service, rel: str, text: str) -> None:
    for found in SCRIPT_CALL.finditer(text):
        raw = found.group("url")
        host = re.match(r"https?://([\w-]+)(?::\d+)?", raw)
        raw = raw[host.end() :] if host else re.sub(r"^\$\{[^}]*\}(?=/)", "", raw)
        if not raw.startswith("/"):
            continue
        verb = (found.group("verb") or "").upper()
        if not verb:
            options = text[found.end() : found.end() + 200]
            declared = re.match(r"\s*,\s*\{[^}]*?\bmethod\s*:\s*['\"](\w+)['\"]", options, re.S)
            if declared:
                verb = declared.group(1).upper()
            elif re.match(r"\s*,", options):
                verb = "ANY"  # options built elsewhere
            else:
                verb = "GET"
        if found.group("client") and service.base_urls and not host:
            literal = [b.strip()[1:-1] for b in service.base_urls if b.strip()[:1] in "'\"`" and "${" not in b]
            if len(service.base_urls) != 1 or not literal:
                service.unread_calls += 1
                continue
            origin = re.match(r"https?://[^/]+", literal[0])
            raw = literal[0][origin.end() if origin else 0 :].rstrip("/") + raw
        line = text.count("\n", 0, found.start()) + 1
        service.calls.append(Call(verb, normalize_path(raw), service.name, host.group(1) if host else None, rel, line, f"{rel}"))


def load_config(path: Path | None) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path else {}
