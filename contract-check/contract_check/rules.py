# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
"""The deterministic rules. Each one reports only what the code states."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, replace

from .javasrc import Annotation, JavaType, TypeRef, Variable, split_commas
from .service import Call, Endpoint, Service, annotation

ERROR, WARNING, INFO = "error", "warning", "info"
SEVERITY_ORDER = {INFO: 0, WARNING: 1, ERROR: 2}

RULES = {
    "CT001": "Call to a route that no connected service exposes",
    "CT002": "Call with an HTTP method the route does not accept",
    "CT003": "Required query parameter or header is not sent",
    "CT004": "Required field of the request body cannot be sent",
    "CT005": "Field has a different type on each side",
    "CT006": "Field sent that the provider does not declare",
    "CT007": "Field expected in the response that the provider does not return",
    "CT008": "Caller allows values the provider rejects",
    "VA001": "Request body has constraints that nothing runs",
    "VA002": "Constraints of a nested object are not cascaded",
    "VA003": "Constrained field is left out of manual validation",
    "VA004": "Amount or quantity without a lower bound",
    "VA005": "Request body is bound to a persistence entity",
    "VA006": "Text field of a request body without any constraint",
    "VA007": "Write operation without authorization while its siblings declare it",
}

CONSTRAINTS = {
    "NotNull", "NotBlank", "NotEmpty", "Size", "Min", "Max", "DecimalMin", "DecimalMax", "Positive", "PositiveOrZero",
    "Negative", "NegativeOrZero", "Digits", "Pattern", "Email", "Past", "PastOrPresent", "Future", "FutureOrPresent",
    "AssertTrue", "AssertFalse", "Length", "Range", "URL", "Null",
}
REQUIRED = {"NotNull", "NotBlank", "NotEmpty"}
CONTAINERS = {"List", "Set", "Collection", "Iterable", "Flux"}
WRAPPERS = {"ResponseEntity", "Mono", "Optional", "CompletableFuture", "Uni", "HttpEntity"}
KINDS = {
    "string": {"String", "CharSequence", "char", "Character", "UUID", "URI", "URL", "LocalDate", "LocalDateTime", "LocalTime",
               "OffsetDateTime", "ZonedDateTime", "Instant"},
    "integer": {"byte", "short", "int", "long", "Byte", "Short", "Integer", "Long", "BigInteger", "AtomicInteger", "AtomicLong"},
    "number": {"float", "double", "Float", "Double", "BigDecimal", "Number"},
    "boolean": {"boolean", "Boolean"},
}
MONEY = {"amount", "price", "total", "quantity", "qty", "fee", "balance", "monto", "importe", "precio", "cantidad", "saldo", "comision"}


@dataclass
class Finding:
    rule: str
    severity: str
    service: str
    file: str
    line: int
    message: str
    key: str  # stable across line moves

    @property
    def fingerprint(self) -> str:
        return f"{self.rule}|{self.service}|{self.key}"


@dataclass
class Prop:
    name: str
    kind: str
    ref: TypeRef
    variable: Variable
    owner: JavaType
    virtual: bool = False  # derived from a getter: accepted from the other side, never required
    aliases: frozenset = frozenset()

    @property
    def constraints(self) -> dict[str, Annotation]:
        return {a.name: a for a in self.variable.annotations if a.name in CONSTRAINTS}

    @property
    def required(self) -> bool:
        declared = annotation(self.variable.annotations, "JsonProperty")
        return bool(REQUIRED & self.constraints.keys()) or bool(declared and declared.raw("required") == "true")


def is_money(name: str) -> bool:
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name)]
    return bool(words) and words[-1] != "id" and bool(MONEY & set(words))


def unwrap(ref: TypeRef | None) -> tuple[TypeRef | None, bool]:
    """The payload type behind wrappers, and whether it is a collection."""
    many = False
    while ref is not None:
        if ref.array and ref.name != "byte":
            return TypeRef(ref.name, ref.args), True
        if ref.name in WRAPPERS | CONTAINERS and ref.args:
            many = many or ref.name in CONTAINERS
            ref = ref.args[0]
        else:
            break
    return ref, many


def kind_of(service: Service, ref: TypeRef, context: JavaType) -> str:
    if ref.array or ref.name in CONTAINERS:
        return "array"
    if ref.name == "Optional" and ref.args:
        return kind_of(service, ref.args[0], context)
    for kind, names in KINDS.items():
        if ref.name in names:
            return kind
    decl = service.resolve(ref, context)
    if decl is None:
        return "unknown"
    return "string" if decl.kind == "enum" else "object"


def properties(service: Service, decl: JavaType | None, seen: frozenset = frozenset()) -> dict[str, Prop] | None:
    """JSON properties of a type by wire name, or None when the whole shape is not known."""
    if decl is None or decl.kind not in ("class", "record") or decl.qualified in seen:
        return None
    if annotation(decl.annotations, "JsonTypeInfo", "JsonSerialize", "JsonDeserialize", "JsonNaming", "JsonAnySetter"):
        return None
    out: dict[str, Prop] = {}
    for parent in decl.extends:
        inherited = properties(service, service.resolve(parent, decl), seen | {decl.qualified})
        if inherited is None:
            return None
        out.update(inherited)
    ignored = annotation(decl.annotations, "JsonIgnoreProperties")
    skipped = set(ignored.strings("value")) if ignored else set()
    for variable in decl.fields:
        if {"static", "transient"} & variable.modifiers or annotation(variable.annotations, "JsonIgnore"):
            continue
        declared = annotation(variable.annotations, "JsonProperty")
        name = next(iter(declared.strings("value")), variable.name) if declared else variable.name
        kind = kind_of(service, variable.type, decl)
        if (formatted := annotation(variable.annotations, "JsonFormat")) and "shape" in formatted.args:
            kind = "unknown"
        # Jackson drops the `is` of a primitive boolean read through its getter.
        if (not declared and decl.kind == "class" and variable.type.name == "boolean" and re.match(r"is[A-Z]", name)
                and (annotation(decl.annotations, "Data", "Getter", "Value") or any(m.name == variable.name for m in decl.methods))):
            name = name[2].lower() + name[3:]
        aliases = annotation(variable.annotations, "JsonAlias")
        if name not in skipped:
            out[name] = Prop(name, kind, variable.type, variable, decl, False, frozenset(aliases.strings("value") if aliases else []))
    fields = {v.name for v in decl.fields}
    for method in decl.methods:
        getter = re.match(r"(get|is)([A-Z]\w*)$", method.name)
        if getter and method.returns and not method.params and "public" in method.modifiers and "static" not in method.modifiers \
                and not annotation(method.annotations, "JsonIgnore"):
            name = getter.group(2)[0].lower() + getter.group(2)[1:]
            if name not in out and name not in fields:
                out[name] = Prop(name, "unknown", method.returns, Variable(name, method.returns, [], method.line), decl, True)
    for method in decl.methods:  # computed properties and unusual bindings make the shape open
        if annotation(method.annotations, "JsonProperty", "JsonGetter", "JsonSetter", "JsonValue", "JsonAnyGetter", "JsonCreator"):
            return None
    return out


def _bound(constraints: dict[str, Annotation], upper: bool) -> float | None:
    """The tightest declared numeric bound or length limit."""
    keys = (("Max", "value"), ("DecimalMax", "value"), ("Size", "max"), ("Length", "max"), ("Range", "max")) if upper \
        else (("Min", "value"), ("DecimalMin", "value"), ("Size", "min"), ("Length", "min"), ("Range", "min"))
    values = []
    for name, key in keys:
        if name in constraints:
            raw = constraints[name].raw(key).strip('"').rstrip("Ll").replace("_", "")
            try:
                values.append(float(raw))
            except ValueError:
                pass
    if not values:
        return None
    return min(values) if upper else max(values)


class Analysis:
    def __init__(self, services: list[Service], external: set[str] | None = None):
        self.services = {s.name: s for s in services}
        self.external = external or set()
        self.findings: list[Finding] = []
        self.coverage: Counter = Counter()
        self.unconnected: dict[str, set[str]] = {}
        self.cap = ERROR

    def add(self, rule: str, severity: str, service: str, file: str, line: int, message: str, key: str) -> None:
        if rule.startswith("CT") and SEVERITY_ORDER[severity] > SEVERITY_ORDER[self.cap]:
            severity = self.cap
        if self.ignored(self.services[service], file, line, rule):
            return
        self.findings.append(Finding(rule, severity, service, file, line, message, key))

    @staticmethod
    def ignored(service: Service, file: str, line: int, rule: str) -> bool:
        marks = service.ignores.get(file)
        if not marks:
            return False
        if rule in marks.get(line, set()):
            return True
        source = service.sources.get(file, [])
        number = line - 1
        while number > 0:
            if rule in marks.get(number, set()):
                return True
            text = source[number - 1].strip()
            if not text or text == "}" or text.endswith((";", "{")) and not text.startswith(("@", "//", "*")):
                return False
            number -= 1
        return False

    def run(self) -> "Analysis":
        for service in self.services.values():
            self.coverage["endpoints"] += len(service.endpoints)
            self.coverage["calls"] += len(service.calls)
            self.coverage["unreadable_files"] += len(service.unreadable)
            self.coverage["calls_not_verified"] += service.unread_calls
            self.coverage["calls"] += service.unread_calls
            for endpoint in service.endpoints:
                self.validations(service, endpoint)
            self.missing_authorization(service)
            for call in service.calls:
                self.contract(service, call)
        unique = {(f.fingerprint, f.file, f.line): f for f in self.findings}
        self.findings = sorted(unique.values(), key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule, f.service, f.file, f.line))
        return self

    # --- validations on what a service receives ------------------------------

    def validations(self, service: Service, endpoint: Endpoint) -> None:
        body = endpoint.body
        if body is None:
            return
        ref, _ = unwrap(body.type)
        decl = service.resolve(ref, endpoint.owner)
        if decl is None:
            self.coverage["bodies_not_verified"] += 1
            return
        self.coverage["bodies_checked"] += 1
        where = f"{endpoint.owner.name}.{endpoint.handler.name}"
        path, line = endpoint.owner.path, endpoint.handler.line
        if annotation(decl.annotations, "Entity", "PersistenceCapable", "Document"):
            self.add("VA005", WARNING, service.name, path, line,
                     f"{endpoint.label} receives the persistence class {decl.name}: check that only the intended fields are copied", f"{where}|{decl.name}")
        constrained = self.constrained_fields(service, decl)
        on_body = body.annotations + body.type.annotations + [a for arg in body.type.args for a in arg.annotations]
        # A composed annotation such as @ValidBody counts when its declaration carries @Valid or @Validated.
        triggered = any(a.name in ("Valid", "Validated") or any(
            x.name in ("Valid", "Validated") for t in service.types.get(a.name, []) for x in t.annotations) for a in on_body)
        words = [t.text for t in endpoint.handler.body]
        manual_all = not triggered and self.validates_whole(words, body.name)
        manual_fields = self.manually_validated(endpoint, body.name)
        if constrained and not triggered and not manual_all:
            if manual_fields is None:
                # Passed on to a service that may validate it: not certain enough to fail a build.
                passed = re.search(rf"[(,] {re.escape(body.name)} [,)]", " ".join(words))
                validated = any(annotation(t.annotations, "Validated") for found in service.types.values() for t in found)
                self.add("VA001", WARNING if passed and validated else ERROR, service.name, path, line,
                         f"{endpoint.label}: {decl.name} declares constraints ({', '.join(sorted(constrained)[:4])}) but the parameter "
                         "has no @Valid and the method does not validate it", f"{where}|{decl.name}")
            else:
                # Which fields matter depends on the operation, so this is a warning, not an error.
                missing = sorted(constrained - manual_fields)
                if missing:
                    self.add("VA003", WARNING, service.name, path, line,
                             f"{endpoint.label}: validates {decl.name} field by field and leaves out {', '.join(missing)}",
                             f"{where}|{','.join(missing)}")
        field_by_field = manual_fields is not None and not triggered and not manual_all
        if triggered or manual_all or constrained or field_by_field:
            self.nested(service, endpoint, decl, where, set(), cascades=not field_by_field)
        self.fields_without_limits(service, endpoint, decl)

    @staticmethod
    def constrained_fields(service: Service, decl: JavaType) -> set[str]:
        out, pending, seen = set(), [decl], set()
        while pending:
            current = pending.pop()
            if current.qualified in seen:
                continue
            seen.add(current.qualified)
            out |= {v.name for v in current.fields if any(a.name in CONSTRAINTS for a in v.annotations)}
            pending += [p for r in current.extends if (p := service.resolve(r, current))]
        return out

    @staticmethod
    def validates_whole(words: list[str], name: str) -> bool:
        """`validator.validate(body)`, or the body handed to something that validates."""
        text = " ".join(words)
        return bool(re.search(rf"\b(?!validate(?:Property|Value)\b)validate\w* \( (?:\w+ \. )*{re.escape(name)}\b", text)
                    or re.search(rf"[vV]alidator\w* \. \w+ \( {re.escape(name)}\b", text) and "validateProperty" not in text)

    def manually_validated(self, endpoint: Endpoint, name: str) -> set[str] | None:
        """Fields passed to validateProperty for the body, or for each element when it is a collection."""
        fields, used = set(), False
        tokens = endpoint.handler.body
        text = " ".join(t.text for t in tokens)
        names = {name, *re.findall(rf"for \( (?:final )?[\w.]+ (\w+) : {re.escape(name)} \)", text)}
        for j, tok in enumerate(tokens):
            if tok.text in ("validateProperty", "validateValue") and j + 2 < len(tokens) and tokens[j + 2].text in names:
                used = True
                if j + 4 < len(tokens) and tokens[j + 4].kind == "str":
                    fields.add(tokens[j + 4].text.strip('"'))
                elif j + 6 < len(tokens) and tokens[j + 6].kind == "id":
                    fields.add(tokens[j + 6].text)
        return fields if used else None

    def nested(self, service: Service, endpoint: Endpoint, decl: JavaType, where: str, seen: set, cascades: bool) -> None:
        if decl.qualified in seen:
            return
        seen.add(decl.qualified)
        for variable in decl.fields:
            ref, _ = unwrap(variable.type)
            child = service.resolve(ref, decl)
            if child is None or child.kind not in ("class", "record") or {"static", "transient"} & variable.modifiers:
                continue
            if annotation(child.annotations, "Entity", "PersistenceCapable"):
                continue
            cascaded = any(a.name == "Valid" for a in variable.annotations + [a for x in variable.type.args for a in x.annotations])
            if self.constrained_fields(service, child):
                key = f"{decl.name}.{variable.name}"
                if not cascades:
                    self.add("VA002", WARNING, service.name, decl.path, variable.line,
                             f"{key}: validateProperty never checks the constraints inside {child.name} ({endpoint.label})", key)
                    continue
                if not cascaded:
                    self.add("VA002", ERROR, service.name, decl.path, variable.line,
                             f"{key}: {child.name} has constraints that are skipped without @Valid on the field ({endpoint.label})", key)
                    continue
            if cascaded and cascades:
                self.nested(service, endpoint, child, where, seen, cascades)

    def fields_without_limits(self, service: Service, endpoint: Endpoint, decl: JavaType) -> None:
        if endpoint.method not in ("POST", "PUT", "PATCH") or annotation(decl.annotations, "Entity", "PersistenceCapable"):
            return
        for prop in (properties(service, decl) or {}).values():
            constraints = prop.constraints
            key = f"{prop.owner.name}.{prop.name}"
            if prop.kind in ("integer", "number") and is_money(prop.name):
                bounded = {"Positive", "PositiveOrZero", "Min", "DecimalMin", "Range"} & constraints.keys()
                if not bounded and not self.checked_in_code(endpoint, prop.name):
                    self.add("VA004", WARNING, service.name, prop.owner.path, prop.variable.line,
                             f"{key} accepts zero and negative values: no @Positive, @Min or @DecimalMin ({endpoint.label})", key)
            elif prop.kind == "string" and prop.ref.name == "String" and not constraints:
                self.add("VA006", INFO, service.name, prop.owner.path, prop.variable.line,
                         f"{key} has no size or format limit ({endpoint.label})", key)

    @staticmethod
    def checked_in_code(endpoint: Endpoint, name: str) -> bool:
        """True when the handler itself compares the value or calls signum on it."""
        accessor = rf"(?:get{name[:1].upper()}{name[1:]}|{name}) \( \)"
        text = " ".join(t.text for t in endpoint.handler.body)
        return bool(re.search(rf"{accessor} (?:[<>]|\. (?:signum|compareTo))", text))

    def missing_authorization(self, service: Service) -> None:
        by_owner: dict[str, list[Endpoint]] = {}
        for endpoint in service.endpoints:
            by_owner.setdefault(endpoint.owner.qualified, []).append(endpoint)
        for endpoints in by_owner.values():
            protected = sum(bool(e.authorization) for e in endpoints)
            if protected < 2 or protected < len(endpoints) - protected:
                continue
            for e in endpoints:
                if not e.authorization and e.method in ("POST", "PUT", "PATCH", "DELETE"):
                    self.add("VA007", WARNING, service.name, e.owner.path, e.handler.line,
                             f"{e.label} declares no authorization; {protected} other operations of {e.owner.name} do",
                             f"{e.owner.name}.{e.handler.name}")

    # --- the contract between a caller and its provider ----------------------

    def named_target(self, service: Service, hint: frozenset) -> str | None:
        """The one other connected service that the base URL's names point to, if exactly one."""
        squash = lambda text: re.sub(r"[^a-z0-9]", "", text.lower())
        words = [squash(w) for w in hint]
        found = {s.name for s in self.services.values() if s is not service
                 and any(len(n) >= 4 and n in w for name in s.names for n in [squash(_canonical(name))] for w in words)}
        return found.pop() if len(found) == 1 else None

    def targets(self, service: Service, call: Call) -> list[Service] | None:
        """Services the call can reach, or None when it names one that is not connected."""
        if call.target:
            wanted = _canonical(call.target)
            found = [s for s in self.services.values() if wanted in {_canonical(n) for n in s.names}]
            if found:
                return found
            if wanted not in {_canonical(x) for x in self.external}:
                self.unconnected.setdefault(call.target, set()).add(service.name)
            return None
        return list(self.services.values())

    def contract(self, service: Service, call: Call) -> None:
        hinted = False
        if call.partial and not call.target:
            call = replace(call, target=self.named_target(service, call.hint))
            hinted = bool(call.target)
        # One literal segment and no name for the target is a guess: it never fails a build.
        if call.partial and not call.target:
            names = {re.sub(r"[^a-z0-9]", "", w.lower()) for w in [*call.hint, call.owner.split(".")[0]]}
            if any(re.sub(r"[^a-z0-9]", "", x.lower()) in n for x in self.external for n in names if len(x) >= 4):
                self.coverage["calls_external"] += 1
                return
        literals = sum(p not in ("", "{}") for p in call.path.split("/"))
        self.cap = WARNING if call.partial and not hinted and literals < 2 else ERROR
        targets = self.targets(service, call)
        if targets is None:
            self.coverage["calls_not_verified"] += 1
            return
        if call.partial and not call.target:
            targets = [s for s in targets if s is not service]
        endpoints = [e for s in targets for e in s.endpoints]
        same_path = _match(call.path, endpoints, call.partial)
        key = f"{call.owner}|{call.method} {call.path}"
        # The caller's path may start with the provider's context root, which the sources rarely state.
        parts = call.path.split("/")
        for drop in (1, 2):
            if same_path or len(parts) <= drop + 1 or "{}" in parts[1 : drop + 1]:
                break
            same_path = _match("/".join(["", *parts[drop + 1 :]]), endpoints, True)
        if not same_path:
            # A service that does not say who it calls may be calling someone who is not connected.
            certain = bool(call.target)
            if any(s.open_routes for s in targets) or (call.partial and not call.target) or not endpoints or (not certain and len(self.services) < 2):
                self.coverage["calls_not_verified"] += 1
                return
            # With only the end of the path known, the target is a guess from a name.
            self.add("CT001", ERROR if certain and not call.partial else WARNING, service.name, call.file, call.line,
                     f"{call.method} {call.path}: no route like this in {', '.join(s.name for s in targets)}", key)
            return
        accepted = [e for e in same_path if call.method in ("ANY", e.method) or e.method == "ANY"]
        if not accepted and any(s.open_routes for s in targets):
            self.coverage["calls_not_verified"] += 1
            return
        if not accepted:
            self.add("CT002", ERROR if call.target else WARNING, service.name, call.file, call.line,
                     f"{call.method} {call.path}: the route only accepts {', '.join(sorted({e.method for e in same_path}))} "
                     f"({same_path[0].service})", key)
            return
        if len({(e.service, e.owner.qualified, e.handler.name) for e in accepted}) != 1:
            self.coverage["calls_ambiguous"] += 1
            return
        endpoint = accepted[0]
        self.coverage["calls_matched"] += 1
        provider = self.services[endpoint.service]
        for label, needed, sent in (("query parameter", endpoint.required_query, call.query),
                                    ("header", endpoint.required_headers, call.headers)):
            if sent is None:
                continue
            for name in needed:
                if name.lower() not in {s.lower() for s in sent}:
                    self.add("CT003", ERROR, service.name, call.file, call.line,
                             f"{call.method} {call.path}: {endpoint.service} requires the {label} '{name}', which is not sent",
                             f"{key}|{name}")
        if call.body is not None and endpoint.body is not None:
            self.compare(service, provider, call, endpoint, call.body, endpoint.body.type, key, request=True)
        if call.response is not None and endpoint.handler.returns is not None:
            self.compare(service, provider, call, endpoint, call.response, endpoint.handler.returns, key, request=False)

    def compare(self, consumer: Service, provider: Service, call: Call, endpoint: Endpoint,
                consumer_ref: TypeRef, provider_ref: TypeRef, key: str, request: bool) -> None:
        mine, my_many = unwrap(consumer_ref)
        theirs, their_many = unwrap(provider_ref)
        side = "request" if request else "response"
        if mine is None or theirs is None or mine.name in ("void", "Void") or theirs.name in ("void", "Void"):
            return
        mine_decl = consumer.resolve(mine, call.context)
        theirs_decl = provider.resolve(theirs, endpoint.owner)
        if mine_decl is None or theirs_decl is None:
            self.coverage["payloads_not_verified"] += 1
            return
        if my_many != their_many:
            self.add("CT005", ERROR, consumer.name, call.file, call.line,
                     f"{call.method} {call.path}: the {side} is {'a list' if their_many else 'one object'} in {provider.name} "
                     f"and {'a list' if my_many else 'one object'} here", f"{key}|{side}|list")
            return
        self.compare_types(consumer, provider, call, mine_decl, theirs_decl, key, request, "", set())

    def compare_types(self, consumer: Service, provider: Service, call: Call, mine_decl: JavaType, theirs_decl: JavaType,
                      key: str, request: bool, prefix: str, seen: set) -> None:
        if (mine_decl.qualified, theirs_decl.qualified) in seen:
            return
        seen.add((mine_decl.qualified, theirs_decl.qualified))
        mine = properties(consumer, mine_decl)
        theirs = properties(provider, theirs_decl)
        if mine is None or theirs is None:
            self.coverage["payloads_not_verified"] += 1
            return
        self.coverage["payloads_compared"] += 1
        here = f"{call.method} {call.path}"
        side = "request" if request else "response"

        def report(rule, severity, prop_name, message):
            prop = mine.get(prop_name)
            file = mine_decl.path if prop else call.file
            line = prop.variable.line if prop else call.line
            self.add(rule, severity, consumer.name, file, line, f"{here}: {message}", f"{key}|{side}|{prefix}{prop_name}")

        accepted = {alias: prop for prop in theirs.values() for alias in prop.aliases}
        for name, theirs_prop in theirs.items():
            if request and name not in mine and not (theirs_prop.aliases & mine.keys()) and theirs_prop.required:
                report("CT004", ERROR, name,
                       f"{provider.name} requires '{prefix}{name}' ({theirs_decl.name}) and {mine_decl.name} has no such field")
        for name, prop in mine.items():
            if prop.virtual:
                continue
            other = theirs.get(name) or (accepted.get(name) if request else next((theirs[a] for a in prop.aliases if a in theirs), None))
            if other is None:
                if request:
                    report("CT006", WARNING, name, f"'{prefix}{name}' is sent but {theirs_decl.name} of {provider.name} does not declare it")
                else:
                    report("CT007", ERROR, name, f"'{prefix}{name}' is expected but {theirs_decl.name} of {provider.name} does not return it")
                continue
            if not _compatible(prop.kind, other.kind, sender=prop.kind if request else other.kind):
                report("CT005", ERROR, name,
                       f"'{prefix}{name}' is {prop.ref} here and {other.ref} in {provider.name}")
                continue
            if request:
                self.looser(prop, other, name, lambda message: report("CT008", WARNING, name, f"'{prefix}{name}' {message}"))
            child_mine = consumer.resolve(unwrap(prop.ref)[0], mine_decl)
            child_theirs = provider.resolve(unwrap(other.ref)[0], theirs_decl)
            if child_mine and child_theirs and child_mine.kind != "enum" and child_theirs.kind != "enum":
                self.compare_types(consumer, provider, call, child_mine, child_theirs, key, request, f"{prefix}{name}.", seen)
            elif child_mine and child_theirs and child_mine.kind == child_theirs.kind == "enum" and request:
                extra = sorted(set(_enum_constants(consumer, child_mine)) - set(_enum_constants(provider, child_theirs)))
                if extra:
                    report("CT008", WARNING, name, f"'{prefix}{name}' can send {', '.join(extra)}, unknown to {provider.name}")

    @staticmethod
    def looser(mine: Prop, theirs: Prop, name: str, report) -> None:
        if not mine.constraints:
            return  # the caller declares nothing, so there is no promise to compare
        for upper, word in ((True, "maximum"), (False, "minimum")):
            their_bound, my_bound = _bound(theirs.constraints, upper), _bound(mine.constraints, upper)
            if their_bound is None:
                continue
            if my_bound is None or (my_bound > their_bound if upper else my_bound < their_bound):
                declared = "none" if my_bound is None else f"{my_bound:g}"
                report(f"has a looser {word} ({declared}) than the provider ({their_bound:g})")
        if theirs.required and not mine.required:
            report("is optional here and required by the provider")


def _canonical(name: str) -> str:
    return re.sub(r"[-_](services?|api|client|svc)$", "", name.lower()).replace("_", "-")


def _compatible(mine: str, theirs: str, sender: str) -> bool:
    if "unknown" in (mine, theirs) or mine == theirs:
        return True
    # A JSON integer is a valid number; the opposite loses decimals.
    if {mine, theirs} == {"integer", "number"}:
        return sender == "integer"
    return False


def _enum_constants(service: Service, decl: JavaType) -> list[str]:
    source = (service.root / decl.path).read_text(encoding="utf-8", errors="replace")
    source = re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.S)
    found = re.search(rf"\benum\s+{re.escape(decl.name)}\b[^{{]*\{{(.*)", source, re.S)
    if not found or "@JsonValue" in source:
        return []
    from .javasrc import tokenize

    constants = []
    depth, tokens = 0, []
    for tok in tokenize(found.group(1)):
        if depth == 0 and tok.text in (";", "}"):
            break
        depth += tok.text in ("(", "{")
        depth -= tok.text in (")", "}")
        tokens.append(tok)
    for part in split_commas(tokens):
        names = [t.text for t in part if t.kind == "id"]
        if names:
            constants.append(part[[t.kind for t in part].index("id")].text if part[0].text != "@" else names[-1])
    return constants


def _match(path: str, endpoints: list[Endpoint], partial: bool = False) -> list[Endpoint]:
    wanted = path.split("/")
    best, score = [], (-1, 0)
    for endpoint in endpoints:
        parts = endpoint.path.split("/")
        dropped = 0
        if partial and len(parts) > len(wanted):
            dropped = len(parts) - len(wanted)
            parts = ["", *parts[dropped + 1 :]]
        if parts[-1] == "**" and len(wanted) >= len(parts) - 1:
            parts = parts[:-1] + wanted[len(parts) - 1 :]
        if len(parts) != len(wanted):
            continue
        # A caller's variable may stand for a literal; a caller's literal may fill a provider variable.
        if not all(a == b or "{}" in (a, b) for a, b in zip(wanted, parts)):
            continue
        # Among equal matches, the route that needs less of a hidden prefix wins.
        exact = (sum(a == b for a, b in zip(wanted, parts)), -dropped)
        # With the start of the path unknown, a variable alone proves nothing: one segment must be literal.
        if partial and not any(a == b and a not in ("", "{}") for a, b in zip(wanted, parts)):
            continue
        if exact > score:
            best, score = [endpoint], exact
        elif exact == score:
            best.append(endpoint)
    return best
