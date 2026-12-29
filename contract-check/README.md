# contract-check

Checks the contracts between services and the validations on what they receive.
It is deterministic: no model, no network, no build, no dependencies beyond Python 3.9 and git.
It does not need the Dependency-Track server.

## Use

Pass one directory per service. The more of them are connected, the more of the contract can be checked.

```bash
./contract-check/contract-check ~/repos/orders-service ~/repos/payments-service ~/repos/web
make contract-check REPOS="../orders-service ../payments-service"
```

Only what a change introduces, for a pull request:

```bash
./contract-check/contract-check ~/repos/orders-service ~/repos/payments-service --since origin/main
```

`--since` analyzes both versions and subtracts, so a change in a provider that breaks an untouched caller is reported.

For a repository with existing findings, accept them once and fail only on later ones:

```bash
./contract-check/contract-check ./a ./b --write-baseline contract-baseline.json
./contract-check/contract-check ./a ./b --baseline contract-baseline.json
```

| Exit code | Meaning                                           |
|:----------|:--------------------------------------------------|
| 0         | Nothing at or above `--fail-on` (default `error`) |
| 1         | Findings at or above `--fail-on`                  |
| 2         | Could not run, or found nothing to read           |

`--format json` or `--format sarif` produce machine-readable reports.
To silence one finding, write `contract-check:ignore VA001` in a comment on the reported line,
or above the annotations of that declaration.

## Rules

| Rule  | What it reports                                                |
|:------|:---------------------------------------------------------------|
| CT001 | Call to a route that no connected service exposes              |
| CT002 | Call with an HTTP method the route does not accept             |
| CT003 | Required query parameter or header is not sent                 |
| CT004 | Required field of the request body cannot be sent              |
| CT005 | Field has a different type on each side                        |
| CT006 | Field sent that the provider does not declare                  |
| CT007 | Field expected in the response that the provider doesn't send  |
| CT008 | Caller allows values the provider rejects                      |
| VA001 | Request body has constraints that nothing runs                 |
| VA002 | Constraints of a nested object are not cascaded                |
| VA003 | Constrained field left out of field-by-field validation        |
| VA004 | Amount or quantity without a lower bound                       |
| VA005 | Request body bound to a persistence entity                     |
| VA006 | Text field without any constraint (`--min-severity info`)      |
| VA007 | Write operation without authorization while its siblings do    |

## Configuration

Only needed when a service is called by a name other than its directory, sits behind a gateway prefix,
or calls something outside your control.

```json
{
  "services": {"payments-service": {"aliases": ["pagos"], "prefix": "/api"}},
  "external": ["stripe-api"]
}
```

```bash
./contract-check/contract-check ./a ./b --config contract-check.json
```

## What it reads

| Side      | Recognized                                                                                        |
|:----------|:--------------------------------------------------------------------------------------------------|
| Providers | Spring MVC and JAX-RS resources written in Java                                                   |
| Callers   | Feign and MicroProfile REST clients, JAX-RS `client.target`, `HttpClient` base classes with `getBaseUrl()`, `RestTemplate`, `WebClient`, `fetch`, axios  |
| Payloads  | Java classes and records, Jackson property names, Jakarta Validation annotations                  |

## Limits

* A clean run does not mean the contracts are correct. The summary says how many calls were not matched
  to a route, and how many payloads could not be verified: maps, generic JSON, computed URLs, custom serialization and ambiguous names are skipped.
* JavaScript and TypeScript callers are checked for route and method only, not for payloads.
* When a route cannot be read (an unknown constant, an interface that is not in the sources),
  missing-route findings are suppressed for that service.
* Jackson is read from field names, getters, `@JsonProperty`, `@JsonAlias` and `@JsonFormat`.
  Global naming strategies and mix-ins are not.
* URLs are read from literals, constants, `+`, `concat`, `String.format`, local variables, URI builders, and
  helpers or static methods that are a single `return`. A URL received as a parameter, loaded from data,
  or assembled in a loop or a branch is not guessed. Calls in `*IT.java` files are skipped.
* Name systems you do not own in `external` (such as `keycloak`): their calls are counted apart.
  An alias in `services` that appears in a URL property name tells apart services with the same route.
* JAX-RS `client.target` calls are followed through fields, locals and helper methods of the same class.
  A target received from another class is counted as not verified.
  When the base URL comes from configuration, only the end of the path is compared, and its name
  (such as `ledgerServiceUrl`) is used to tell which connected service it is.
* A base class over an HTTP library is recognized by this shape: the subclass declares `getBaseUrl()` and calls
  `execute<Get|Post|Put|Patch|Delete>Method(source, type[, entity], path)` or `executeMethodWithoutPath`.
  Headers and query strings added by the base are not checked.
* It does not read OpenAPI files, queues or gRPC. Routes generated from an OpenAPI file, such as
  Dependency-Track's API v2, are not seen unless the generated sources are present.
* It cannot tell whether a record belongs to the caller, whether a state allows an operation,
  or whether an amount is the real one. Those need a reviewer or a model.

## Test

```bash
make test-contract-check
```
