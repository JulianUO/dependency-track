# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from contract_check.cli import main  # noqa: E402
from contract_check.javasrc import parse  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
REPOS = ["orders-service", "payments-service", "web"]


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


def findings(*args):
    _, out, _ = run(*args, "--format", "json")
    return json.loads(out)


class Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = findings(*(FIXTURES / name for name in REPOS))
        cls.found = {(f["rule"], f["service"], f["key"].split("|")[-1]) for f in cls.report["findings"]}

    def assert_found(self, rule, service, tail):
        self.assertIn((rule, service, tail), self.found)

    def test_route_and_method(self):
        self.assert_found("CT001", "orders-service", "GET /api/payments/{}/history")
        self.assert_found("CT002", "orders-service", "DELETE /api/payments/{}")
        self.assert_found("CT002", "web", "DELETE /api/payments/{}")

    def test_required_parameter(self):
        self.assert_found("CT003", "orders-service", "tenant")

    def test_payloads(self):
        self.assert_found("CT004", "orders-service", "merchantId")
        self.assert_found("CT005", "orders-service", "buyer.document")
        self.assert_found("CT006", "orders-service", "note")
        self.assert_found("CT007", "orders-service", "status")
        self.assert_found("CT008", "orders-service", "currency")
        self.assert_found("CT008", "orders-service", "channel")

    def test_validations(self):
        self.assert_found("VA001", "payments-service", "PaymentRequest")
        self.assert_found("VA002", "payments-service", "PaymentRequest.buyer")
        self.assert_found("VA004", "payments-service", "RefundRequest.quantity")
        self.assert_found("VA007", "payments-service", "PaymentController.refund")

    def test_missing_repository_is_reported_not_guessed(self):
        self.assertEqual(self.report["not_connected"], {"stock-service": ["orders-service"]})

    def test_nothing_else_is_reported(self):
        # Every finding in the fixtures is listed above: a new one is a false positive.
        self.assertEqual(
            sorted({f["rule"] for f in self.report["findings"]}),
            ["CT001", "CT002", "CT003", "CT004", "CT005", "CT006", "CT007", "CT008", "VA001", "VA002", "VA004", "VA007"])
        self.assertEqual(len(self.report["findings"]), 15)


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copytree(FIXTURES, self.tmp / "repos")
        self.repos = [self.tmp / "repos" / name for name in REPOS]

    def test_exit_codes(self):
        self.assertEqual(run(*self.repos)[0], 1)
        self.assertEqual(run(*self.repos, "--fail-on", "never")[0], 0)
        (self.tmp / "empty").mkdir()
        self.assertEqual(run(self.tmp / "empty")[0], 2)
        self.assertEqual(run(self.tmp / "nope")[0], 2)

    def test_baseline_hides_known_findings(self):
        baseline = self.tmp / "baseline.json"
        self.assertEqual(run(*self.repos, "--write-baseline", baseline)[0], 0)
        self.assertEqual(run(*self.repos, "--baseline", baseline, "--min-severity", "info")[0], 0)
        self.assertEqual(findings(*self.repos, "--baseline", baseline)["findings"], [])

    def test_since_reports_only_new_findings_even_in_unchanged_callers(self):
        def git(*args):
            subprocess.run(["git", "-C", str(self.tmp / "repos"), "-c", "user.name=t", "-c", "user.email=t@example.com",
                            "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

        git("init", "-q", "-b", "main")
        git("add", ".")
        git("commit", "-q", "-m", "base")
        controller = self.repos[1] / "src/main/java/payments/PaymentController.java"
        controller.write_text(controller.read_text().replace('@GetMapping("/{id}")', '@GetMapping("/{id}/detail")'))
        new = findings(*self.repos, "--since", "main")["findings"]
        self.assertEqual({f["rule"] for f in new}, {"CT001"})
        self.assertEqual({f["service"] for f in new}, {"orders-service", "web"})

    def test_ignore_comment(self):
        types = self.repos[1] / "src/main/java/payments/PaymentRequest.java"
        types.write_text(types.read_text().replace("Buyer buyer,", "// contract-check:ignore VA002\n        Buyer buyer,"))
        self.assertNotIn("VA002", {f["rule"] for f in findings(*self.repos)["findings"]})

    def test_ignore_comment_above_the_annotations(self):
        controller = self.repos[1] / "src/main/java/payments/PaymentController.java"
        controller.write_text(controller.read_text().replace('    @PostMapping\n', '    // contract-check:ignore VA001\n    @PostMapping\n'))
        self.assertNotIn("VA001", {f["rule"] for f in findings(*self.repos)["findings"]})

    def test_bad_input_is_not_reported_as_findings(self):
        (self.tmp / "config.json").write_text("[]")
        self.assertEqual(run(*self.repos, "--config", self.tmp / "config.json")[0], 2)

    def test_sarif(self):
        _, out, _ = run(*self.repos, "--format", "sarif")
        self.assertEqual(json.loads(out)["runs"][0]["results"][0]["level"], "error")


class JaxRsClient(unittest.TestCase):
    ROOT = Path(__file__).parent / "fixtures-jaxrs"

    def test_targets_in_fields_helpers_and_builders(self):
        report = findings(self.ROOT / "billing", self.ROOT / "ledger")
        found = {(f["rule"], f["severity"], f["key"].split("|")[-1]) for f in report["findings"] if f["rule"].startswith("CT")}
        # The base URL comes from configuration; its name says which service it is, so these are errors.
        self.assertEqual(found, {
            ("CT002", "error", "DELETE /v1/entries/{}"),
            ("CT004", "error", "currency"),
            ("CT007", "error", "total"),
        })
        self.assertEqual(report["coverage"]["calls"], 5)
        self.assertEqual(report["coverage"]["calls_matched"], 4)

    def test_base_class_repositories_and_urls_built_in_locals(self):
        report = findings(self.ROOT / "shop", self.ROOT / "stock")
        found = {(f["rule"], f["severity"], f["key"].split("|")[-1]) for f in report["findings"] if f["rule"].startswith("CT")}
        self.assertEqual(found, {
            ("CT001", "warning", "GET /vanished"),
            ("CT002", "error", "DELETE /widgets/{}"),
            ("CT004", "error", "sku"),
            ("CT006", "warning", "name"),
        })
        # The search with a built query string and the callback to a URL taken from data are not guessed.
        self.assertEqual(report["coverage"]["calls_not_verified"], 2)
        self.assertEqual(report["coverage"]["calls_matched"], 5)

    def test_a_target_received_from_elsewhere_is_counted_not_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Client.java").write_text("""
                import jakarta.ws.rs.client.WebTarget;
                class Client { String load(WebTarget target) { return target.path("a").request().get(String.class); } }
            """)
            report = findings(tmp, self.ROOT / "ledger")
            self.assertEqual(report["coverage"]["calls_not_verified"], 1)
            self.assertEqual([f for f in report["findings"] if f["rule"].startswith("CT")], [])


class UnknownBase(unittest.TestCase):
    PROVIDER = """
        @ApplicationPath("/api")
        class App {}
        @Path("/widgets")
        class WidgetResource {
            @GET @Path("/{id}") public String get(@PathParam("id") String id) { return null; }
            @POST public String create(@Valid NewWidget w) { return null; }
        }
        record NewWidget(@NotNull String sku) {}
    """

    def run_pair(self, client):
        with tempfile.TemporaryDirectory() as tmp:
            for service, source in (("stock", self.PROVIDER), ("shop", client)):
                (Path(tmp) / service).mkdir()
                (Path(tmp) / service / "A.java").write_text(source)
            return findings(Path(tmp) / "shop", Path(tmp) / "stock")

    def test_context_root_inherited_base_url_constants_and_timeouts(self):
        report = self.run_pair("""
            import static shop.Paths.ITEMS;
            class Paths { static final String ITEMS = "/shop-web/api/widgets"; }
            abstract class StockBase extends BaseRepo {
                public String getBaseUrl() { return Props.get("app.stock.url"); }
            }
            class Repo extends StockBase {
                String a(String id) { return executeGetMethod(S, String.class, ITEMS + "/" + id, 5000); }
                Map<String, String> b(String id) {
                    return executeGetMethod(S, new TypeReference<Map<String, String>>() {}, String.format("%s/%s", ITEMS, id));
                }
                String c(Filter f) { return executeGetMethod(S, String.class, "/widgets/search" + query(f)); }
            }
        """)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["calls_matched"], 3)

    def test_overloaded_handlers_keep_every_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            for service, source in (
                    ("stock", """
                        @RestController @RequestMapping("/widgets")
                        class WidgetController {
                            @GetMapping("/{id}") public String find(@PathVariable String id) { return null; }
                            @GetMapping("") public String find(HttpServletRequest request) { return null; }
                            @PutMapping("/{id}") public void save(@PathVariable String id) { }
                        }"""),
                    ("shop", """
                        @FeignClient(name = "stock")
                        interface Stock {
                            @GetMapping("/widgets/{id}") String one(@PathVariable("id") String id);
                            @GetMapping("/widgets") String all();
                        }""")):
                (Path(tmp) / service).mkdir()
                (Path(tmp) / service / "A.java").write_text(source)
            report = findings(Path(tmp) / "shop", Path(tmp) / "stock")
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["coverage"]["calls_unmatched"], 0)

    def test_unmatched_calls_are_stated_in_the_summary(self):
        _, out, _ = run(FIXTURES / "orders-service", FIXTURES / "payments-service")
        self.assertRegex(out, r"CONTRACT NOT CHECKED for \d+ of \d+ outbound calls")

    def test_an_unnamed_target_never_fails_the_build(self):
        report = self.run_pair("""
            import jakarta.ws.rs.client.Entity;
            class Client {
                void send(Charge c) { client.target(googleUrl).path("widgets").request().post(Entity.json(c)); }
                void token() { client.target(googleUrl).path("oauth/token").request().get(); }
            }
            record Charge(String id) {}
        """)
        self.assertEqual({f["severity"] for f in report["findings"]}, {"warning"})
        self.assertEqual(report["coverage"]["calls_not_verified"], 1)


class UrlShapes(unittest.TestCase):
    PROVIDER = """
        @RestController
        class WidgetController {
            @GetMapping("/widgets/{id}") public String one(@PathVariable String id) { return null; }
            @GetMapping("/widgets/status") public String status() { return null; }
            @PostMapping("/widgets/reversal/{id}") public void reverse(@PathVariable String id) { }
            @GetMapping("/realms/{realm}/users") public String users(@PathVariable String realm) { return null; }
            @GetMapping("/widgets/by-number/{n}") public String byNumber(@PathVariable String n) { return null; }
            @PostMapping("/widgets/sync/{id}") public void sync(@PathVariable String id) { }
        }
    """
    CLIENT = """
        import org.springframework.web.client.RestTemplate;
        import org.springframework.web.reactive.function.client.WebClient;
        class Client {
            private static final String SEGMENT = "widgets";
            private RestTemplate restTemplate;
            private WebClient webClient;
            void builder(String id) {
                URI u = UriComponentsBuilder.fromUriString(props.getStockUrl()).pathSegment(SEGMENT).pathSegment(id).build().encode().toUri();
                restTemplate.exchange(u, HttpMethod.GET, entity, String.class);
            }
            void lambda() { webClient.get().uri(b -> b.path(Uris.STATUS).queryParam("id", 1).build()).retrieve(); }
            void helper(String id) { restTemplate.getForObject(admin("by-number", id).build().toUri(), String.class); }
            void reverse(Object body, String id) {
                String url = stockUrl + "/widgets/reversal/" + id;
                restTemplate.postForEntity(url, body, String.class);
            }
            void staticRoute(String realm) { webClient.get().uri(Uris.users(realm)).retrieve(); }
            private UriComponentsBuilder admin(String action, String id) {
                return UriComponentsBuilder.fromHttpUrl(stockUrl).path("/widgets").pathSegment(action, id);
            }
        }
        final class Uris {
            static final String STATUS = "/widgets/status";
            static final String REALMS = "/realms/";
            static String users(String realm) { return REALMS + realm + "/users"; }
        }
        class Repo extends BaseRepo {
            public String getBaseUrl() { return stockUrl + "/widgets/"; }
            String a(String n) { return executeGetMethod(S, String.class, "by-number/".concat(n)); }
            void b(String id) { executeMethodWithoutPath(S, "POST", String.class, null, "sync/" + id); }
        }
    """

    def run_pair(self, extra_files=None, config=None):
        with tempfile.TemporaryDirectory() as tmp:
            files = {"stock/A.java": self.PROVIDER, "shop/Client.java": self.CLIENT, **(extra_files or {})}
            for name, source in files.items():
                (Path(tmp) / name).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / name).write_text(source)
            args = [Path(tmp) / "shop", Path(tmp) / "stock"]
            if config:
                (Path(tmp) / "c.json").write_text(json.dumps(config))
                args += ["--config", Path(tmp) / "c.json"]
            return findings(*args)

    def test_builders_helpers_static_routes_locals_and_concat(self):
        report = self.run_pair()
        self.assertEqual(report["findings"], [])
        self.assertEqual((report["coverage"]["calls"], report["coverage"]["calls_matched"]), (7, 7))

    def test_external_systems_and_integration_tests(self):
        report = self.run_pair({
            "shop/KeycloakClient.java": """
                import org.springframework.web.client.RestTemplate;
                class KeycloakClient { RestTemplate restTemplate;
                    void t() { restTemplate.getForObject(url + "/protocol/token", String.class); } }""",
            "shop/WidgetIT.java": """
                import org.springframework.web.client.RestTemplate;
                class WidgetIT { RestTemplate restTemplate; void t() { restTemplate.getForObject("/nope/x", String.class); } }""",
        }, {"external": ["keycloak"]})
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["calls_external"], 1)
        self.assertEqual(report["coverage"]["calls"], 8)

    def test_a_url_that_cannot_be_read_is_not_guessed(self):
        report = self.run_pair({"shop/Other.java": """
            import org.springframework.web.client.RestTemplate;
            class Other { RestTemplate restTemplate;
                void a(String target) { restTemplate.getForObject(target, String.class); }
                void b(String x) { restTemplate.getForObject(join("/", url, "widgets", x), String.class); }
                void c(boolean f) { String p = "/widgets"; if (f) p += "/status"; restTemplate.getForObject(p, String.class); } }"""})
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["calls_unmatched"], 3)


class ManualValidation(unittest.TestCase):
    def test_validate_property_on_each_element_of_a_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = """
                @Path("/props")
                class PropertyResource {
                    @POST
                    @AuthenticationNotRequired
                    public Response update(List<Change> changes) {
                        for (final Change item : changes) {
                            check(validator.validateProperty(item, "name"));
                        }
                    }
                }
                record Change(@NotBlank String name) {}
            """
            (Path(tmp) / "PropertyResource.java").write_text(source)
            self.assertEqual(findings(tmp)["findings"], [])


class FalsePositives(unittest.TestCase):
    """Constructs that are correct code and must stay silent."""

    def check(self, provider, consumer):
        with tempfile.TemporaryDirectory() as tmp:
            for service, sources in (("pay", provider), ("orders", consumer)):
                for name, text in sources.items():
                    path = Path(tmp) / service / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
            return findings(Path(tmp) / "pay", Path(tmp) / "orders")

    def test_constants_interfaces_wildcards_and_jackson(self):
        report = self.check(
            {
                "src/main/java/adapter/out/Paths.java": 'class Paths { static final String BASE = "/charges"; }',
                "src/main/java/Api.java": """
                    interface Api {
                        @PostMapping(Paths.BASE + "/new") Resp create(@RequestBody @Valid Req r);
                        @GetMapping("/files/{*path}") String file(@PathVariable String path);
                    }""",
                "src/main/java/C.java": """
                    @RestController
                    class C implements Api {
                        public Resp create(Req r) { return null; }
                        public String file(String path) { return null; }
                    }""",
                "src/main/java/Dto.java": """
                    @Data class Req { @NotNull @JsonAlias("amt") private Long cents; private Long feedId; }
                    @Data class Resp {
                        private boolean isPaid;
                        @JsonFormat(shape = JsonFormat.Shape.STRING) private long id;
                        public String getFullName() { return ""; }
                    }""",
            },
            {
                "src/main/java/PayClient.java": """
                    @FeignClient(name = "pay", url = "http://localhost:8081")
                    interface PayClient {
                        @PostMapping("/charges/new?dry=false") CResp create(@RequestBody CReq r);
                        @GetMapping("/files/a/b.txt") String file();
                    }""",
                "src/main/java/Dto.java": """
                    class CReq { private Long amt; private Long feedId; }
                    class CResp { private boolean paid; private String id; private String fullName; }""",
                "src/web.ts": "// fetch('/api/never')\n",
            })
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["calls_matched"], 2)

    def test_unreadable_route_does_not_prove_a_missing_one(self):
        report = self.check(
            {"C.java": '@RestController class C { @GetMapping(Unknown.PATH) String a() { return ""; } '
                       '@GetMapping("/known") String b() { return ""; } }'},
            {"Client.java": '@FeignClient(name = "pay") interface Client { @GetMapping("/other") String o(); }'})
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["calls_not_verified"], 1)


class Parser(unittest.TestCase):
    def test_generics_annotations_and_text_blocks(self):
        source = '''
            package a;
            public class X<T extends Comparable<T>> {
                private static final String SQL = """
                        class Fake { }
                        """;
                private Map<String, List<@Valid Item>> items = new HashMap<>();
                public <R> List<R> map(@Nullable final Function<T, R> f, String... rest) throws Exception { return null; }
                record Item(@Size(min = 1, max = 2) String name) {}
            }
        '''
        types = {t.name: t for t in parse(source)}
        self.assertEqual(sorted(types), ["Item", "X"])
        self.assertEqual([f.name for f in types["X"].fields], ["SQL", "items"])
        self.assertEqual([p.name for p in types["X"].methods[0].params], ["f", "rest"])
        self.assertEqual(types["Item"].fields[0].annotations[0].raw("max"), "2")


if __name__ == "__main__":
    unittest.main()
