import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.client.WebTarget;

class LedgerClient {
    private static final String ENTRIES = "entries";
    private final WebTarget root;

    LedgerClient(Client client, Config config) {
        this.root = client.target(config.ledgerServiceUrl()).path("v1");
    }

    EntryCopy create(EntryCommand command) {
        return root.path(ENTRIES).request().post(Entity.json(command), EntryCopy.class);
    }

    EntryCopy find(String id) {
        Response response = entries().path("{id}").resolveTemplate("id", id).request(MediaType.APPLICATION_JSON).get();
        return response.readEntity(EntryCopy.class);
    }

    List<EntryCopy> byOwner(String owner) {
        WebTarget target = entries();
        target = target.queryParam("owner", owner);
        Invocation.Builder builder = target.request();
        builder.header("X-Trace", "1");
        return builder.get(new GenericType<List<EntryCopy>>() {});
    }

    void remove(String id) {
        root.path("entries/" + id).request().delete();
    }

    void missing(Client client) {
        client.target("http://ledger:8080/v1/entries").path("totals").request().get();
    }

    private WebTarget entries() {
        return root.path("entries");
    }
}
record EntryCommand(BigDecimal amount) {}
record EntryCopy(String id, String total) {}
