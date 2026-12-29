import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.client.WebTarget;

public class GadgetRepo {
    private String baseUrl = System.getProperty("app.stock.url");

    public Copy act(String action, Draft d, String id) {
        String url = baseUrl + "/gadgets/" + action + "/" + id;
        Client client = ClientUtils.createCustom();
        WebTarget target = client.target(url);
        Response r = target.request().header("source", "system").post(Entity.entity(om.writeValueAsString(d), MediaType.APPLICATION_JSON_TYPE));
        if (r.getStatus() != 200) {
            throw new IllegalStateException(r.readEntity(ErrorBody.class).message());
        }
        return r.readEntity(Copy.class);
    }

    public void callback(Document doc) {
        ClientUtils.createCustom().target(doc.getCallbackUrl()).request().get();
    }
}
