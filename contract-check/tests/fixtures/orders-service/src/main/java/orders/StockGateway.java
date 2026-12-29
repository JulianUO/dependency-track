package orders;

import org.springframework.web.client.RestTemplate;

public class StockGateway {
    private RestTemplate rest;

    public void reserve(Reservation reservation) {
        rest.postForEntity("http://stock-service/reservations", reservation, String.class);
    }
}
