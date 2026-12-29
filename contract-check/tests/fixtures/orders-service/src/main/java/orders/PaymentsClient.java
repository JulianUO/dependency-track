package orders;

@FeignClient(name = "payments-service", path = "/api")
public interface PaymentsClient {

    @PostMapping("/payments")
    PaymentResult pay(@RequestBody PaymentCommand command);

    @GetMapping("/payments/{id}")
    PaymentResult find(@PathVariable("id") String id);

    @DeleteMapping("/payments/{id}")
    void cancel(@PathVariable("id") String id);

    @GetMapping("/payments/{id}/history")
    PaymentResult history(@PathVariable("id") String id);
}
