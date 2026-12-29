package payments;

import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/payments")
public class PaymentController {

    @PostMapping
    @PreAuthorize("hasRole('PAY')")
    public ResponseEntity<PaymentView> create(@RequestBody PaymentRequest request) {
        return null;
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasRole('PAY')")
    public PaymentView get(@PathVariable("id") String id, @RequestParam("tenant") String tenant) {
        return null;
    }

    @PostMapping("/{id}/refunds")
    public void refund(@PathVariable String id, @Valid @RequestBody RefundRequest request) {
    }
}
