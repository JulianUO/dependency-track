package payments;

class Buyer {
    @NotBlank
    private String document;
}

enum Channel { WEB, APP }

class RefundRequest {
    private int quantity;
    private String reason;
}

class PaymentView {
    private String id;
    private long total;
}
