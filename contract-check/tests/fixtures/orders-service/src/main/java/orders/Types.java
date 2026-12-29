package orders;

class PaymentCommand {
    private BigDecimal amount;
    @Size(max = 10)
    private String currency;
    private Buyer buyer;
    private Channel channel;
    private String note;
}

class Buyer {
    private Long document;
}

enum Channel { WEB, APP, POS }

class PaymentResult {
    private String id;
    private String status;
}
