package payments;

public record PaymentRequest(
        @NotNull @Positive BigDecimal amount,
        @NotBlank @Size(max = 3) String currency,
        @NotNull String merchantId,
        Buyer buyer,
        Channel channel) {
}
