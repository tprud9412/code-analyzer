package com.ex.billing;

@Component
public class BillingListener {
    @KafkaListener(topics = "order-created")
    public void onOrder(String message) throws Exception {
        Runtime.getRuntime().exec("bill-cli --order " + message);
    }
}
