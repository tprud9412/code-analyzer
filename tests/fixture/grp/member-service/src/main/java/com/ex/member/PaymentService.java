package com.ex.member;

@Service
public class PaymentService {
    public boolean checkCode(String code) { return code.length() == 6; }
    public void markPaid(Long orderId) { }
    public void refund(Long orderId) { }
}
