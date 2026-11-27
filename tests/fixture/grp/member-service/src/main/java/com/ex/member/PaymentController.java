package com.ex.member;

@RestController
@RequestMapping("/pay")
public class PaymentController {
    @Autowired
    private PaymentService paymentService;

    @PostMapping("/verify")
    public String verify(@RequestParam String code, HttpSession session) {
        if (paymentService.checkCode(code)) {
            session.setAttribute("PAY_VERIFIED", true);
        }
        return "ok";
    }

    @PostMapping("/confirm")
    public String confirm(@RequestParam Long orderId, HttpSession session) {
        if (session.getAttribute("PAY_VERIFIED") == null) {
            throw new IllegalStateException("verify first");
        }
        paymentService.markPaid(orderId);
        return "paid";
    }

    @PostMapping("/complete")
    public String complete(@RequestParam Long orderId, @RequestParam boolean verified) {
        if (verified) {
            paymentService.markPaid(orderId);
        }
        return "paid";
    }

    @PostMapping("/refund")
    public String refund(@RequestParam Long orderId) {
        paymentService.refund(orderId);
        return "refunded";
    }
}
