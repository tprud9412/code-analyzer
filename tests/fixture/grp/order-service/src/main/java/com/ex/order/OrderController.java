package com.ex.order;

@RestController
@RequestMapping("/orders")
public class OrderController {
    @Autowired
    private OrderRepository orderRepository;
    @Autowired
    private KafkaTemplate<String, String> kafkaTemplate;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/public/search")
    public List<Order> search(@RequestParam String q) {
        return orderRepository.search(q);
    }

    @GetMapping("/{id}")
    public Order get(@PathVariable String id) {
        long n = Long.parseLong(id);
        return orderRepository.findById(n);
    }

    @PostMapping("/create")
    public void create(@RequestBody String body) {
        kafkaTemplate.send("order-created", body);
    }

    @GetMapping("/byname")
    public Object byName(@RequestParam String name) {
        SimpleJdbcCall call = new SimpleJdbcCall(jdbcTemplate).withProcedureName("SP_FIND_ORDER");
        return call.execute(name);
    }
}
