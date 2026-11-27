package com.ex.order;

@Repository
public class OrderRepository {
    @Autowired
    private JdbcTemplate jdbcTemplate;

    public List<Order> search(String q) {
        return jdbcTemplate.queryForList("SELECT * FROM orders WHERE title LIKE '%" + q + "%'");
    }

    public Order findById(long id) {
        return jdbcTemplate.queryForObject("SELECT * FROM orders WHERE id = " + id, Order.class);
    }
}
