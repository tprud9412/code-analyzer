package com.ex.order;

@Component
public class CommonDao {
    @Autowired
    private JdbcTemplate jdbcTemplate;

    public List<Map<String, Object>> runSql(String sql) {
        return jdbcTemplate.queryForList(sql);
    }
}
