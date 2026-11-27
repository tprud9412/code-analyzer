package com.ex.user;

@Service
public class UserServiceImpl implements UserService {
    @Autowired
    private UserMapper userMapper;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    public User find(String id) {
        String key = id.trim();
        return userMapper.selectUser(key);
    }

    public String raw(String sql) {
        return jdbcTemplate.queryForObject(sql, String.class);
    }
}
