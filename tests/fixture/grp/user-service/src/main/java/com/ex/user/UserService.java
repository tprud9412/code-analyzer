package com.ex.user;
public interface UserService {
    User find(String id);
    String raw(String sql);
}
