package com.ex.user;
@Mapper
public interface UserMapper {
    User selectUser(String id);
}
