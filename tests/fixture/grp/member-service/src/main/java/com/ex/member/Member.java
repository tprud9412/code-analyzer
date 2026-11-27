package com.ex.member;

@Entity
@Data
public class Member {
    private Long id;
    private Long ownerId;
    private String nickname;
    private String role;
}
