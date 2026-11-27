package com.ex.member;

@Data
public class MemberUpdateRequest {
    private String nickname;
    private String email;
    private String role;
    private Integer point;
    @JsonIgnore
    private String internalNote;
    @JsonProperty(access = JsonProperty.Access.READ_ONLY)
    private Long ownerId;
}
